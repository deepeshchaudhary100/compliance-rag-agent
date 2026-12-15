"""SQLite repository for users, access requests, usage counts, consents and the audit log."""

import hashlib
import secrets
import sqlite3
import threading
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Literal

MAX_TOKENS = 3
TOKEN_PREFIX = "cra_"
REAPPLY_COOLDOWN = timedelta(days=7)  # after a rejection, before asking again
MAX_REQUESTS = 3  # per account, ever; keeps the owner's inbox safe from repeats

Status = Literal["new", "pending", "approved", "rejected", "revoked"]
Action = Literal["approve", "reject"]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  provider TEXT NOT NULL,
  provider_sub TEXT NOT NULL,
  email TEXT NOT NULL,
  name TEXT NOT NULL,
  avatar_url TEXT,
  status TEXT NOT NULL,
  daily_limit INTEGER,
  created_at TEXT NOT NULL,
  decided_at TEXT,
  UNIQUE (provider, provider_sub)
);
CREATE TABLE IF NOT EXISTS requests (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  company TEXT NOT NULL,
  role TEXT NOT NULL,
  purpose TEXT NOT NULL,
  created_at TEXT NOT NULL,
  status TEXT NOT NULL,
  decided_at TEXT,
  decided_via TEXT
);
CREATE TABLE IF NOT EXISTS usage (
  user_id INTEGER NOT NULL,
  day TEXT NOT NULL,
  count INTEGER NOT NULL,
  PRIMARY KEY (user_id, day)
);
CREATE TABLE IF NOT EXISTS consents (
  user_id INTEGER NOT NULL,
  terms_version TEXT NOT NULL,
  accepted_at TEXT NOT NULL,
  ip TEXT,
  user_agent TEXT
);
CREATE TABLE IF NOT EXISTS api_tokens (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  name TEXT NOT NULL,
  prefix TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL,
  last_used_at TEXT,
  revoked_at TEXT
);
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY,
  ts TEXT NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT,
  ip TEXT
);
"""


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


@dataclass(frozen=True)
class User:
    id: int
    provider: str
    email: str
    name: str
    avatar_url: str | None
    status: Status
    daily_limit: int | None  # None means no limit
    created_at: str

    def remaining(self, used: int) -> int | None:
        return None if self.daily_limit is None else max(self.daily_limit - used, 0)


@dataclass(frozen=True)
class AccessRequest:
    id: int
    user_id: int
    company: str
    role: str
    purpose: str
    created_at: str
    status: str


@dataclass(frozen=True)
class Decision:
    user: User
    request: AccessRequest


@dataclass(frozen=True)
class ApiToken:
    id: int
    name: str
    prefix: str
    created_at: str
    last_used_at: str | None


def _hash_token(token: str) -> str:
    # Tokens are 32 random bytes, so a plain SHA-256 is enough (no password-style KDF needed).
    return hashlib.sha256(token.encode()).hexdigest()


class AccessStore:
    def __init__(self, path: Path | str, owner_email: str | None = None, default_limit: int = 10):
        self.path = Path(path)
        self.owner_email = (owner_email or "").strip().lower()
        self.default_limit = default_limit
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(self.path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        with self._lock:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.executescript(_SCHEMA)

    def _q(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self._lock, self._db:
            return self._db.execute(sql, args).fetchall()

    def _insert(self, sql: str, args: tuple) -> int:
        with self._lock, self._db:
            return self._db.execute(sql, args).lastrowid

    # --- users ---------------------------------------------------------------

    @staticmethod
    def _user(row: sqlite3.Row) -> User:
        return User(
            id=row["id"],
            provider=row["provider"],
            email=row["email"],
            name=row["name"],
            avatar_url=row["avatar_url"],
            status=row["status"],
            daily_limit=row["daily_limit"],
            created_at=row["created_at"],
        )

    def upsert_user(
        self, provider: str, sub: str, email: str, name: str, avatar_url: str | None
    ) -> User:
        email = email.strip().lower()
        rows = self._q(
            "SELECT id FROM users WHERE provider = ? AND provider_sub = ?", (provider, sub)
        )
        if rows:
            self._q(
                "UPDATE users SET email = ?, name = ?, avatar_url = ? WHERE id = ?",
                (email, name, avatar_url, rows[0]["id"]),
            )
            return self.get_user(rows[0]["id"])
        owner = bool(self.owner_email) and email == self.owner_email
        uid = self._insert(
            "INSERT INTO users (provider, provider_sub, email, name, avatar_url, status,"
            " daily_limit, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                provider,
                sub,
                email,
                name,
                avatar_url,
                "approved" if owner else "new",
                None if owner else self.default_limit,
                _now(),
            ),
        )
        return self.get_user(uid)

    def get_user(self, user_id: int) -> User | None:
        rows = self._q("SELECT * FROM users WHERE id = ?", (user_id,))
        return self._user(rows[0]) if rows else None

    def list_users(self) -> list[User]:
        return [self._user(r) for r in self._q("SELECT * FROM users ORDER BY id DESC")]

    def update_user(
        self, user_id: int, status: Status | None = None, daily_limit: int | None = -1
    ) -> User | None:
        """Change status and/or limit; daily_limit=None means unlimited, -1 leaves it."""
        if status is not None:
            self._q(
                "UPDATE users SET status = ?, decided_at = ? WHERE id = ?",
                (status, _now(), user_id),
            )
        if daily_limit != -1:
            self._q("UPDATE users SET daily_limit = ? WHERE id = ?", (daily_limit, user_id))
        return self.get_user(user_id)

    # --- personal API tokens -------------------------------------------------------

    def create_token(self, user_id: int, name: str) -> tuple[str, ApiToken]:
        """Return the token (shown once) and its record; only the hash is stored."""
        if len(self.list_tokens(user_id)) >= MAX_TOKENS:
            raise ValueError(f"You can have up to {MAX_TOKENS} tokens; revoke one first")
        token = TOKEN_PREFIX + secrets.token_urlsafe(32)
        name = (name or "token").strip()[:60] or "token"
        tid = self._insert(
            "INSERT INTO api_tokens (user_id, name, prefix, token_hash, created_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (user_id, name, token[:12], _hash_token(token), _now()),
        )
        return token, ApiToken(tid, name, token[:12], _now(), None)

    def list_tokens(self, user_id: int) -> list[ApiToken]:
        rows = self._q(
            "SELECT id, name, prefix, created_at, last_used_at FROM api_tokens"
            " WHERE user_id = ? AND revoked_at IS NULL ORDER BY id",
            (user_id,),
        )
        return [ApiToken(**dict(r)) for r in rows]

    def revoke_token(self, user_id: int, token_id: int) -> bool:
        with self._lock, self._db:
            cur = self._db.execute(
                "UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND user_id = ?"
                " AND revoked_at IS NULL",
                (_now(), token_id, user_id),
            )
            return cur.rowcount == 1

    def user_for_token(self, token: str) -> User | None:
        if not token.startswith(TOKEN_PREFIX):
            return None
        rows = self._q(
            "SELECT id, user_id FROM api_tokens WHERE token_hash = ? AND revoked_at IS NULL",
            (_hash_token(token),),
        )
        if not rows:
            return None
        self._q("UPDATE api_tokens SET last_used_at = ? WHERE id = ?", (_now(), rows[0]["id"]))
        return self.get_user(rows[0]["user_id"])

    # --- consents ------------------------------------------------------------

    def record_consent(self, user_id: int, version: str, ip: str | None, ua: str | None):
        self._insert(
            "INSERT INTO consents (user_id, terms_version, accepted_at, ip, user_agent)"
            " VALUES (?, ?, ?, ?, ?)",
            (user_id, version, _now(), ip, (ua or "")[:300]),
        )

    def has_consent(self, user_id: int, version: str) -> bool:
        return bool(
            self._q(
                "SELECT 1 FROM consents WHERE user_id = ? AND terms_version = ?",
                (user_id, version),
            )
        )

    # --- requests ------------------------------------------------------------

    @staticmethod
    def _request(row: sqlite3.Row) -> AccessRequest:
        return AccessRequest(
            id=row["id"],
            user_id=row["user_id"],
            company=row["company"],
            role=row["role"],
            purpose=row["purpose"],
            created_at=row["created_at"],
            status=row["status"],
        )

    def create_request(self, user_id: int, company: str, role: str, purpose: str) -> int:
        rid = self._insert(
            "INSERT INTO requests (user_id, company, role, purpose, created_at, status)"
            " VALUES (?, ?, ?, ?, ?, 'pending')",
            (user_id, company, role, purpose, _now()),
        )
        self._q("UPDATE users SET status = 'pending' WHERE id = ?", (user_id,))
        return rid

    def reapply_window(self, user_id: int) -> tuple[bool, str | None]:
        """Whether a rejected user may ask again: (allowed, earliest UTC time or None if never)."""
        rows = self._q(
            "SELECT COUNT(*) AS n, MAX(decided_at) AS last FROM requests WHERE user_id = ?",
            (user_id,),
        )
        n, last = rows[0]["n"], rows[0]["last"]
        if n >= MAX_REQUESTS:
            return False, None
        if not last:
            return True, None
        after = datetime.fromisoformat(last) + REAPPLY_COOLDOWN
        return datetime.now(UTC) >= after, after.isoformat(timespec="minutes")

    def backdate_decisions(self, user_id: int, days: int) -> None:
        """Test helper: move a user's decision times into the past."""
        for r in self._q("SELECT id, decided_at FROM requests WHERE user_id = ?", (user_id,)):
            if r["decided_at"]:
                old = datetime.fromisoformat(r["decided_at"]) - timedelta(days=days)
                self._q(
                    "UPDATE requests SET decided_at = ? WHERE id = ?",
                    (old.isoformat(timespec="seconds"), r["id"]),
                )

    def get_request(self, request_id: int) -> AccessRequest | None:
        rows = self._q("SELECT * FROM requests WHERE id = ?", (request_id,))
        return self._request(rows[0]) if rows else None

    def pending_requests(self) -> list[AccessRequest]:
        rows = self._q("SELECT * FROM requests WHERE status = 'pending' ORDER BY id")
        return [self._request(r) for r in rows]

    def decide(self, request_id: int, action: Action, via: str) -> Decision | None:
        """Approve or reject a pending request; None if it is unknown or already decided."""
        status = "approved" if action == "approve" else "rejected"
        now = _now()
        with self._lock, self._db:
            cur = self._db.execute(
                "UPDATE requests SET status = ?, decided_at = ?, decided_via = ?"
                " WHERE id = ? AND status = 'pending'",
                (status, now, via, request_id),
            )
            if cur.rowcount != 1:
                return None
            self._db.execute(
                "UPDATE users SET status = ?, decided_at = ?"
                " WHERE id = (SELECT user_id FROM requests WHERE id = ?)",
                (status, now, request_id),
            )
        request = self.get_request(request_id)
        return Decision(user=self.get_user(request.user_id), request=request)

    # --- usage ---------------------------------------------------------------

    def used_today(self, user_id: int, day: date) -> int:
        rows = self._q(
            "SELECT count FROM usage WHERE user_id = ? AND day = ?", (user_id, day.isoformat())
        )
        return rows[0]["count"] if rows else 0

    def add_usage(self, user_id: int, day: date) -> None:
        self._q(
            "INSERT INTO usage (user_id, day, count) VALUES (?, ?, 1)"
            " ON CONFLICT (user_id, day) DO UPDATE SET count = count + 1",
            (user_id, day.isoformat()),
        )

    def reserve_usage(self, user_id: int, day: date, limit: int | None) -> bool:
        """Count one question now, before it is answered, if the user is under limit.

        One SQL statement checks and increments, so parallel requests cannot all read the
        same count and go past the limit. False: the limit is used up (nothing counted).
        """
        with self._lock, self._db:
            if limit is None:
                cur = self._db.execute(
                    "INSERT INTO usage (user_id, day, count) VALUES (?, ?, 1)"
                    " ON CONFLICT (user_id, day) DO UPDATE SET count = count + 1",
                    (user_id, day.isoformat()),
                )
            elif limit <= 0:
                return False
            else:
                cur = self._db.execute(
                    "INSERT INTO usage (user_id, day, count) VALUES (?, ?, 1)"
                    " ON CONFLICT (user_id, day) DO UPDATE SET count = count + 1"
                    " WHERE count < ?",
                    (user_id, day.isoformat(), limit),
                )
            return cur.rowcount == 1

    def release_usage(self, user_id: int, day: date) -> None:
        """Give back a reserved question that was not answered (model outage, timeout)."""
        self._q(
            "UPDATE usage SET count = count - 1 WHERE user_id = ? AND day = ? AND count > 0",
            (user_id, day.isoformat()),
        )

    # --- audit log -----------------------------------------------------------

    def log(self, actor: str, action: str, target: str | None = None, ip: str | None = None):
        self._insert(
            "INSERT INTO audit_log (ts, actor, action, target, ip) VALUES (?, ?, ?, ?, ?)",
            (_now(), actor, action, target, ip),
        )

    def count_log(self, action: str, day: date, actor: str | None = None) -> int:
        """How many times `action` was logged on `day` (UTC), by `actor` if given."""
        start = datetime(day.year, day.month, day.day, tzinfo=UTC).isoformat(timespec="seconds")
        end = (datetime(day.year, day.month, day.day, tzinfo=UTC) + timedelta(days=1)).isoformat(
            timespec="seconds"
        )
        sql = "SELECT COUNT(*) AS n FROM audit_log WHERE action = ? AND ts >= ? AND ts < ?"
        args: tuple = (action, start, end)
        if actor is not None:
            sql += " AND actor = ?"
            args += (actor,)
        return self._q(sql, args)[0]["n"]

    def recent_log(self, n: int = 50) -> list[dict]:
        rows = self._q("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (n,))
        return [dict(r) for r in rows]
