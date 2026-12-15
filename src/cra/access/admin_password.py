"""The admin password: reset by email when forgotten.

BASIC_AUTH_PASSWORD (env or OCI Vault) is the starting password. A reset stores a new
one here, as a salted scrypt hash, and from then on it replaces the env value. Reset links
are single-use, expire after RESET_TTL, and only their SHA-256 is stored, so a copy of the
database does not hold a working link.
"""

import hashlib
import hmac
import secrets
import sqlite3
import threading
import time
from pathlib import Path

RESET_TTL = 30 * 60  # seconds a reset link stays valid
MIN_LENGTH = 12
MAX_REQUESTS = 3  # reset emails per REQUEST_WINDOW
REQUEST_WINDOW = 3600
_SCRYPT = {"n": 2**14, "r": 8, "p": 1, "dklen": 32}


def _hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, **_SCRYPT)


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class AdminPassword:
    def __init__(self, path: Path, clock=time.time):
        self.clock = clock
        self._lock = threading.Lock()
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        with self._db:
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS admin_password"
                " (id INTEGER PRIMARY KEY CHECK (id = 1), salt BLOB, hash BLOB, set_at REAL)"
            )
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS admin_reset"
                " (token_hash TEXT PRIMARY KEY, created_at REAL, expires_at REAL, used_at REAL)"
            )

    # --- the password ---------------------------------------------------------

    def is_set(self) -> bool:
        return self._db.execute("SELECT 1 FROM admin_password WHERE id = 1").fetchone() is not None

    def verify(self, password: str) -> bool:
        row = self._db.execute("SELECT salt, hash FROM admin_password WHERE id = 1").fetchone()
        if row is None:
            return False
        return hmac.compare_digest(_hash_password(password, row[0]), row[1])

    def set_directly(self, password: str) -> None:
        """For the owner's server command (admin_cli), which needs shell access to the VM."""
        if len(password) < MIN_LENGTH:
            raise ValueError(f"Use at least {MIN_LENGTH} characters.")
        with self._lock, self._db:
            self._store(password)
            self._db.execute(
                "UPDATE admin_reset SET used_at = ? WHERE used_at IS NULL", (self.clock(),)
            )

    def _store(self, password: str) -> None:
        salt = secrets.token_bytes(16)
        self._db.execute(
            "INSERT OR REPLACE INTO admin_password (id, salt, hash, set_at) VALUES (1, ?, ?, ?)",
            (salt, _hash_password(password, salt), self.clock()),
        )

    # --- reset links ----------------------------------------------------------

    def may_request(self) -> bool:
        """At most MAX_REQUESTS reset emails an hour, whoever asks."""
        since = self.clock() - REQUEST_WINDOW
        (n,) = self._db.execute(
            "SELECT COUNT(*) FROM admin_reset WHERE created_at > ?", (since,)
        ).fetchone()
        return n < MAX_REQUESTS

    def new_reset_token(self) -> str:
        token = secrets.token_urlsafe(32)
        now = self.clock()
        with self._lock, self._db:
            # A new link replaces older unused ones.
            self._db.execute("UPDATE admin_reset SET used_at = ? WHERE used_at IS NULL", (now,))
            self._db.execute(
                "INSERT INTO admin_reset (token_hash, created_at, expires_at) VALUES (?, ?, ?)",
                (_hash_token(token), now, now + RESET_TTL),
            )
        return token

    def token_valid(self, token: str) -> bool:
        row = self._db.execute(
            "SELECT expires_at, used_at FROM admin_reset WHERE token_hash = ?",
            (_hash_token(token or ""),),
        ).fetchone()
        return row is not None and row[1] is None and row[0] > self.clock()

    def reset(self, token: str, password: str) -> str | None:
        """Set a new password with a valid link. Returns an error message, or None."""
        if len(password) < MIN_LENGTH:
            return f"Use at least {MIN_LENGTH} characters."
        with self._lock, self._db:
            cur = self._db.execute(
                "UPDATE admin_reset SET used_at = ? WHERE token_hash = ? AND used_at IS NULL"
                " AND expires_at > ?",
                (self.clock(), _hash_token(token or ""), self.clock()),
            )
            if cur.rowcount != 1:
                return "This link has expired or was already used. Ask for a new one."
            self._store(password)
        return None
