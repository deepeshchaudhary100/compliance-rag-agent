"""Authenticator-app codes (TOTP, RFC 6238) for the admin pages.

The owner enrols an app (Google Authenticator, Microsoft Authenticator, 1Password...) by
scanning a QR code on /admin/twofactor. The shared secret is kept encrypted (Fernet, key
derived from SESSION_SECRET), because checking a code needs the secret itself. Recovery
codes are shown once and stored only as SHA-256 hashes; each works once.
"""

import base64
import hashlib
import hmac
import secrets
import sqlite3
import struct
import threading
import time
from pathlib import Path
from urllib.parse import quote

from cryptography.fernet import Fernet, InvalidToken

STEP = 30
DIGITS = 6
DRIFT = 1  # one step either side: phones whose clocks are up to 30 s off still work
RECOVERY_CODES = 8
MAX_FAILURES = 5  # wrong codes per FAILURE_WINDOW before codes are refused for a while
FAILURE_WINDOW = 300
ISSUER = "rag.vexibit.com"


def totp(secret_b32: str, counter: int) -> str:
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10**DIGITS).zfill(DIGITS)


def otpauth_uri(secret_b32: str, account: str) -> str:
    label = quote(f"{ISSUER}:{account}")
    return (
        f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(ISSUER)}"
        f"&algorithm=SHA1&digits={DIGITS}&period={STEP}"
    )


def _sha(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()


def _normalise(code: str) -> str:
    return "".join(ch for ch in (code or "") if ch.isalnum()).lower()


class TwoFactor:
    def __init__(self, path: Path, session_secret: str, clock=time.time):
        if not session_secret:
            raise ValueError("SESSION_SECRET must be set to use authenticator codes")
        key = hashlib.sha256(b"cra-totp-v1:" + session_secret.encode()).digest()
        self._fernet = Fernet(base64.urlsafe_b64encode(key))
        self.clock = clock
        self._lock = threading.Lock()
        self._failures: list[float] = []
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        with self._db:
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS totp (id INTEGER PRIMARY KEY CHECK (id = 1),"
                " secret BLOB, active INTEGER, last_counter INTEGER, created_at REAL)"
            )
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS totp_recovery (code_hash TEXT PRIMARY KEY,"
                " used_at REAL)"
            )

    # --- state ----------------------------------------------------------------

    def _row(self):
        return self._db.execute(
            "SELECT secret, active, last_counter FROM totp WHERE id = 1"
        ).fetchone()

    def enrolled(self) -> bool:
        row = self._row()
        return row is not None and bool(row[1])

    def _secret(self) -> str | None:
        row = self._row()
        if row is None:
            return None
        try:
            return self._fernet.decrypt(row[0]).decode()
        except InvalidToken:  # SESSION_SECRET changed: the old secret cannot be read
            return None

    # --- enrolment ------------------------------------------------------------

    def start_enrolment(self) -> str:
        """A new pending secret (replaces any pending one). Not active until confirmed."""
        if self.enrolled():
            raise ValueError("already enrolled")
        secret = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
        with self._lock, self._db:
            self._db.execute(
                "INSERT OR REPLACE INTO totp (id, secret, active, last_counter, created_at)"
                " VALUES (1, ?, 0, -1, ?)",
                (self._fernet.encrypt(secret.encode()), self.clock()),
            )
        return secret

    def pending_secret(self) -> str | None:
        row = self._row()
        return None if row is None or row[1] else self._secret()

    def confirm_enrolment(self, code: str) -> list[str] | None:
        """Activate with a code from the app. Returns the recovery codes (shown once)."""
        secret = self.pending_secret()
        if secret is None or not self._check(secret, code):
            return None
        codes = [
            f"{secrets.token_hex(2)}-{secrets.token_hex(2)}-{secrets.token_hex(2)}"
            for _ in range(RECOVERY_CODES)
        ]
        with self._lock, self._db:
            self._db.execute("UPDATE totp SET active = 1 WHERE id = 1")
            self._db.execute("DELETE FROM totp_recovery")
            self._db.executemany(
                "INSERT INTO totp_recovery (code_hash) VALUES (?)",
                [(_sha(_normalise(c)),) for c in codes],
            )
        return codes

    def disable(self) -> None:
        with self._lock, self._db:
            self._db.execute("DELETE FROM totp")
            self._db.execute("DELETE FROM totp_recovery")

    # --- checking codes -------------------------------------------------------

    def locked(self) -> bool:
        now = self.clock()
        self._failures = [t for t in self._failures if t > now - FAILURE_WINDOW]
        return len(self._failures) >= MAX_FAILURES

    def _check(self, secret: str, code: str) -> bool:
        code = _normalise(code)
        if len(code) != DIGITS or not code.isdigit():
            return False
        now = int(self.clock() // STEP)
        last = self._row()[2]
        for counter in range(now - DRIFT, now + DRIFT + 1):
            # A code that was already used (or an older one) is refused: no replay.
            if counter > last and hmac.compare_digest(totp(secret, counter), code):
                with self._lock, self._db:
                    self._db.execute("UPDATE totp SET last_counter = ? WHERE id = 1", (counter,))
                return True
        return False

    def verify(self, code: str) -> bool:
        """An authenticator code, or an unused recovery code (then used up)."""
        if self.locked() or not self.enrolled():
            return False
        secret = self._secret()
        ok = secret is not None and self._check(secret, code)
        if not ok:
            with self._lock, self._db:
                cur = self._db.execute(
                    "UPDATE totp_recovery SET used_at = ? WHERE code_hash = ? AND used_at IS NULL",
                    (self.clock(), _sha(_normalise(code))),
                )
                ok = cur.rowcount == 1
        if not ok:
            self._failures.append(self.clock())
        return ok

    def recovery_left(self) -> int:
        (n,) = self._db.execute(
            "SELECT COUNT(*) FROM totp_recovery WHERE used_at IS NULL"
        ).fetchone()
        return n
