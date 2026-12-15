"""Authenticator-app codes (TOTP) on the admin pages, recovery codes, and the server CLI."""

import base64
import re
import time

from cra.access.oauth import Identity
from cra.access.totp import TwoFactor, totp
from tests.api.test_access_flow import ADMIN, OWNER, env, sign_in  # noqa: F401

ORIGIN = {"Origin": "https://rag.example"}


def test_rfc6238_vector():
    # RFC 6238 appendix B, SHA-1, T = 59 s: 94287082 (8 digits) -> last 6 digits.
    secret = base64.b32encode(b"12345678901234567890").decode()
    assert totp(secret, 59 // 30) == "287082"


def _tf(tmp_path, now):
    return TwoFactor(tmp_path / "t.db", "s3cret", clock=lambda: now[0])


def test_codes_work_once_with_drift_and_recovery_codes_are_single_use(tmp_path):
    now = [1_000_000.0]
    tf = _tf(tmp_path, now)
    secret = tf.start_enrolment()
    assert not tf.enrolled()
    step = int(now[0] // 30)
    codes = tf.confirm_enrolment(totp(secret, step))
    assert tf.enrolled() and len(codes) == 8
    assert not tf.verify(totp(secret, step))  # replay refused
    assert tf.verify(totp(secret, step + 1))  # 30 s of clock drift is fine
    assert not tf.verify(totp(secret, step + 5))  # too far ahead
    assert tf.verify(codes[0].upper())  # recovery code, any case
    assert not tf.verify(codes[0])  # used up
    assert tf.recovery_left() == 7
    stored = tf._db.execute("SELECT secret FROM totp").fetchone()[0]
    assert secret.encode() not in stored  # encrypted at rest


def test_wrong_codes_lock_for_a_while(tmp_path):
    now = [1_000_000.0]
    tf = _tf(tmp_path, now)
    secret = tf.start_enrolment()
    tf.confirm_enrolment(totp(secret, int(now[0] // 30)))
    for _ in range(5):
        assert not tf.verify("000000")
    assert tf.locked()
    assert not tf.verify(totp(secret, int(now[0] // 30) + 1))  # even a right code
    now[0] += 301
    assert not tf.locked()


def test_a_changed_session_secret_cannot_read_the_secret(tmp_path):
    now = [1_000_000.0]
    tf = _tf(tmp_path, now)
    secret = tf.start_enrolment()
    tf.confirm_enrolment(totp(secret, int(now[0] // 30)))
    other = TwoFactor(tmp_path / "t.db", "different", clock=lambda: now[0])
    assert not other.verify(totp(secret, int(now[0] // 30) + 1))


def _owner(env):  # noqa: F811
    c, access, oauth, mail, agent = env(owner_gate=True)
    oauth.next = Identity("google", "o1", OWNER, "Owner", None)
    sign_in(c)
    return c, mail


def _enrol(c):
    page = c.post("/admin/twofactor/start", headers={**ADMIN, **ORIGIN})
    assert page.status_code == 200, page.text
    assert "<svg" in page.text  # the QR code
    secret = re.search(r"<code>([A-Z2-7 ]+)</code>", page.text).group(1).replace(" ", "")
    step = int(time.time() // 30)
    done = c.post(
        "/admin/twofactor/confirm",
        data={"code": totp(secret, step)},
        headers={**ADMIN, **ORIGIN},
    )
    assert done.status_code == 200, done.text
    codes = re.findall(r"<code>([0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4})</code>", done.text)
    assert len(codes) == 8
    return secret, codes


def test_after_enrolment_admin_asks_for_a_code_in_each_new_session(env):  # noqa: F811
    c, _ = _owner(env)
    assert c.get("/admin/twofactor", headers=ADMIN).status_code == 200
    _, codes = _enrol(c)
    assert c.get("/admin", headers=ADMIN).status_code == 200  # this session just proved it
    c.post("/auth/logout", headers=ORIGIN)
    sign_in(c)
    r = c.get("/admin", headers=ADMIN, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/admin/code")
    wrong = c.post("/admin/code", data={"code": "123456"}, headers={**ADMIN, **ORIGIN})
    assert wrong.status_code == 401
    ok = c.post(
        "/admin/code",
        data={"code": codes[0], "next": "/admin/usage"},
        headers={**ADMIN, **ORIGIN},
        follow_redirects=False,
    )
    assert ok.status_code == 303 and ok.headers["location"] == "/admin/usage"
    assert c.get("/admin", headers=ADMIN).status_code == 200


def test_code_page_still_needs_owner_and_password(env):  # noqa: F811
    c, *_ = env(owner_gate=True)
    assert c.get("/admin/code").status_code == 403  # nobody signed in
    c2, _ = _owner(env)
    assert c2.get("/admin/code").status_code == 401  # owner, no password


def test_email_reset_also_needs_a_code_once_enrolled(env):  # noqa: F811
    c, mail = _owner(env)
    _, codes = _enrol(c)
    c.post("/admin/forgot", headers=ORIGIN)
    token = re.search(r"token=([A-Za-z0-9_-]+)", mail.sent[-1][2]).group(1)
    new = "a-long-new-admin-password"
    form = c.get(f"/admin/reset?token={token}")
    assert "Authenticator code" in form.text
    no_code = c.post(
        "/admin/reset", data={"token": token, "password": new, "confirm": new}, headers=ORIGIN
    )
    assert no_code.status_code == 400
    ok = c.post(
        "/admin/reset",
        data={"token": token, "password": new, "confirm": new, "code": codes[1]},
        headers=ORIGIN,
    )
    assert ok.status_code == 200, ok.text


def test_turning_codes_off_needs_a_code(env):  # noqa: F811
    c, _ = _owner(env)
    _, codes = _enrol(c)
    bad = c.post("/admin/twofactor/disable", data={"code": "000000"}, headers={**ADMIN, **ORIGIN})
    assert bad.status_code == 400
    c.post("/admin/twofactor/disable", data={"code": codes[2]}, headers={**ADMIN, **ORIGIN})
    assert "<b>off</b>" in c.get("/admin/twofactor", headers=ADMIN).text


def test_cli_sets_the_password_and_turns_codes_off(tmp_path, monkeypatch):
    from cra.access import admin_cli
    from cra.access.admin_password import AdminPassword
    from cra.config import get_settings

    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("SESSION_SECRET", "s3cret")
    get_settings.cache_clear()
    try:
        answers = iter(["short", "short"])
        assert admin_cli.main(["set-password"], ask=lambda _: next(answers)) == 1
        answers = iter(["a-long-new-admin-password"] * 2)
        assert admin_cli.main(["set-password"], ask=lambda _: next(answers)) == 0
        assert AdminPassword(tmp_path / "admin-password.db").verify("a-long-new-admin-password")
        now = [time.time()]
        tf = TwoFactor(tmp_path / "admin-2fa.db", "s3cret", clock=lambda: now[0])
        tf.confirm_enrolment(totp(tf.start_enrolment(), int(now[0] // 30)))
        assert admin_cli.main(["disable-2fa"]) == 0
        assert not tf.enrolled()
    finally:
        get_settings.cache_clear()
