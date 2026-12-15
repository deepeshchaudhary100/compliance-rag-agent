"""Forgotten admin password: a single-use, short-lived link to the owner's email."""

import base64
import re

from cra.access.admin_password import AdminPassword
from cra.access.oauth import Identity
from tests.api.test_access_flow import ADMIN, OWNER, env, sign_in  # noqa: F401

NEW = "a-long-new-admin-password"
ORIGIN = {"Origin": "https://rag.example"}


def basic(password):
    return {"Authorization": "Basic " + base64.b64encode(f"admin:{password}".encode()).decode()}


def owner_client(env):  # noqa: F811
    c, access, oauth, mail, agent = env(owner_gate=True)
    oauth.next = Identity("google", "o1", OWNER, "Owner", None)
    sign_in(c)
    return c, mail


def reset_link(mail):
    to, _, body = mail.sent[-1]
    assert to == OWNER
    return re.search(r"https://rag\.example(/admin/reset\?token=[A-Za-z0-9_-]+)", body).group(1)


def test_owner_resets_the_password_by_email_and_the_link_works_once(env):  # noqa: F811
    c, mail = owner_client(env)
    assert c.get("/admin/forgot").status_code == 200
    assert c.post("/admin/forgot", headers=ORIGIN).status_code == 200
    path = reset_link(mail)
    token = path.split("token=")[1]
    assert c.get(path).status_code == 200  # opening the link does not use it up
    r = c.post(
        "/admin/reset",
        data={"token": token, "password": NEW, "confirm": NEW},
        headers=ORIGIN,
    )
    assert r.status_code == 200, r.text
    assert c.get("/admin", headers=basic(NEW)).status_code == 200
    assert c.get("/admin", headers=ADMIN).status_code == 401  # the old password is gone
    again = c.post(
        "/admin/reset",
        data={"token": token, "password": NEW + "x", "confirm": NEW + "x"},
        headers=ORIGIN,
    )
    assert again.status_code == 400  # single use
    assert c.get(path).status_code == 400


def test_reset_needs_the_owner_session(env):  # noqa: F811
    c, _, oauth, mail, _ = env(owner_gate=True)
    assert c.post("/admin/forgot", headers=ORIGIN).status_code == 403  # nobody signed in
    sign_in(c)  # asha@example.com, not the owner
    assert c.post("/admin/forgot", headers=ORIGIN).status_code == 403
    assert mail.sent == []


def test_reset_refuses_cross_site_short_and_mismatched_passwords(env):  # noqa: F811
    c, mail = owner_client(env)
    assert c.post("/admin/forgot", headers={"Origin": "https://evil.example"}).status_code == 403
    c.post("/admin/forgot", headers=ORIGIN)
    token = reset_link(mail).split("token=")[1]
    short = c.post(
        "/admin/reset",
        data={"token": token, "password": "short", "confirm": "short"},
        headers=ORIGIN,
    )
    assert short.status_code == 400
    diff = c.post(
        "/admin/reset",
        data={"token": token, "password": NEW, "confirm": NEW + "!"},
        headers=ORIGIN,
    )
    assert diff.status_code == 400
    assert c.get("/admin", headers=ADMIN).status_code == 200  # unchanged


def test_reset_emails_are_rate_limited_and_the_answer_reveals_nothing(env):  # noqa: F811
    c, mail = owner_client(env)
    pages = [c.post("/admin/forgot", headers=ORIGIN).text for _ in range(5)]
    assert len(mail.sent) == 3
    assert len(set(pages)) == 1  # same page whether or not an email went out


def test_links_expire_and_only_hashes_are_stored(tmp_path):
    now = [1000.0]
    pw = AdminPassword(tmp_path / "a.db", clock=lambda: now[0])
    token = pw.new_reset_token()
    rows = pw._db.execute("SELECT token_hash FROM admin_reset").fetchall()
    assert token not in str(rows)
    newer = pw.new_reset_token()
    assert not pw.token_valid(token)  # a new link replaces the old one
    now[0] += 31 * 60
    assert pw.reset(newer, NEW) is not None  # expired
    assert not pw.is_set()
    salt_hash = pw._db.execute("SELECT * FROM admin_password").fetchall()
    assert salt_hash == []
