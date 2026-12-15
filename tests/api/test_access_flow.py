"""End-to-end access flow with a fake OAuth provider and a capturing mailer."""

import base64
import json
import re

import pytest
from fastapi.responses import RedirectResponse
from fastapi.testclient import TestClient

from cra.access.oauth import Identity, OAuthError
from cra.access.store import AccessStore
from cra.agent.agent import AgentAnswer
from cra.api.app import create_app
from cra.config import Settings
from cra.llm.base import LLMUnavailable

OWNER = "owner@example.com"
VERSION = "2026-12-11"
DEMO = open("samples/gcp_snapshot_demo.json").read()


class FakeStore:
    def is_ready(self):
        return True


class FakeAgent:
    def __init__(self):
        self.error = None

    def run(self, question, snapshot=None):
        if self.error:
            raise self.error
        return AgentAnswer(text="ok", citations=[], findings=[], fixes=[], trace=[])


class FakeOAuth:
    providers = ["google", "github"]

    def __init__(self):
        self.next = Identity("google", "g1", "asha@example.com", "Asha", None)

    async def login(self, request, provider, redirect_uri):
        return RedirectResponse(redirect_uri + "?code=x&state=y")

    async def identity(self, request, provider):
        if isinstance(self.next, Exception):
            raise self.next
        return self.next


class Mail:
    def __init__(self):
        self.sent = []

    def send(self, to, subject, body):
        self.sent.append((to, subject, body))
        return True


ADMIN = {"Authorization": "Basic " + base64.b64encode(b"admin:pw").decode()}


@pytest.fixture
def env(tmp_path):
    def make(**over):
        s = Settings(
            _env_file=None,
            data_dir=tmp_path,
            basic_auth_user="admin",
            basic_auth_password="pw",
            owner_email=OWNER,
            session_secret="test-secret",
            public_url="https://rag.example",
            terms_version=VERSION,
            default_daily_limit=over.pop("limit", 10),
            admin_owner_session=over.pop("owner_gate", False),
            **over,
        )
        access = AccessStore(
            tmp_path / "app.db", owner_email=OWNER, default_limit=s.default_daily_limit
        )
        oauth, mail, agent = FakeOAuth(), Mail(), FakeAgent()
        app = create_app(
            settings=s,
            store=FakeStore(),
            agent_factory=lambda: agent,
            access_store=access,
            mailer=mail,
            oauth=oauth,
        )
        client = TestClient(app, base_url="https://rag.example")
        return client, access, oauth, mail, agent

    return make


def sign_in(client):
    r = client.get(f"/auth/google/login?accept={VERSION}")
    assert r.status_code == 200, r.text
    return client.get("/api/me").json()


def request_access(client):
    return client.post(
        "/api/access-request",
        json={
            "company": "<b>Acme</b>",
            "role": "Engineer",
            "purpose": "Testing audits for our GCP",
        },
    )


def links(body):
    return re.findall(r"https://rag\.example(/admin/decide\?token=\S+)", body)


# --- sign-in and consent ------------------------------------------------------


def test_login_requires_current_terms(env):
    c, *_ = env()
    assert c.get("/auth/google/login", follow_redirects=False).status_code == 400
    assert c.get("/auth/google/login?accept=old", follow_redirects=False).status_code == 400
    assert c.get(f"/auth/nope/login?accept={VERSION}").status_code == 404


def test_sign_in_records_user_and_consent(env):
    c, access, *_ = env()
    me = sign_in(c)
    assert me["user"]["email"] == "asha@example.com"
    assert me["user"]["status"] == "new"
    assert access.has_consent(me["user"]["id"], VERSION)
    assert any(r["action"] == "sign_in" for r in access.recent_log())


def test_redirect_uri_uses_public_url(env):
    c, *_ = env()
    r = c.get(f"/auth/github/login?accept={VERSION}", follow_redirects=False)
    assert r.headers["location"].startswith("https://rag.example/auth/github/callback")


def test_unverified_email_refused(env):
    c, _, oauth, *_ = env()
    oauth.next = OAuthError("Your GitHub primary email is not verified.")
    r = c.get(f"/auth/github/login?accept={VERSION}", follow_redirects=False)
    r = c.get(r.headers["location"], follow_redirects=False)
    assert r.status_code == 303
    assert "error=" in r.headers["location"]
    assert c.get("/api/me").json()["user"] is None


def test_callback_without_consent_refused(env):
    c, *_ = env()
    r = c.get("/auth/google/callback?code=x", follow_redirects=False)
    assert r.status_code == 303 and "error=" in r.headers["location"]
    assert c.get("/api/me").json()["user"] is None


def test_me_signed_out_lists_providers(env):
    c, *_ = env()
    me = c.get("/api/me").json()
    assert me["user"] is None
    assert me["providers"] == ["google", "github"]
    assert me["terms_version"] == VERSION


def test_logout(env):
    c, *_ = env()
    sign_in(c)
    assert c.post("/auth/logout").status_code == 200
    assert c.get("/api/me").json()["user"] is None


def test_owner_is_approved_and_unlimited(env):
    c, _, oauth, *_ = env()
    oauth.next = Identity("google", "o1", OWNER, "Owner", None)
    me = sign_in(c)
    assert me["user"]["status"] == "approved"
    assert me["user"]["remaining"] is None


# --- request and decision -----------------------------------------------------


def test_request_emails_owner_with_decision_links(env):
    c, access, _, mail, _ = env()
    sign_in(c)
    r = request_access(c)
    assert r.status_code == 200
    assert c.get("/api/me").json()["user"]["status"] == "pending"
    to, subject, body = mail.sent[0]
    assert to == OWNER
    assert "asha@example.com" in subject and "via Google" in subject
    assert "signed in with Google" in body
    assert len(links(body)) == 2
    assert "<b>Acme</b>" in body  # plain-text email: shown as typed, never as HTML


def test_request_validation_and_only_once(env):
    c, *_ = env()
    sign_in(c)
    bad = c.post("/api/access-request", json={"company": "A", "role": "B", "purpose": "short"})
    assert bad.status_code == 422
    assert request_access(c).status_code == 200
    assert request_access(c).status_code == 409


def test_request_requires_sign_in(env):
    c, *_ = env()
    assert request_access(c).status_code == 401


def test_decision_link_confirm_then_approve_once(env):
    c, access, _, mail, _ = env()
    sign_in(c)
    request_access(c)
    approve, reject = links(mail.sent[0][2])
    if "approve" not in c.get(approve).text.lower():
        approve, reject = reject, approve
    page = c.get(approve)  # GET only shows a confirm page (mail scanners prefetch links)
    assert page.status_code == 200 and "<form" in page.text
    assert "Signed in with Google" in page.text
    assert c.get("/api/me").json()["user"]["status"] == "pending"
    token = approve.split("token=")[1]
    done = c.post("/admin/decide", data={"token": token})
    assert done.status_code == 200
    assert c.get("/api/me").json()["user"]["status"] == "approved"
    assert mail.sent[-1][0] == "asha@example.com"
    assert "approved" in mail.sent[-1][1].lower()
    again = c.post("/admin/decide", data={"token": reject.split("token=")[1]})
    assert "already" in again.text.lower()
    assert c.get("/api/me").json()["user"]["status"] == "approved"


def test_bad_token(env):
    c, *_ = env()
    assert c.post("/admin/decide", data={"token": "nope"}).status_code == 400
    assert c.get("/admin/decide?token=nope").status_code == 400


def test_reject_emails_applicant(env):
    c, access, _, mail, _ = env()
    sign_in(c)
    request_access(c)
    rid = access.pending_requests()[0].id
    r = c.post(f"/admin/requests/{rid}", data={"action": "reject"}, headers=ADMIN)
    assert r.status_code == 200
    assert c.get("/api/me").json()["user"]["status"] == "rejected"
    assert "not approved" in mail.sent[-1][1].lower()


# --- chat access and quota ----------------------------------------------------


def approved_client(env, **over):
    c, access, oauth, mail, agent = env(**over)
    me = sign_in(c)
    access.update_user(me["user"]["id"], status="approved")
    return c, access, agent, me["user"]["id"]


def test_chat_needs_approval(env):
    c, *_ = env()
    assert c.post("/api/chat", json={"question": "x"}).status_code == 401
    sign_in(c)
    r = c.post("/api/chat", json={"question": "x"})
    assert r.status_code == 403


def test_quota_counts_successes_only(env):
    c, access, agent, uid = approved_client(env, limit=2)
    agent.error = LLMUnavailable("429")
    assert c.post("/api/chat", json={"question": "x"}).status_code == 503
    agent.error = None
    # Different questions: a repeated one is served from the cache and would not count.
    assert c.post("/api/chat", json={"question": "x"}).json()["remaining"] == 1
    assert c.post("/api/chat", json={"question": "y"}).json()["remaining"] == 0
    r = c.post("/api/chat", json={"question": "z"})
    assert r.status_code == 429
    assert "daily limit" in r.json()["detail"]


def test_revoked_user_loses_access_at_once(env):
    c, access, agent, uid = approved_client(env)
    assert c.post("/api/chat", json={"question": "x"}).status_code == 200
    r = c.post(f"/admin/users/{uid}", data={"action": "revoke"}, headers=ADMIN)
    assert r.status_code == 200
    assert c.post("/api/chat", json={"question": "x"}).status_code == 403


def test_admin_sets_limit(env):
    c, access, agent, uid = approved_client(env)
    c.post(f"/admin/users/{uid}", data={"action": "limit", "daily_limit": "1"}, headers=ADMIN)
    assert access.get_user(uid).daily_limit == 1
    c.post(f"/admin/users/{uid}", data={"action": "limit", "daily_limit": ""}, headers=ADMIN)
    assert access.get_user(uid).daily_limit is None


def test_admin_basic_auth_still_works_for_chat(env):
    c, *_ = env()
    assert c.post("/api/chat", json={"question": "x"}, headers=ADMIN).status_code == 200


def test_cross_origin_post_refused(env):
    c, access, agent, uid = approved_client(env)
    r = c.post("/api/chat", json={"question": "x"}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403
    ok = c.post("/api/chat", json={"question": "x"}, headers={"Origin": "https://rag.example"})
    assert ok.status_code == 200


# --- admin page ---------------------------------------------------------------


def test_admin_page_needs_basic_auth_and_escapes(env):
    c, *_ = env()
    sign_in(c)
    request_access(c)
    assert c.get("/admin").status_code == 401
    page = c.get("/admin", headers=ADMIN)
    assert page.status_code == 200
    assert "&lt;b&gt;Acme&lt;/b&gt;" in page.text
    assert "<b>Acme</b>" not in page.text


def test_admin_post_cross_origin_refused(env):
    c, access, agent, uid = approved_client(env)
    r = c.post(
        f"/admin/users/{uid}",
        data={"action": "revoke"},
        headers={**ADMIN, "Origin": "https://evil.example"},
    )
    assert r.status_code == 403
    assert access.get_user(uid).status == "approved"


# --- public pages and data ----------------------------------------------------


def test_public_pages(env):
    c, *_ = env()
    for path in ("/", "/terms", "/privacy"):
        assert c.get(path).status_code == 200, path
    assert "personal" in c.get("/terms").text.lower()


def test_demo_audit_public_upload_needs_access(env):
    c, *_ = env()
    assert c.post("/api/audit", data={"use_demo_snapshot": "true"}).status_code == 200
    up = c.post("/api/audit", files={"file": ("s.json", DEMO, "application/json")})
    assert up.status_code == 401


def test_examples_and_progress(env, tmp_path):
    c, *_ = env()
    assert c.get("/api/examples").json() == []
    (tmp_path / "examples.json").write_text(json.dumps([{"question": "q", "text": "a"}]))
    assert c.get("/api/examples").json()[0]["question"] == "q"
    (tmp_path / "index").mkdir()
    (tmp_path / "index" / "progress.json").write_text(json.dumps({"embedded": 5, "total": 9}))
    body = c.get("/healthz").json()
    assert body["progress"] == {"embedded": 5, "total": 9}


def test_legal_pages_show_current_terms_version():
    from pathlib import Path

    version = Settings(_env_file=None).terms_version
    static = Path("src/cra/api/static")
    for page in ("terms.html", "privacy.html"):
        assert f"Version {version}" in (static / page).read_text(), page


# --- same-origin forms under Referrer-Policy, and re-applying --------------------


def test_same_origin_post_with_null_origin_allowed(env):
    """Browsers send `Origin: null` on same-origin forms when Referrer-Policy is strict."""
    c, access, agent, uid = approved_client(env)
    same = {"Origin": "null", "Sec-Fetch-Site": "same-origin"}
    assert c.post("/api/chat", json={"question": "x"}, headers=same).status_code == 200


def test_null_origin_from_other_site_refused(env):
    c, access, agent, uid = approved_client(env)
    for site in ("cross-site", "same-site", None):
        h = {"Origin": "null"}
        if site:
            h["Sec-Fetch-Site"] = site
        assert c.post("/api/chat", json={"question": "x"}, headers=h).status_code == 403


def _reject(c, access):
    rid = access.pending_requests()[0].id
    c.post(f"/admin/requests/{rid}", data={"action": "reject"}, headers=ADMIN)


def test_rejected_user_can_reapply_after_cooldown(env):
    c, access, _, mail, _ = env()
    me = sign_in(c)
    request_access(c)
    _reject(c, access)
    info = c.get("/api/me").json()["user"]["reapply"]
    assert info["allowed"] is False and info["after"]
    assert request_access(c).status_code == 409
    access.backdate_decisions(me["user"]["id"], days=8)
    assert c.get("/api/me").json()["user"]["reapply"]["allowed"] is True
    sent = len(mail.sent)
    assert request_access(c).status_code == 200
    assert c.get("/api/me").json()["user"]["status"] == "pending"
    assert len(mail.sent) == sent + 1  # owner emailed again


def test_reapply_has_a_lifetime_cap(env):
    c, access, *_ = env()
    me = sign_in(c)
    for _ in range(3):
        request_access(c)
        _reject(c, access)
        access.backdate_decisions(me["user"]["id"], days=8)
    info = c.get("/api/me").json()["user"]["reapply"]
    assert info["allowed"] is False and info["after"] is None
    assert request_access(c).status_code == 409


def test_revoked_user_cannot_reapply(env):
    c, access, agent, uid = approved_client(env)
    access.update_user(uid, status="revoked")
    assert c.get("/api/me").json()["user"].get("reapply") is None
    assert request_access(c).status_code == 409


# --- admin needs the owner's sign-in as well as the password ----------------------


def test_admin_refuses_anonymous_without_password_prompt(env):
    c, *_ = env(owner_gate=True)
    for path in ("/admin", "/admin/usage", "/metrics"):
        r = c.get(path, headers=ADMIN)  # right password, but nobody signed in
        assert r.status_code == 403, path
        assert "www-authenticate" not in r.headers  # no prompt to brute-force


def test_admin_refuses_signed_in_non_owner(env):
    c, *_ = env(owner_gate=True)
    sign_in(c)  # asha@example.com
    assert c.get("/admin", headers=ADMIN).status_code == 403


def test_admin_needs_owner_session_and_password(env):
    c, _, oauth, _, _ = env(owner_gate=True)
    oauth.next = Identity("google", "o1", OWNER, "Owner", None)
    sign_in(c)
    assert c.get("/admin").status_code == 401  # owner, but no password
    assert c.get("/admin", headers=ADMIN).status_code == 200
    assert c.get("/admin/usage", headers=ADMIN).status_code == 200


def test_admin_shows_owner_sign_in_page_and_returns_to_admin(env):
    c, _, oauth, _, _ = env(owner_gate=True)
    page = c.get("/admin")
    assert page.status_code == 403 and "text/html" in page.headers["content-type"]
    assert f"/auth/google/login?accept={VERSION}&amp;next=/admin" in page.text
    oauth.next = Identity("google", "o1", OWNER, "Owner", None)
    r = c.get(f"/auth/google/login?accept={VERSION}&next=/admin", follow_redirects=False)
    r = c.get(r.headers["location"], follow_redirects=False)  # fake provider -> callback
    assert r.headers["location"] == "/admin"


def test_login_next_only_allows_admin_paths(env):
    c, _, oauth, _, _ = env(owner_gate=True)
    for bad in ("https://evil.example", "//evil.example", "/admin@evil", "/\\evil"):
        r = c.get(f"/auth/google/login?accept={VERSION}&next={bad}", follow_redirects=False)
        r = c.get(r.headers["location"], follow_redirects=False)
        assert r.headers["location"] == "/", bad


def test_admin_sign_out_closes_admin(env):
    c, _, oauth, _, _ = env(owner_gate=True)
    oauth.next = Identity("google", "o1", OWNER, "Owner", None)
    sign_in(c)
    page = c.get("/admin", headers=ADMIN)
    assert "action='/admin/logout'" in page.text
    r = c.post("/admin/logout", headers=ADMIN, follow_redirects=False)
    assert r.status_code == 303
    assert c.get("/admin", headers=ADMIN).status_code == 403


def test_admin_emails_separate_from_owner_mailbox(env):
    c, _, oauth, _, _ = env(owner_gate=True, admin_emails="me@gmail.example, Ops@x.example")
    oauth.next = Identity("google", "m1", "me@gmail.example", "Me", None)
    sign_in(c)
    assert c.get("/admin", headers=ADMIN).status_code == 200
    c.post("/admin/logout", headers=ADMIN)
    oauth.next = Identity("google", "o1", OWNER, "Owner", None)
    sign_in(c)  # OWNER_EMAIL alone no longer opens admin once ADMIN_EMAILS is set
    assert c.get("/admin", headers=ADMIN).status_code == 403


def test_quota_released_when_the_model_times_out(env):
    import time

    c, access, agent, uid = approved_client(env, limit=1, chat_timeout_s=0.2)

    class Slow:
        def run(self, question, snapshot=None):
            time.sleep(0.5)
            return AgentAnswer(text="late", citations=[], findings=[], fixes=[], trace=[])

    agent.run = Slow().run
    assert c.post("/api/chat", json={"question": "x"}).status_code == 503
    from cra.access.routes import today

    assert access.used_today(uid, today()) == 0  # the timeout gave the question back


def test_owner_emails_for_access_requests_are_capped_per_day(env):
    c, access, oauth, mail, agent = env(access_request_emails_per_day=1)
    sign_in(c)
    assert request_access(c).status_code == 200
    owner_mails = [m for m in mail.sent if m[0] == OWNER]
    assert len(owner_mails) == 1
    oauth.next = Identity("github", "h2", "bo@example.com", "Bo", None)
    c2 = TestClient(c.app, base_url="https://rag.example")
    sign_in(c2)
    assert request_access(c2).status_code == 200  # still recorded for /admin
    assert len([m for m in mail.sent if m[0] == OWNER]) == 1
    assert len(access.pending_requests()) == 2


class SteppingAgent:
    """Reports a step every 0.1 s for 2 s, like an agent making model calls."""

    def __init__(self):
        self.steps = 0

    def run(self, question, snapshot=None, on_event=None):
        import time

        for i in range(20):
            if on_event is not None:
                on_event({"type": "step", "text": f"step {i}"})
            self.steps += 1
            time.sleep(0.1)
        return AgentAnswer(text="done", citations=[], findings=[], fixes=[], trace=[])


def test_timed_out_chat_stops_the_agent_at_its_next_step(env):
    import time

    c, access, agent, uid = approved_client(env, chat_timeout_s=0.3)
    slow = SteppingAgent()
    agent.run = slow.run
    assert c.post("/api/chat", json={"question": "x"}).status_code == 503
    time.sleep(0.8)
    assert slow.steps <= 5  # stopped soon after the timeout, not all 20 model calls


def test_closed_stream_stops_the_agent(env):
    import time

    c, access, agent, uid = approved_client(env)
    slow = SteppingAgent()
    agent.run = slow.run
    with c.stream("POST", "/api/chat/stream", json={"question": "x"}) as r:
        for line in r.iter_lines():
            if line.startswith("data:"):
                break  # the browser goes away after the first event
    time.sleep(2.5)  # the whole run would take 2 s
    assert slow.steps <= 5
