"""Uploading, listing, deleting and asking about your own documents over HTTP."""

import pytest
from fastapi.testclient import TestClient

from cra.access.oauth import Identity
from cra.access.store import AccessStore
from cra.agent.agent import AgentAnswer
from cra.api.app import create_app
from cra.config import Settings
from cra.llm.fakes import FakeEmbedder
from cra.tenant.docs import DocStore
from tests.api.test_access_flow import ADMIN, OWNER, VERSION, FakeOAuth, FakeStore, Mail

POLICY = b"# Logging policy\nAudit logs are retained for 400 days.\n"


class RecordingAgent:
    def __init__(self):
        self.docs = "unset"

    def run(self, question, snapshot=None, docs=None):
        self.docs = docs
        return AgentAnswer(text="ok", citations=[], findings=[], fixes=[], trace=[])


@pytest.fixture
def env(tmp_path):
    s = Settings(
        _env_file=None,
        data_dir=tmp_path,
        basic_auth_user="admin",
        basic_auth_password="pw",
        owner_email=OWNER,
        session_secret="test-secret",
        public_url="https://rag.example",
        terms_version=VERSION,
    )
    access = AccessStore(tmp_path / "app.db", owner_email=OWNER)
    docs = DocStore(tmp_path / "docs.db", FakeEmbedder())
    oauth, agent = FakeOAuth(), RecordingAgent()
    app = create_app(
        settings=s,
        store=FakeStore(),
        agent_factory=lambda: agent,
        access_store=access,
        mailer=Mail(),
        oauth=oauth,
        doc_store=docs,
    )

    def client_for(email, sub):
        oauth.next = Identity("google", sub, email, email.split("@")[0], None)
        c = TestClient(app, base_url="https://rag.example")
        assert c.get(f"/auth/google/login?accept={VERSION}").status_code == 200
        uid = c.get("/api/me").json()["user"]["id"]
        access.update_user(uid, status="approved")
        return c

    return client_for, docs, agent, app


def upload(c, name="policy.md", data=POLICY):
    return c.post("/api/docs", files={"file": (name, data, "text/markdown")})


def test_upload_list_delete(env):
    client_for, *_ = env
    c = client_for("asha@example.com", "a")
    r = upload(c)
    assert r.status_code == 200, r.text
    doc = r.json()
    assert doc["name"] == "policy.md" and doc["chunks"] == 1
    assert [d["id"] for d in c.get("/api/docs").json()["docs"]] == [doc["id"]]
    assert c.delete(f"/api/docs/{doc['id']}").status_code == 204
    assert c.get("/api/docs").json()["docs"] == []
    # The website deletes with POST (the WAF in front of the app drops DELETE).
    doc = upload(c).json()
    assert c.post(f"/api/docs/{doc['id']}/delete").status_code == 204
    assert c.get("/api/docs").json()["docs"] == []


def test_other_user_cannot_list_or_delete(env):
    client_for, *_ = env
    a = client_for("asha@example.com", "a")
    b = client_for("ravi@example.com", "b")
    doc = upload(a).json()
    assert b.get("/api/docs").json()["docs"] == []
    assert b.delete(f"/api/docs/{doc['id']}").status_code == 404
    assert b.post(f"/api/docs/{doc['id']}/delete").status_code == 404
    assert len(a.get("/api/docs").json()["docs"]) == 1


def test_refused_upload_is_400_with_reason(env):
    client_for, *_ = env
    c = client_for("asha@example.com", "a")
    r = upload(c, name="x.exe", data=b"MZ")
    assert r.status_code == 400 and "PDF" in r.json()["detail"]


def test_needs_a_signed_in_user(env):
    _, _, _, app = env
    anon = TestClient(app, base_url="https://rag.example")
    assert anon.get("/api/docs").status_code == 401
    admin = TestClient(app, base_url="https://rag.example", headers=ADMIN)
    r = admin.post("/api/docs", files={"file": ("p.md", POLICY, "text/markdown")})
    assert r.status_code == 403


def test_cross_site_upload_refused(env):
    client_for, *_ = env
    c = client_for("asha@example.com", "a")
    r = c.post(
        "/api/docs",
        files={"file": ("p.md", POLICY, "text/markdown")},
        headers={"Origin": "https://evil.example"},
    )
    assert r.status_code == 403


def test_chat_passes_only_the_callers_documents(env):
    client_for, docs, agent, _ = env
    a = client_for("asha@example.com", "a")
    b = client_for("ravi@example.com", "b")
    upload(a)
    assert a.post("/api/chat", json={"question": "log retention?"}).status_code == 200
    assert [h.chunk.text for h in agent.docs.search("audit logs retained", 3)]
    assert b.post("/api/chat", json={"question": "log retention?"}).status_code == 200
    assert agent.docs is None  # no documents: nothing extra to search


def test_signed_in_owner_whose_browser_also_sends_admin_basic_auth_sees_their_docs(env):
    # After opening /admin/usage the browser sends the Basic credentials on every request
    # to the site; /api/docs then answered 403 (an admin caller has no user) for the
    # signed-in owner.
    client_for, *_ = env
    c = client_for(OWNER, "owner-sub")
    r = c.get("/api/docs", headers=ADMIN)
    assert r.status_code == 200, r.text
    assert (
        c.post(
            "/api/docs", headers=ADMIN, files={"file": ("p.md", POLICY, "text/markdown")}
        ).status_code
        == 200
    )


def test_daily_upload_cap_saves_embedding_quota(env):
    client_for, docs, agent, app = env
    c = client_for("asha@example.com", "a")
    for i in range(3):
        r = upload(c, name=f"p{i}.md")
        assert r.status_code == 200, r.text
        c.post(f"/api/docs/{r.json()['id']}/delete")  # delete and re-upload loop
    for _ in range(7):
        assert upload(c).status_code == 200
        c.post(f"/api/docs/{c.get('/api/docs').json()['docs'][0]['id']}/delete")
    r = upload(c)
    assert r.status_code == 429 and "10 documents a day" in r.json()["detail"]
    other = client_for("bo@example.com", "b")
    assert upload(other).status_code == 200  # the cap is per user
