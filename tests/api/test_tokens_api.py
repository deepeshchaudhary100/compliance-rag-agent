"""Personal API tokens: created in the browser, used as Bearer by scripts and the MCP server."""

import pytest
from fastapi.testclient import TestClient

from cra.access.oauth import Identity
from cra.access.store import AccessStore
from cra.api.app import create_app
from cra.config import Settings
from tests.api.test_access_flow import OWNER, VERSION, FakeAgent, FakeOAuth, FakeStore, Mail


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
        default_daily_limit=2,
    )
    access = AccessStore(tmp_path / "app.db", owner_email=OWNER, default_limit=2)
    oauth = FakeOAuth()
    app = create_app(
        settings=s,
        store=FakeStore(),
        agent_factory=FakeAgent,
        access_store=access,
        mailer=Mail(),
        oauth=oauth,
    )

    def signed_in(email="asha@example.com", sub="a", approve=True):
        oauth.next = Identity("google", sub, email, "Asha", None)
        c = TestClient(app, base_url="https://rag.example")
        c.get(f"/auth/google/login?accept={VERSION}")
        uid = c.get("/api/me").json()["user"]["id"]
        if approve:
            access.update_user(uid, status="approved")
        return c, uid

    return app, access, signed_in


def bearer(app, token):
    return TestClient(
        app, base_url="https://rag.example", headers={"Authorization": f"Bearer {token}"}
    )


def test_create_use_and_revoke_token(env):
    app, access, signed_in = env
    c, uid = signed_in()
    r = c.post("/api/tokens", json={"name": "my laptop"})
    assert r.status_code == 200, r.text
    token = r.json()["token"]
    listed = c.get("/api/tokens").json()["tokens"]
    assert listed[0]["name"] == "my laptop" and "token" not in listed[0]

    api = bearer(app, token)
    r = api.post("/api/chat", json={"question": "hi"})
    assert r.status_code == 200 and r.json()["remaining"] == 1  # same quota as the browser
    assert api.get("/api/docs").status_code == 200

    assert c.delete(f"/api/tokens/{listed[0]['id']}").status_code == 204
    assert api.post("/api/chat", json={"question": "hi"}).status_code == 401


def test_token_cannot_mint_tokens(env):
    app, _, signed_in = env
    c, _ = signed_in()
    token = c.post("/api/tokens", json={"name": "x"}).json()["token"]
    assert bearer(app, token).post("/api/tokens", json={"name": "y"}).status_code == 403


def test_token_of_revoked_user_stops_working(env):
    app, access, signed_in = env
    c, uid = signed_in()
    token = c.post("/api/tokens", json={"name": "x"}).json()["token"]
    access.update_user(uid, status="revoked")
    assert bearer(app, token).post("/api/chat", json={"question": "hi"}).status_code == 403


def test_unapproved_user_cannot_create_tokens(env):
    _, _, signed_in = env
    c, _ = signed_in(approve=False)
    assert c.post("/api/tokens", json={"name": "x"}).status_code == 403


def test_bad_bearer_is_401(env):
    app, *_ = env
    assert bearer(app, "cra_wrong").post("/api/chat", json={"question": "hi"}).status_code == 401


def test_bearer_skips_origin_check_but_cookie_does_not(env):
    app, _, signed_in = env
    c, _ = signed_in()
    token = c.post("/api/tokens", json={"name": "x"}).json()["token"]
    evil = {"Origin": "https://evil.example"}
    assert c.post("/api/chat", json={"question": "hi"}, headers=evil).status_code == 403
    r = bearer(app, token).post("/api/chat", json={"question": "hi"}, headers=evil)
    assert r.status_code == 200  # no cookie is involved, so there is nothing to forge


def test_the_website_revokes_with_post_because_the_waf_drops_delete(env):
    app, _, signed_in = env
    c, _ = signed_in()
    token = c.post("/api/tokens", json={"name": "phone"}).json()["token"]
    tid = c.get("/api/tokens").json()["tokens"][0]["id"]
    api = bearer(app, token)
    assert api.post("/api/chat", json={"question": "hi"}).status_code == 200
    # Another site cannot revoke it through the user's cookie.
    evil = c.post(f"/api/tokens/{tid}/revoke", headers={"Origin": "https://evil.example"})
    assert evil.status_code == 403
    # A bearer token cannot revoke tokens either (only the signed-in website can).
    assert api.post(f"/api/tokens/{tid}/revoke").status_code == 403
    r = c.post(f"/api/tokens/{tid}/revoke", headers={"Origin": "https://rag.example"})
    assert r.status_code == 204, r.text
    assert c.get("/api/tokens").json()["tokens"] == []
    assert api.post("/api/chat", json={"question": "hi"}).status_code == 401
    assert c.post(f"/api/tokens/{tid}/revoke").status_code == 404  # already revoked


def test_the_ui_uses_only_methods_the_waf_lets_through():
    import re
    from pathlib import Path

    js = (Path(__file__).parents[2] / "src/cra/api/static/app.js").read_text()
    assert not re.search(r'method:\s*"(DELETE|PUT|PATCH)"', js)


def test_me_reports_the_account_behind_a_token(env):
    app, access, signed_in = env
    c, uid = signed_in()
    token = c.post("/api/tokens", json={"name": "cra-mcp"}).json()["token"]
    user = bearer(app, token).get("/api/me").json()["user"]
    assert user["id"] == uid and user["status"] == "approved" and user["remaining"] == 2

    access.update_user(uid, status="rejected")  # reported, so `cra-mcp --check` can say why
    assert bearer(app, token).get("/api/me").json()["user"]["status"] == "rejected"

    r = bearer(app, "cra_not_a_real_token").get("/api/me")
    assert r.status_code == 401 and "revoked" in r.json()["detail"]
    # The website's own call, with no Authorization header, is unchanged.
    assert TestClient(app, base_url="https://rag.example").get("/api/me").json()["user"] is None


def test_a_new_token_is_shown_next_to_the_button_with_a_copy_button():
    """The token used to go to the banner strip above the workbench, a screen above the
    New token button, so people never saw it (Dec 2026)."""
    import re
    from pathlib import Path

    static = Path(__file__).parents[2] / "src/cra/api/static"
    html = (static / "index.html").read_text()
    panel = html[html.index('id="docs-panel"') :]
    panel = panel[: panel.index("</section>")]
    assert panel.index('id="token-btn"') < panel.index('id="token-new"')
    assert panel.index('id="token-new"') < panel.index('id="tokens-list"')

    js = (static / "app.js").read_text()
    handler = js[js.index('$("#token-btn").addEventListener') :]
    handler = handler[: handler.index("\n});")]
    assert "showNewToken(data.token, data.id)" in handler
    assert 'banner("info"' not in handler and not re.search(r"banner\([^)]*token", handler)
    show = js[js.index("function showNewToken") :]
    show = show[: show.index("\n}\n")]
    assert '$("#token-new")' in show and "navigator.clipboard.writeText(token)" in show
    assert "scrollIntoView" in show and "Copy token" in show
    # Revoking the token that is still on show takes it off the page.
    revoke = js[js.index("/revoke`") :]
    revoke = revoke[: revoke.index("renderTokens();")]
    assert "dataset.tokenId === String(t.id)) clearNewToken()" in revoke
