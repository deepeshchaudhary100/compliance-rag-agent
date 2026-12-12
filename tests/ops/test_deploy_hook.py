"""CI tells the VM to deploy at once, proven by a GitHub Actions OIDC token (no secret)."""

import json
import time

import pytest
from authlib.jose import JsonWebKey, jwt
from fastapi.testclient import TestClient

from cra.access.store import AccessStore
from cra.api.app import create_app
from cra.config import Settings
from cra.ops.deploy_hook import GITHUB_ISSUER, GitHubOIDC

REPO = "acme/cra"
AUD = "https://rag.example"
KEY = JsonWebKey.generate_key("RSA", 2048, is_private=True, options={"kid": "k1"})
OTHER = JsonWebKey.generate_key("RSA", 2048, is_private=True, options={"kid": "k1"})


def jwks():
    return {"keys": [KEY.as_dict(is_private=False)]}


def token(key=KEY, **over):
    now = int(time.time())
    claims = {
        "iss": GITHUB_ISSUER,
        "aud": AUD,
        "repository": REPO,
        "ref": "refs/heads/main",
        "event_name": "push",
        "sha": "abc123",
        "run_id": "42",
        "iat": now,
        "nbf": now,
        "exp": now + 300,
    }
    claims.update(over)
    return jwt.encode({"alg": "RS256", "kid": "k1"}, claims, key).decode()


class FakeStore:
    def is_ready(self):
        return True


@pytest.fixture
def client(tmp_path):
    s = Settings(
        _env_file=None,
        data_dir=tmp_path,
        public_url=AUD,
        deploy_repo=REPO,
        basic_auth_user="a",
        basic_auth_password="b",
    )
    app = create_app(
        settings=s,
        store=FakeStore(),
        agent_factory=lambda: None,
        access_store=AccessStore(tmp_path / "app.db"),
        deploy_oidc=GitHubOIDC(fetch_jwks=jwks),
    )
    return TestClient(app, base_url=AUD), tmp_path


def post(c, tok):
    return c.post("/api/deploy-hook", headers={"Authorization": f"Bearer {tok}"})


def test_valid_main_push_token_requests_deploy(client):
    c, data = client
    r = post(c, token())
    assert r.status_code == 202
    req = json.loads((data / "deploy-request").read_text())
    assert req["sha"] == "abc123" and req["run_id"] == "42"


@pytest.mark.parametrize(
    "bad",
    [
        {"repository": "evil/fork"},
        {"ref": "refs/heads/feature"},
        {"event_name": "pull_request"},
        {"aud": "https://other.example"},
        {"iss": "https://evil.example"},
        {"exp": int(time.time()) - 120},  # past the 30 s clock-skew leeway
    ],
)
def test_wrong_claims_refused(client, bad):
    c, data = client
    assert post(c, token(**bad)).status_code == 403
    assert not (data / "deploy-request").exists()


def test_wrong_signature_and_garbage_refused(client):
    c, data = client
    assert post(c, token(key=OTHER)).status_code == 403
    assert post(c, "not-a-jwt").status_code == 403
    assert c.post("/api/deploy-hook").status_code == 401
    assert not (data / "deploy-request").exists()


def test_disabled_without_deploy_repo(tmp_path):
    s = Settings(_env_file=None, data_dir=tmp_path, public_url=AUD, deploy_repo="")
    app = create_app(
        settings=s,
        store=FakeStore(),
        agent_factory=lambda: None,
        access_store=AccessStore(tmp_path / "app.db"),
        deploy_oidc=GitHubOIDC(fetch_jwks=jwks),
    )
    c = TestClient(app, base_url=AUD)
    assert post(c, token()).status_code == 404
