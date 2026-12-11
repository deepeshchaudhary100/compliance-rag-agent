import pytest

from cra.access.oauth import AuthlibOAuth, OAuthError, github_identity, google_identity
from cra.config import Settings


def test_google_identity_verified():
    ident = google_identity(
        {"sub": "g1", "email": "A@x.com", "email_verified": True, "name": "A", "picture": "p"}
    )
    got = (ident.provider, ident.sub, ident.email, ident.avatar_url)
    assert got == ("google", "g1", "A@x.com", "p")


def test_google_identity_unverified_refused():
    with pytest.raises(OAuthError):
        google_identity({"sub": "g1", "email": "a@x.com", "email_verified": False})


def test_github_identity_uses_primary_verified_email():
    user = {"id": 42, "login": "asha", "name": None, "avatar_url": "av"}
    emails = [
        {"email": "old@x.com", "primary": False, "verified": True},
        {"email": "main@x.com", "primary": True, "verified": True},
    ]
    ident = github_identity(user, emails)
    assert (ident.sub, ident.email, ident.name) == ("42", "main@x.com", "asha")


def test_github_identity_unverified_primary_refused():
    user = {"id": 42, "login": "asha"}
    emails = [
        {"email": "main@x.com", "primary": True, "verified": False},
        {"email": "other@x.com", "primary": False, "verified": True},
    ]
    with pytest.raises(OAuthError):
        github_identity(user, emails)


def test_providers_only_when_configured():
    assert AuthlibOAuth(Settings(_env_file=None)).providers == []
    s = Settings(_env_file=None, github_client_id="i", github_client_secret="s")
    assert AuthlibOAuth(s).providers == ["github"]
