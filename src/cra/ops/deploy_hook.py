"""Verify GitHub Actions OIDC tokens so CI can ask the VM to deploy at once.

No shared secret: GitHub signs a short-lived token for the workflow run, and the app
checks the signature against GitHub's published keys and the claims (this repository,
the main branch, a push event, this site as the audience).
"""

import time
from collections.abc import Callable

import httpx
from authlib.jose import JsonWebKey, JsonWebToken
from authlib.jose.errors import JoseError

GITHUB_ISSUER = "https://token.actions.githubusercontent.com"
JWKS_URL = f"{GITHUB_ISSUER}/.well-known/jwks"
_JWT = JsonWebToken(["RS256"])


def _fetch_jwks() -> dict:
    resp = httpx.get(JWKS_URL, timeout=10)
    resp.raise_for_status()
    return resp.json()


class GitHubOIDC:
    def __init__(
        self,
        fetch_jwks: Callable[[], dict] = _fetch_jwks,
        cache_s: float = 3600,
        clock: Callable[[], float] = time.time,
        min_refresh_s: float = 60,
    ):
        self._fetch = fetch_jwks
        self._cache_s = cache_s
        # A token with an unknown key ID asks for a refetch; anyone can send one, so a
        # refetch happens at most this often (GitHub rotates keys far less often).
        self._min_refresh_s = min_refresh_s
        self._clock = clock
        self._keys = None
        self._fetched = 0.0

    def _key_set(self, refresh: bool = False):
        age = self._clock() - self._fetched
        if refresh and self._keys is not None and age < self._min_refresh_s:
            return self._keys
        if refresh or self._keys is None or age > self._cache_s:
            self._keys = JsonWebKey.import_key_set(self._fetch())
            self._fetched = self._clock()
        return self._keys

    def verify(self, token: str, audience: str, repository: str, ref: str) -> dict:
        """Return the claims, or raise ValueError saying what did not match."""
        options = {
            "iss": {"essential": True, "value": GITHUB_ISSUER},
            "aud": {"essential": True, "value": audience},
            "repository": {"essential": True, "value": repository},
            "ref": {"essential": True, "value": ref},
            "event_name": {"essential": True, "value": "push"},
            "exp": {"essential": True},
        }
        for refresh in (False, True):  # GitHub rotates keys: refetch once on a miss
            try:
                claims = _JWT.decode(token, self._key_set(refresh), claims_options=options)
                claims.validate(now=int(self._clock()), leeway=30)
                return dict(claims)
            except JoseError as exc:
                last = exc
                if "kid" not in str(exc).lower() and "key" not in str(exc).lower():
                    break
            except (ValueError, TypeError) as exc:
                # authlib raises ValueError("Key not found") for an unknown key ID: GitHub
                # may have rotated its keys since they were cached, so refetch once.
                if not refresh and "key" in str(exc).lower():
                    last = exc
                    continue
                raise ValueError(f"malformed token: {exc}") from exc
        raise ValueError(str(last))
