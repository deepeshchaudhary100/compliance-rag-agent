"""Google (OpenID Connect) and GitHub sign-in through Authlib."""

from dataclasses import dataclass

from starlette.requests import Request
from starlette.responses import Response

from cra.config import Settings


class OAuthError(Exception):
    """Sign-in failed or the account has no verified email."""


@dataclass(frozen=True)
class Identity:
    provider: str
    sub: str
    email: str
    name: str
    avatar_url: str | None


def google_identity(info: dict) -> Identity:
    if not info.get("email") or info.get("email_verified") is not True:
        raise OAuthError("Your Google account email is not verified.")
    return Identity(
        provider="google",
        sub=str(info["sub"]),
        email=info["email"],
        name=info.get("name") or info["email"].split("@")[0],
        avatar_url=info.get("picture"),
    )


def github_identity(user: dict, emails: list[dict]) -> Identity:
    primary = next((e for e in emails if e.get("primary")), None)
    if not primary or not primary.get("verified"):
        raise OAuthError("Your GitHub primary email is not verified.")
    return Identity(
        provider="github",
        sub=str(user["id"]),
        email=primary["email"],
        name=user.get("name") or user.get("login") or primary["email"].split("@")[0],
        avatar_url=user.get("avatar_url"),
    )


class AuthlibOAuth:
    def __init__(self, settings: Settings):
        from authlib.integrations.starlette_client import OAuth

        self._oauth = OAuth()
        self.providers: list[str] = []
        if settings.google_client_id and settings.google_client_secret:
            self._oauth.register(
                name="google",
                client_id=settings.google_client_id,
                client_secret=settings.google_client_secret,
                server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
                client_kwargs={"scope": "openid email profile", "code_challenge_method": "S256"},
            )
            self.providers.append("google")
        if settings.github_client_id and settings.github_client_secret:
            self._oauth.register(
                name="github",
                client_id=settings.github_client_id,
                client_secret=settings.github_client_secret,
                authorize_url="https://github.com/login/oauth/authorize",
                access_token_url="https://github.com/login/oauth/access_token",
                api_base_url="https://api.github.com/",
                client_kwargs={"scope": "read:user user:email"},
            )
            self.providers.append("github")

    async def login(self, request: Request, provider: str, redirect_uri: str) -> Response:
        return await self._oauth.create_client(provider).authorize_redirect(request, redirect_uri)

    async def identity(self, request: Request, provider: str) -> Identity:
        from authlib.integrations.base_client.errors import OAuthError as AuthlibError

        client = self._oauth.create_client(provider)
        try:
            token = await client.authorize_access_token(request)
            if provider == "google":
                return google_identity(token.get("userinfo") or {})
            user = (await client.get("user", token=token)).json()
            emails = (await client.get("user/emails", token=token)).json()
        except AuthlibError as exc:
            raise OAuthError(f"Sign-in failed: {exc.error}") from exc
        return github_identity(user, emails if isinstance(emails, list) else [])
