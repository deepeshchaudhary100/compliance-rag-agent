"""Sign-in, access requests, owner decisions, the admin page and per-user quotas."""

import html
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import quote

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse, Response
from pydantic import BaseModel, Field
from slowapi.util import get_remote_address

from cra.access.mailer import Mailer
from cra.access.oauth import OAuthError
from cra.access.store import AccessStore, Decision, User
from cra.access.tokens import make_token, read_token
from cra.config import Settings
from cra.logging import get_logger

log = get_logger("cra.access")
STATIC = Path(__file__).resolve().parents[1] / "api" / "static"
QUOTA_RESET = "It resets at 05:30 IST (midnight UTC)."
STATUS_MESSAGES = {
    "new": "Request access to use the live agent.",
    "pending": "Your access request is waiting for approval.",
    "rejected": "Your access request was not approved.",
    "revoked": "Your access has been revoked.",
}


def today():
    return datetime.now(UTC).date()


@dataclass(frozen=True)
class Caller:
    kind: Literal["admin", "user", "anonymous"]
    user: User | None = None
    via: Literal["session", "token", "basic", "none"] = "session"


class TokenBody(BaseModel):
    name: str = Field(min_length=1, max_length=60)


class AccessRequestBody(BaseModel):
    company: str = Field(min_length=1, max_length=100)
    role: str = Field(min_length=1, max_length=100)
    purpose: str = Field(min_length=20, max_length=500)


EXPIRED_LINK_HTML = (
    "<p>The request is still waiting. Decide it on the <a href='/admin'>admin page</a>.</p>"
)


def _provider_name(provider: str) -> str:
    return {"google": "Google", "github": "GitHub"}.get(provider, provider)


class AdminSignInRequired(Exception):
    """Admin page opened without the owner's sign-in; answered with a sign-in page."""


_ADMIN_NEXT = re.compile(r"^/admin(/[a-z]+)*$")


def check_origin(settings: Settings, request: Request) -> None:
    """Refuse browser POSTs from other sites (cookies are SameSite=Lax as a second layer)."""
    origin = request.headers.get("origin")
    if not settings.public_url or not origin:
        return
    if origin == "null" and request.headers.get("sec-fetch-site") == "same-origin":
        return  # same-origin form under a strict Referrer-Policy; the browser vouches for it
    if origin.rstrip("/") != settings.public_url.rstrip("/"):
        raise HTTPException(403, "Cross-site request refused.")


def _base_url(settings: Settings, request: Request) -> str:
    return (settings.public_url or str(request.base_url)).rstrip("/")


def _page(title: str, body: str, status: int = 200) -> HTMLResponse:
    return HTMLResponse(
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        f"<title>{html.escape(title)}</title><link rel='stylesheet' href='/static/styles.css'>"
        f"</head><body class='plain'><main class='doc'><h1>{html.escape(title)}</h1>{body}"
        "<p><a href='/'>Back to the app</a></p></main></body></html>",
        status_code=status,
    )


def user_json(user: User, used: int, consented: bool) -> dict:
    return {
        "id": user.id,
        "email": user.email,
        "name": user.name,
        "avatar_url": user.avatar_url,
        "provider": user.provider,
        "status": user.status,
        "daily_limit": user.daily_limit,
        "used_today": used,
        "remaining": user.remaining(used),
        "needs_consent": not consented,
    }


def install(
    app: FastAPI,
    settings: Settings,
    get_access: Callable[[], AccessStore],
    mailer: Mailer,
    oauth,
    secret: str,
    require_admin,
) -> Callable[..., Caller | None]:
    """Register the access routes; return resolve_caller(request, admin_ok, required)."""

    def session_user(request: Request) -> User | None:
        uid = request.session.get("uid")
        return get_access().get_user(uid) if isinstance(uid, int) else None

    def approved(user: User, via: str) -> Caller:
        if user.status != "approved":
            raise HTTPException(403, STATUS_MESSAGES.get(user.status, "No access."))
        if not get_access().has_consent(user.id, settings.terms_version):
            raise HTTPException(403, "Sign in again to accept the updated Terms.")
        return Caller("user", user, via)

    def resolve_caller(request: Request, admin_ok: bool, required: bool = True) -> Caller | None:
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() == "bearer":
            # A personal API token carries no cookie, so there is no cross-site request to
            # forge and the Origin check does not apply.
            user = get_access().user_for_token(token.strip())
            if user is None:
                raise HTTPException(401, "Invalid or revoked API token.")
            return approved(user, "token")
        check_origin(settings, request)
        if admin_ok:
            return Caller("admin", via="basic")
        user = session_user(request)
        if user is not None:
            return approved(user, "session")
        if settings.allow_anonymous and not (
            settings.basic_auth_user and settings.basic_auth_password
        ):
            return Caller("anonymous")
        if not required:
            return None
        if oauth.providers:
            raise HTTPException(401, "Sign in to use the live agent.")
        if settings.basic_auth_user and settings.basic_auth_password:
            # No sign-in providers yet: let the browser ask for the owner's password.
            raise HTTPException(401, "Authentication required", {"WWW-Authenticate": "Basic"})
        raise HTTPException(
            401,
            "Authentication is not configured: set BASIC_AUTH_USER and BASIC_AUTH_PASSWORD, "
            "or ALLOW_ANONYMOUS=true for local use",
        )

    def notify_owner(request: Request, user: User, rid: int, body: AccessRequestBody) -> None:
        if not settings.owner_email:
            return
        base = _base_url(settings, request)
        approve = f"{base}/admin/decide?token={make_token(secret, rid, 'approve')}"
        reject = f"{base}/admin/decide?token={make_token(secret, rid, 'reject')}"
        mailer.send(
            settings.owner_email,
            f"Access request from {user.name} <{user.email}> via {_provider_name(user.provider)}",
            f"{user.name} <{user.email}> (signed in with {_provider_name(user.provider)}) "
            "asks for access.\n\n"
            f"Company: {body.company}\nRole: {body.role}\nPurpose: {body.purpose}\n\n"
            f"Approve: {approve}\n\nReject: {reject}\n\n"
            f"Both links open a confirm page and expire in 48 hours.\n"
            f"All requests: {base}/admin\n",
        )

    def notify_applicant(request: Request, user: User) -> None:
        base = _base_url(settings, request)
        if user.status == "approved":
            limit = (
                "no daily limit"
                if user.daily_limit is None
                else (f"{user.daily_limit} questions a day")
            )
            mailer.send(
                user.email,
                "Your access to the Compliance RAG Agent is approved",
                f"Hi {user.name},\n\nYour access is approved ({limit}). Sign in at {base}\n\n"
                "This is a personal research tool: answers are not legal, audit or compliance "
                f"advice. Terms: {base}/terms\n",
            )
        else:
            mailer.send(
                user.email,
                "Your access request was not approved",
                f"Hi {user.name},\n\nThanks for your interest. Your request for access to the "
                "Compliance RAG Agent was not approved this time. You can still use the public "
                f"demo at {base}\n",
            )

    # --- public pages -----------------------------------------------------

    @app.get("/terms", include_in_schema=False)
    def terms():
        return FileResponse(STATIC / "terms.html")

    @app.get("/privacy", include_in_schema=False)
    def privacy():
        return FileResponse(STATIC / "privacy.html")

    # --- sign-in ----------------------------------------------------------

    @app.get("/auth/{provider}/login")
    async def auth_login(
        request: Request, provider: str, accept: str | None = None, next: str | None = None
    ):
        if provider not in oauth.providers:
            raise HTTPException(404, "Unknown sign-in provider")
        if accept != settings.terms_version:
            raise HTTPException(400, "Accept the Terms and Privacy Policy to sign in.")
        request.session["consent"] = settings.terms_version
        # Only same-site admin paths: never an open redirect.
        if next and _ADMIN_NEXT.match(next):
            request.session["next"] = next
        else:
            request.session.pop("next", None)
        if settings.public_url:
            redirect_uri = f"{settings.public_url.rstrip('/')}/auth/{provider}/callback"
        else:
            redirect_uri = str(request.url_for("auth_callback", provider=provider))
        return await oauth.login(request, provider, redirect_uri)

    @app.get("/auth/{provider}/callback", name="auth_callback")
    async def auth_callback(request: Request, provider: str):
        if provider not in oauth.providers:
            raise HTTPException(404, "Unknown sign-in provider")
        ip = get_remote_address(request)
        if request.session.pop("consent", None) != settings.terms_version:
            return RedirectResponse("/?error=" + quote("Accept the Terms to sign in."), 303)
        try:
            ident = await oauth.identity(request, provider)
        except OAuthError as exc:
            get_access().log("anonymous", "sign_in_failed", f"{provider}: {exc}", ip)
            return RedirectResponse("/?error=" + quote(str(exc)), 303)
        access = get_access()
        user = access.upsert_user(
            ident.provider, ident.sub, ident.email, ident.name, ident.avatar_url
        )
        access.record_consent(
            user.id, settings.terms_version, ip, request.headers.get("user-agent")
        )
        access.log(f"user:{user.id}", "sign_in", provider, ip)
        next_path = request.session.get("next")
        request.session.clear()
        request.session["uid"] = user.id
        if not (isinstance(next_path, str) and _ADMIN_NEXT.match(next_path)):
            next_path = "/"
        return RedirectResponse(next_path, 303)

    @app.exception_handler(AdminSignInRequired)
    async def admin_sign_in(request: Request, exc: AdminSignInRequired):
        esc = html.escape
        path = request.url.path if _ADMIN_NEXT.match(request.url.path) else "/admin"
        links = "".join(
            f"<p><a class='button' href='/auth/{esc(p)}/login?accept="
            f"{esc(settings.terms_version)}&amp;next={esc(path)}'>Sign in with "
            f"{esc(_provider_name(p))}</a></p>"
            for p in oauth.providers
        )
        body = (
            "<p>This page is for the site owner. Sign in with the owner account; "
            "the admin password is asked after that. Forgot it? After signing in, open "
            "<a href='/admin/forgot'>/admin/forgot</a> for a reset link by email.</p>"
            f"{links}<p><small>Signing in means you accept the "
            "<a href='/terms'>Terms</a> and <a href='/privacy'>Privacy Policy</a>."
            "</small></p>"
        )
        return _page("Owner sign-in", body, 403)

    @app.post("/admin/logout", include_in_schema=False)
    def admin_logout(request: Request):
        check_origin(settings, request)
        request.session.clear()
        return RedirectResponse("/", 303)

    @app.post("/auth/logout")
    def auth_logout(request: Request):
        check_origin(settings, request)
        request.session.clear()
        return {"ok": True}

    def session_owner(request: Request) -> User:
        who = resolve_caller(request, admin_ok=False)
        if who.via != "session":
            raise HTTPException(403, "Manage API tokens from the website, signed in.")
        return who.user

    @app.get("/api/tokens")
    def list_tokens(request: Request):
        user = session_owner(request)
        return {"tokens": [vars(t) for t in get_access().list_tokens(user.id)]}

    @app.post("/api/tokens")
    def create_token(request: Request, body: TokenBody):
        user = session_owner(request)
        try:
            token, info = get_access().create_token(user.id, body.name)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        get_access().log(
            f"user:{user.id}",
            "token_create",
            f"{info.id}:{info.prefix}",
            get_remote_address(request),
        )
        return {**vars(info), "token": token}

    # POST alias: the OCI WAF's recommended rules allow only GET, HEAD, POST and OPTIONS,
    # so the website's DELETE was refused before it reached the app.
    @app.post("/api/tokens/{token_id}/revoke", status_code=204)
    @app.delete("/api/tokens/{token_id}", status_code=204)
    def revoke_token(request: Request, token_id: int):
        user = session_owner(request)
        if not get_access().revoke_token(user.id, token_id):
            raise HTTPException(404, "No such token")
        get_access().log(
            f"user:{user.id}", "token_revoke", str(token_id), get_remote_address(request)
        )
        return Response(status_code=204)

    @app.get("/api/me")
    def me(request: Request):
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() == "bearer":
            # `cra-mcp --check` and scripts test their token here: the account behind it,
            # whatever its status, so a pending or rejected account is reported, not hidden.
            user = get_access().user_for_token(token.strip())
            if user is None:
                raise HTTPException(401, "Invalid or revoked API token.")
        else:
            user = session_user(request)
        payload = {
            "user": None,
            "providers": oauth.providers,
            "terms_version": settings.terms_version,
        }
        if user is not None:
            access = get_access()
            payload["user"] = user_json(
                user,
                access.used_today(user.id, today()),
                access.has_consent(user.id, settings.terms_version),
            )
            if user.status == "rejected":
                allowed, after = access.reapply_window(user.id)
                payload["user"]["reapply"] = {"allowed": allowed, "after": after}
        return payload

    @app.post("/api/access-request")
    def access_request(request: Request, body: AccessRequestBody):
        check_origin(settings, request)
        user = session_user(request)
        if user is None:
            raise HTTPException(401, "Sign in first.")
        access = get_access()
        if user.status == "rejected":
            allowed, after = access.reapply_window(user.id)
            if not allowed:
                msg = (
                    f"You can request again after {after}."
                    if after
                    else ("No more requests are possible for this account.")
                )
                raise HTTPException(409, msg)
        elif user.status != "new":
            raise HTTPException(409, STATUS_MESSAGES.get(user.status, "Already approved."))
        rid = access.create_request(
            user.id, body.company.strip(), body.role.strip(), body.purpose.strip()
        )
        access.log(
            f"user:{user.id}", "access_requested", f"request:{rid}", get_remote_address(request)
        )
        if access.count_log("access_requested", today()) <= settings.access_request_emails_per_day:
            notify_owner(request, user, rid, body)
        else:
            access.log("system", "owner_email_skipped", f"request:{rid}")
        return {"status": "pending"}

    # --- owner decisions --------------------------------------------------

    def decide(request: Request, rid: int, action: str, via: str) -> Decision | None:
        access = get_access()
        decision = access.decide(rid, action, via=via)
        if decision is None:
            return None
        access.log(f"owner:{via}", action, f"request:{rid}", get_remote_address(request))
        notify_applicant(request, decision.user)
        return decision

    @app.get("/admin/decide")
    def decide_confirm(request: Request, token: str = ""):
        parsed = read_token(secret, token)
        if parsed is None:
            return _page("Link expired or invalid", EXPIRED_LINK_HTML, 400)
        rid, action = parsed
        access = get_access()
        req = access.get_request(rid)
        if req is None or req.status != "pending":
            return _page("Already decided", "<p>This request was already decided.</p>")
        user = access.get_user(req.user_id)
        esc = html.escape
        body = (
            f"<p><strong>{esc(user.name)}</strong> &lt;{esc(user.email)}&gt;<br>"
            f"Signed in with {esc(_provider_name(user.provider))}<br>"
            f"{esc(req.company)} · {esc(req.role)}</p><blockquote>{esc(req.purpose)}"
            f"</blockquote><form method='post' action='/admin/decide'>"
            f"<input type='hidden' name='token' value='{esc(token)}'>"
            f"<button type='submit'>Confirm: {esc(action)}</button></form>"
        )
        return _page(f"{action.capitalize()} access request?", body)

    @app.post("/admin/decide")
    def decide_by_token(request: Request, token: Annotated[str, Form()]):
        check_origin(settings, request)
        parsed = read_token(secret, token)
        if parsed is None:
            return _page("Link expired or invalid", EXPIRED_LINK_HTML, 400)
        rid, action = parsed
        if decide(request, rid, action, "email") is None:
            return _page("Already decided", "<p>This request was already decided.</p>")
        return _page(
            "Done", f"<p>Request {rid}: {html.escape(action)}d. The applicant was emailed.</p>"
        )

    # --- admin page -------------------------------------------------------

    @app.get("/admin", include_in_schema=False)
    def admin_page(request: Request, _: None = require_admin):
        access = get_access()
        esc = html.escape
        users = {u.id: u for u in access.list_users()}
        rows = []
        for r in access.pending_requests():
            u = users.get(r.user_id)
            rows.append(
                f"<tr><td>{esc(u.name)}<br><small>{esc(u.email)} · "
                f"{esc(_provider_name(u.provider))}</small></td>"
                f"<td>{esc(r.company)}<br><small>{esc(r.role)}</small></td>"
                f"<td>{esc(r.purpose)}</td><td>{esc(r.created_at)}</td><td>"
                f"<form method='post' action='/admin/requests/{r.id}'>"
                "<button name='action' value='approve'>Approve</button> "
                "<button name='action' value='reject' class='secondary'>Reject</button>"
                "</form></td></tr>"
            )
        pending = (
            "<table><thead><tr><th>User</th><th>Company</th><th>Purpose</th><th>When</th>"
            f"<th></th></tr></thead><tbody>{''.join(rows)}</tbody></table>"
            if rows
            else "<p>No pending requests.</p>"
        )
        urows = []
        day = today()
        for u in users.values():
            limit = "" if u.daily_limit is None else str(u.daily_limit)
            toggle = "revoke" if u.status == "approved" else "approve"
            urows.append(
                f"<tr><td>{esc(u.name)}<br><small>{esc(u.email)} · "
                f"{esc(_provider_name(u.provider))}</small></td>"
                f"<td>{esc(u.status)}</td><td>{access.used_today(u.id, day)}</td><td>"
                f"<form method='post' action='/admin/users/{u.id}' class='inline'>"
                f"<input name='daily_limit' value='{limit}' size='4' placeholder='∞'>"
                "<button name='action' value='limit' class='secondary'>Set limit</button> "
                f"<button name='action' value='{toggle}'>{toggle.capitalize()}</button>"
                "</form></td></tr>"
            )
        log_rows = "".join(
            f"<tr><td>{esc(e['ts'])}</td><td>{esc(e['actor'])}</td><td>{esc(e['action'])}</td>"
            f"<td>{esc(e['target'] or '')}</td><td>{esc(e['ip'] or '')}</td></tr>"
            for e in access.recent_log(30)
        )
        body = (
            "<form method='post' action='/admin/logout' class='inline'>"
            "<button class='secondary'>Sign out</button></form> "
            "<p><a href='/admin/usage'>Model usage and costs →</a></p>"
            f"<h2>Pending requests</h2>{pending}"
            "<h2>Users</h2><table><thead><tr><th>User</th><th>Status</th><th>Used today</th>"
            f"<th>Daily limit (empty = none)</th></tr></thead><tbody>{''.join(urows)}</tbody>"
            "</table><h2>Recent activity</h2><table><thead><tr><th>When</th><th>Who</th>"
            f"<th>What</th><th>Target</th><th>IP</th></tr></thead><tbody>{log_rows}</tbody></table>"
        )
        return _page("Admin", body)

    @app.post("/admin/requests/{rid}", include_in_schema=False)
    def admin_decide(
        request: Request,
        rid: int,
        action: Annotated[Literal["approve", "reject"], Form()],
        _: None = require_admin,
    ):
        check_origin(settings, request)
        decide(request, rid, action, "admin")
        return RedirectResponse("/admin", 303)

    @app.post("/admin/users/{uid}", include_in_schema=False)
    def admin_user(
        request: Request,
        uid: int,
        action: Annotated[Literal["approve", "revoke", "limit"], Form()],
        daily_limit: Annotated[str, Form()] = "",
        _: None = require_admin,
    ):
        check_origin(settings, request)
        access = get_access()
        if access.get_user(uid) is None:
            raise HTTPException(404, "No such user")
        if action == "limit":
            raw = daily_limit.strip()
            if raw and not (raw.isdigit() and int(raw) <= 10_000):
                raise HTTPException(400, "Daily limit must be a whole number up to 10000.")
            access.update_user(uid, daily_limit=int(raw) if raw else None)
            target = f"user:{uid} limit={raw or 'none'}"
        else:
            access.update_user(uid, status="approved" if action == "approve" else "revoked")
            target = f"user:{uid}"
        access.log("owner:admin", action, target, get_remote_address(request))
        return RedirectResponse("/admin", 303)

    return resolve_caller
