"""HTTP API and static UI."""

import hashlib
import html
import inspect
import json
import secrets
import threading
import time
import uuid
from collections import defaultdict, deque
from collections.abc import Callable
from functools import lru_cache
from pathlib import Path
from typing import Annotated
from urllib.parse import quote

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from starlette.middleware.sessions import SessionMiddleware

from cra.access import routes as access_routes
from cra.access.admin_password import RESET_TTL, AdminPassword
from cra.access.store import AccessStore
from cra.access.totp import TwoFactor, otpauth_uri
from cra.agent.agent import Agent
from cra.audit.fixes import propose_fix
from cra.audit.rules import audit
from cra.audit.snapshot import Snapshot, SnapshotError, load_snapshot
from cra.config import Settings, get_settings
from cra.crosswalk import Crosswalk
from cra.logging import configure_logging, get_logger, request_id_var

STATIC = Path(__file__).parent / "static"
# Linked from index.html with ?v=<content hash>, so a new image busts browser caches.
VERSIONED_ASSETS = ("styles.css", "immersive.css", "app.js", "immersive.js")


class RevalidatedStatic(StaticFiles):
    """Static files that browsers revalidate (ETag -> 304) instead of guessing a lifetime.

    Without Cache-Control, Safari (iOS above all) keeps serving an old styles.css after a
    deploy. Fonts never change under the same name, so they are cached for a week.
    """

    def file_response(self, full_path, *args, **kwargs):
        response = super().file_response(full_path, *args, **kwargs)
        if "/fonts/" in str(full_path).replace("\\", "/"):
            response.headers["Cache-Control"] = "public, max-age=604800"
        else:
            response.headers["Cache-Control"] = "no-cache"
        return response


def versioned_index(static: Path = STATIC) -> str:
    html = (static / "index.html").read_text()
    for name in VERSIONED_ASSETS:
        path = static / name
        if path.exists():
            v = hashlib.sha256(path.read_bytes()).hexdigest()[:10]
            html = html.replace(f'"/static/{name}"', f'"/static/{name}?v={v}"')
    return html


DEMO_SNAPSHOT = Path(__file__).resolve().parents[3] / "samples" / "gcp_snapshot_demo.json"
MAX_UPLOAD = 2 * 1024 * 1024
RATE_LIMITED = "The model is rate-limited, try again in a minute"
DAILY_QUOTA = "The model's free daily quota is used up; try again tomorrow"
BUSY = "The model is busy and did not answer in time; please try again in a minute"
MAX_FAILED_LOGINS = 10
FAILED_LOGIN_WINDOW = 300  # seconds
OTP_SESSION_S = 12 * 3600  # an authenticator code is asked again after this
NOT_READY = "Index not built; run make ingest"
AUTH_NOT_CONFIGURED = (
    "Authentication is not configured: set BASIC_AUTH_USER and BASIC_AUTH_PASSWORD, "
    "or ALLOW_ANONYMOUS=true for local use"
)

log = get_logger("cra.api")


class ChatCancelled(Exception):
    """The caller stopped waiting (timeout or closed stream); the agent run stops."""


class ChatRequest(BaseModel):
    question: str = Field(min_length=1, max_length=2000)
    use_demo_snapshot: bool = False
    snapshot: dict | None = None


def _demo() -> Snapshot:
    return load_snapshot(DEMO_SNAPSHOT)


def _parse(raw: str | bytes) -> Snapshot:
    try:
        return load_snapshot(raw)
    except SnapshotError as exc:
        raise HTTPException(400, str(exc)) from exc


def _pipeline(settings, store) -> dict:
    """Where embedding+indexing and the eval stand, for /admin/usage and its buttons."""
    from datetime import UTC, datetime, timedelta

    index_dir, eval_dir = settings.index_dir, settings.data_dir / "eval"
    embedded = total = None
    fresh = False
    try:
        prog = json.loads((index_dir / "progress.json").read_text())
        embedded, total = int(prog["embedded"]), int(prog["total"])
        updated = datetime.fromisoformat(prog.get("updated_at", "1970-01-01T00:00:00+00:00"))
        fresh = datetime.now(UTC) - updated < timedelta(minutes=10)
    except (OSError, ValueError, KeyError, TypeError):
        pass
    try:
        ready = store.is_ready()
    except Exception:  # noqa: BLE001 - status must render without the index
        ready = False
    queued = (settings.raw_dir / "reindex-requested").exists()
    partial = (index_dir / "partial.json").exists()
    index_done = (
        ready and not partial and not queued and (total is None or (embedded or 0) >= total)
    )
    if index_done:
        index_state = "complete"
    elif queued:
        index_state = "starting (within a minute)"
    elif fresh:
        index_state = "embedding now"
    else:
        index_state = "incomplete: waiting for the embedding quota (resets 08:00 UTC)"

    try:
        questions = sum(
            1 for line in Path("eval/golden.jsonl").read_text().splitlines() if line.strip()
        )
    except OSError:
        questions = 0
    ckpt = eval_dir / "checkpoint.jsonl"
    scored = 0
    if ckpt.exists():
        scored = sum(
            1
            for line in ckpt.read_text().splitlines()
            if line.strip() and not line.startswith('{"key": "retrieval')
        )
    running = (eval_dir / "running").exists()
    starting = (eval_dir / "start-now").exists()
    try:
        res = json.loads((eval_dir / "results.json").read_text())
        valid = res.get("dense_fallbacks", 1) == 0 and res.get("metric_version", 1) >= 2
    except (OSError, ValueError, AttributeError):
        valid = False
    eval_done = (
        index_done
        and valid
        and not running
        and not ckpt.exists()
        and not (eval_dir / "run-requested").exists()
    )
    if running:
        eval_state = "running now"
    elif starting:
        eval_state = "starting (within a minute)"
    elif not index_done:
        eval_state = "waiting for the index to be complete"
    elif ckpt.exists():
        eval_state = "paused (models out of quota); resumes at the next hourly check"
    elif eval_done:
        eval_state = "complete"
    else:
        eval_state = "not run on the current index yet"
    return {
        "embedded": embedded,
        "total": total,
        "index_done": index_done,
        "index_state": index_state,
        "can_index": not index_done and not queued and not fresh,
        "scored": scored,
        "questions": questions,
        "eval_done": eval_done,
        "eval_state": eval_state,
        "can_eval": index_done and not eval_done and not running and not starting,
    }


def create_app(
    settings: Settings | None = None,
    store=None,
    agent_factory: Callable[[], Agent] | None = None,
    access_store: AccessStore | None = None,
    mailer=None,
    oauth=None,
    doc_store=None,
    deploy_oidc=None,
) -> FastAPI:
    settings = settings or get_settings()
    configure_logging()

    if store is None:
        from cra.agent.factory import build_store

        store = build_store(settings)
    if agent_factory is None:
        from cra.agent.factory import build_agent

        agent_factory = lru_cache(maxsize=1)(lambda: build_agent(settings, store))

    app = FastAPI(
        title="Compliance RAG Agent",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    if mailer is None:
        from cra.access.mailer import build_mailer

        mailer = build_mailer(settings)
    if oauth is None:
        from cra.access.oauth import AuthlibOAuth

        oauth = AuthlibOAuth(settings)

    @lru_cache(maxsize=1)
    def get_access() -> AccessStore:
        # Built on first use, so endpoints that never touch users never create the DB.
        return access_store or AccessStore(
            settings.app_db, settings.owner_email, settings.default_daily_limit
        )

    @lru_cache(maxsize=1)
    def get_docs():
        if doc_store is not None:
            return doc_store
        from cra.llm.gemini import GeminiEmbedder
        from cra.tenant.docs import DocStore

        return DocStore(settings.data_dir / "docs.db", GeminiEmbedder(settings))

    @lru_cache(maxsize=1)
    def get_cache():
        from cra.ops.store import AnswerCache

        return AnswerCache(settings.data_dir / "ops.db", ttl_s=settings.cache_ttl_hours * 3600)

    @lru_cache(maxsize=1)
    def get_ledger():
        from cra.ops.store import UsageLedger

        return UsageLedger(settings.data_dir / "ops.db", prices=settings.model_price_map)

    secret = settings.session_secret or secrets.token_hex(32)
    if not settings.session_secret:
        log.warning("session_secret_unset", detail="sessions and email links reset on restart")
    app.add_middleware(
        SessionMiddleware,
        secret_key=secret,
        session_cookie="cra_session",
        max_age=7 * 24 * 3600,
        same_site="lax",
        https_only=(settings.public_url or "").startswith("https://"),
    )
    limiter = Limiter(key_func=get_remote_address)
    app.state.limiter = limiter
    basic = HTTPBasic(auto_error=False)
    failed_logins: dict[str, deque[float]] = defaultdict(deque)

    def basic_ok(request: Request, creds: HTTPBasicCredentials | None) -> bool:
        """True for valid admin credentials, False when none were sent; 401 when wrong."""
        user, password = settings.basic_auth_user, settings.basic_auth_password
        if creds is None or not (user and password):
            return False
        require_auth(request, creds)
        return True

    @lru_cache(maxsize=1)
    def get_admin_password() -> AdminPassword:
        return AdminPassword(settings.data_dir / "admin-password.db")

    def _password_ok(given: str, env_password: str) -> bool:
        """A password set by an email reset replaces BASIC_AUTH_PASSWORD."""
        stored = get_admin_password()
        if stored.is_set():
            return stored.verify(given)
        return secrets.compare_digest(given.encode(), env_password.encode())

    def require_auth(
        request: Request, creds: Annotated[HTTPBasicCredentials | None, Depends(basic)]
    ) -> None:
        user, password = settings.basic_auth_user, settings.basic_auth_password
        if not (user and password):
            if settings.allow_anonymous:
                return
            raise HTTPException(401, AUTH_NOT_CONFIGURED)
        ip = get_remote_address(request)
        recent = failed_logins[ip]
        while recent and recent[0] < time.monotonic() - FAILED_LOGIN_WINDOW:
            recent.popleft()
        if len(recent) >= MAX_FAILED_LOGINS:
            raise HTTPException(429, "Too many failed logins, try again later.")
        ok = creds is not None and (
            secrets.compare_digest(creds.username.encode(), user.encode())
            & _password_ok(creds.password, password)
        )
        if not ok:
            recent.append(time.monotonic())
            raise HTTPException(
                401,
                "Authentication required. Forgot the admin password? Open /admin/forgot",
                {"WWW-Authenticate": "Basic"},
            )

    def require_admin(
        request: Request, creds: Annotated[HTTPBasicCredentials | None, Depends(basic)]
    ) -> None:
        """Owner's OAuth session first (no password prompt for anyone else), then the password."""
        if settings.admin_owner_session and oauth.providers:
            uid = request.session.get("uid")
            user = get_access().get_user(uid) if isinstance(uid, int) else None
            if user is None or user.email.strip().lower() not in settings.admin_email_set:
                raise access_routes.AdminSignInRequired()
        require_auth(request, creds)
        tf = get_two_factor()
        if tf is not None and tf.enrolled() and not otp_fresh(request):
            raise AdminCodeRequired()

    # --- authenticator-app codes (TOTP) for the admin pages -------------------------

    class AdminCodeRequired(Exception):
        pass

    @lru_cache(maxsize=1)
    def get_two_factor() -> TwoFactor | None:
        # The secret is encrypted with a key from SESSION_SECRET: without a fixed one,
        # codes are not offered (a restart would make the secret unreadable).
        if not settings.session_secret:
            return None
        return TwoFactor(settings.data_dir / "admin-2fa.db", settings.session_secret)

    def otp_fresh(request: Request) -> bool:
        mark = request.session.get("otp")
        return (
            isinstance(mark, dict)
            and mark.get("uid") == request.session.get("uid")
            and isinstance(mark.get("at"), (int, float))
            and time.time() - mark["at"] < OTP_SESSION_S
        )

    @app.exception_handler(AdminCodeRequired)
    async def admin_code_required(request: Request, exc: AdminCodeRequired):
        path = request.url.path if request.method == "GET" else "/admin"
        return RedirectResponse(f"/admin/code?next={quote(path)}", 303)

    def _next_admin(next_path: str) -> str:
        return next_path if access_routes._ADMIN_NEXT.match(next_path or "") else "/admin"

    @app.get("/admin/code", include_in_schema=False)
    def code_form(
        request: Request,
        creds: Annotated[HTTPBasicCredentials | None, Depends(basic)],
        next: str = "/admin",
    ):
        require_owner_session(request)
        require_auth(request, creds)
        body = (
            "<p>Enter the 6-digit code from your authenticator app, or one of your "
            "recovery codes.</p><form method='post' action='/admin/code' class='request-form'>"
            f"<input type='hidden' name='next' value='{html.escape(_next_admin(next))}'>"
            "<label>Code<input name='code' inputmode='numeric' autocomplete='one-time-code' "
            "required maxlength='20'></label><button type='submit'>Continue</button></form>"
        )
        return _no_store(access_routes._page("Authenticator code", body))

    @app.post("/admin/code", include_in_schema=False)
    def code_check(
        request: Request,
        creds: Annotated[HTTPBasicCredentials | None, Depends(basic)],
        code: Annotated[str, Form()],
        next: Annotated[str, Form()] = "/admin",
    ):
        access_routes.check_origin(settings, request)
        require_owner_session(request)
        require_auth(request, creds)
        tf = get_two_factor()
        ip = get_remote_address(request)
        if tf is None or not tf.enrolled():
            return RedirectResponse(_next_admin(next), 303)
        if tf.locked():
            raise HTTPException(429, "Too many wrong codes. Wait 5 minutes and try again.")
        if not tf.verify(code):
            get_access().log("admin", "admin_code_failed", "", ip)
            return _no_store(
                access_routes._page(
                    "Wrong code",
                    "<p>That code did not work. <a href='/admin/code'>Try again</a>.</p>",
                    401,
                )
            )
        request.session["otp"] = {"uid": request.session.get("uid"), "at": time.time()}
        get_access().log("admin", "admin_code_ok", f"{tf.recovery_left()} recovery left", ip)
        return RedirectResponse(_next_admin(next), 303)

    @app.get("/admin/twofactor", include_in_schema=False)
    def twofactor_page(request: Request, _: Annotated[None, Depends(require_admin)]):
        tf = get_two_factor()
        if tf is None:
            body = "<p>Set SESSION_SECRET on the server to use authenticator codes.</p>"
        elif tf.enrolled():
            body = (
                "<p>Authenticator codes are <b>on</b>. Recovery codes left: "
                f"{tf.recovery_left()}.</p>"
                "<form method='post' action='/admin/twofactor/disable' class='request-form'>"
                "<label>Turn off: enter a current code<input name='code' "
                "autocomplete='one-time-code' required maxlength='20'></label>"
                "<button type='submit' class='secondary'>Turn off</button></form>"
            )
        else:
            body = (
                "<p>Authenticator codes are <b>off</b>. With them on, the admin pages ask "
                "for a 6-digit code from an app such as Google Authenticator or Microsoft "
                "Authenticator, after the password.</p>"
                "<form method='post' action='/admin/twofactor/start'>"
                "<button type='submit'>Set up an authenticator app</button></form>"
            )
        return _no_store(access_routes._page("Two-step sign-in", body))

    @app.post("/admin/twofactor/start", include_in_schema=False)
    def twofactor_start(request: Request, _: Annotated[None, Depends(require_admin)]):
        access_routes.check_origin(settings, request)
        tf = get_two_factor()
        if tf is None or tf.enrolled():
            return RedirectResponse("/admin/twofactor", 303)
        import segno

        secret = tf.start_enrolment()
        account = settings.owner_email or settings.basic_auth_user or "admin"
        qr = segno.make(otpauth_uri(secret, account), error="m").svg_inline(scale=5)
        grouped = " ".join(secret[i : i + 4] for i in range(0, len(secret), 4))
        body = (
            "<p>1. Scan this with your authenticator app.</p>"
            f"<div class='qr'>{qr}</div>"
            f"<p>Or enter this key by hand: <code>{html.escape(grouped)}</code></p>"
            "<form method='post' action='/admin/twofactor/confirm' class='request-form'>"
            "<label>2. Enter the 6-digit code the app shows<input name='code' "
            "inputmode='numeric' autocomplete='one-time-code' required maxlength='8'></label>"
            "<button type='submit'>Turn on</button></form>"
        )
        get_access().log("admin", "admin_2fa_enrol_started", "", get_remote_address(request))
        return _no_store(access_routes._page("Set up an authenticator app", body))

    @app.post("/admin/twofactor/confirm", include_in_schema=False)
    def twofactor_confirm(
        request: Request,
        _: Annotated[None, Depends(require_admin)],
        code: Annotated[str, Form()],
    ):
        access_routes.check_origin(settings, request)
        tf = get_two_factor()
        codes = tf.confirm_enrolment(code) if tf is not None else None
        if codes is None:
            return _no_store(
                access_routes._page(
                    "Not turned on",
                    "<p>That code did not match. <a href='/admin/twofactor'>Start again</a>; "
                    "check that your phone's clock is set automatically.</p>",
                    400,
                )
            )
        request.session["otp"] = {"uid": request.session.get("uid"), "at": time.time()}
        get_access().log("admin", "admin_2fa_on", "", get_remote_address(request))
        items = "".join(f"<li><code>{html.escape(c)}</code></li>" for c in codes)
        body = (
            "<p>Authenticator codes are on. Save these recovery codes somewhere safe "
            "(a password manager). Each works once if you lose your phone. They are "
            f"not shown again.</p><ul>{items}</ul><p><a href='/admin'>Back to admin</a></p>"
        )
        return _no_store(access_routes._page("Recovery codes", body))

    @app.post("/admin/twofactor/disable", include_in_schema=False)
    def twofactor_disable(
        request: Request,
        _: Annotated[None, Depends(require_admin)],
        code: Annotated[str, Form()],
    ):
        access_routes.check_origin(settings, request)
        tf = get_two_factor()
        if tf is None or not tf.enrolled() or not tf.verify(code):
            return _no_store(
                access_routes._page(
                    "Still on",
                    "<p>That code did not work. <a href='/admin/twofactor'>Back</a></p>",
                    400,
                )
            )
        tf.disable()
        get_access().log("admin", "admin_2fa_off", "", get_remote_address(request))
        return RedirectResponse("/admin/twofactor", 303)

    # --- forgotten admin password: a single-use link to the owner's address ---------

    def require_owner_session(request: Request) -> None:
        """With sign-in set up, only the owner's Google/GitHub session (their 2FA) may ask."""
        if settings.admin_owner_session and oauth.providers:
            uid = request.session.get("uid")
            user = get_access().get_user(uid) if isinstance(uid, int) else None
            if user is None or user.email.strip().lower() not in settings.admin_email_set:
                raise access_routes.AdminSignInRequired()

    def _no_store(response: HTMLResponse) -> HTMLResponse:
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/admin/forgot", include_in_schema=False)
    def forgot_form(request: Request):
        require_owner_session(request)
        body = (
            "<p>A link to set a new admin password goes to the owner email address "
            "configured on the server. It works once, for "
            f"{RESET_TTL // 60} minutes.</p>"
            "<form method='post' action='/admin/forgot'>"
            "<button type='submit'>Email me a reset link</button></form>"
        )
        return _no_store(access_routes._page("Forgot the admin password?", body))

    @app.post("/admin/forgot", include_in_schema=False)
    def forgot_send(request: Request):
        access_routes.check_origin(settings, request)
        require_owner_session(request)
        stored = get_admin_password()
        ip = get_remote_address(request)
        # The same answer whatever happens, so the page reveals nothing about the setup.
        done = access_routes._page(
            "Check your email",
            "<p>If an owner email address is configured, a reset link is on its way. "
            f"It works once and expires in {RESET_TTL // 60} minutes. "
            "At most 3 links are sent an hour.</p>",
        )
        to = settings.owner_email
        if not to or not stored.may_request():
            get_access().log("admin", "admin_reset_refused", "no owner email or rate", ip)
            return _no_store(done)
        token = stored.new_reset_token()
        link = f"{access_routes._base_url(settings, request)}/admin/reset?token={token}"
        mailer.send(
            to,
            "Reset the rag.vexibit.com admin password",
            "Someone signed in as the owner asked to reset the admin password.\n\n"
            f"Set a new password: {link}\n\n"
            f"The link works once and expires in {RESET_TTL // 60} minutes. "
            "If this was not you, ignore this email: the password stays as it is.\n",
        )
        get_access().log("admin", "admin_reset_sent", "", ip)
        return _no_store(done)

    @app.get("/admin/reset", include_in_schema=False)
    def reset_form(request: Request, token: str = ""):
        require_owner_session(request)
        if not get_admin_password().token_valid(token):
            return _no_store(
                access_routes._page(
                    "Link expired",
                    "<p>This link has expired or was already used. "
                    "<a href='/admin/forgot'>Ask for a new one</a>.</p>",
                    400,
                )
            )
        body = (
            "<form method='post' action='/admin/reset' class='request-form'>"
            f"<input type='hidden' name='token' value='{html.escape(token)}'>"
            "<label>New admin password (at least 12 characters)"
            "<input type='password' name='password' autocomplete='new-password' required "
            "minlength='12'></label>"
            "<label>Repeat it<input type='password' name='confirm' "
            "autocomplete='new-password' required minlength='12'></label>"
            + (
                "<label>Authenticator code (or a recovery code)<input name='code' "
                "autocomplete='one-time-code' required maxlength='20'></label>"
                if (tf := get_two_factor()) is not None and tf.enrolled()
                else ""
            )
            + "<button type='submit'>Set the new password</button></form>"
        )
        return _no_store(access_routes._page("Set a new admin password", body))

    @app.post("/admin/reset", include_in_schema=False)
    def reset_submit(
        request: Request,
        token: Annotated[str, Form()],
        password: Annotated[str, Form()],
        confirm: Annotated[str, Form()],
        code: Annotated[str, Form()] = "",
    ):
        access_routes.check_origin(settings, request)
        require_owner_session(request)
        ip = get_remote_address(request)
        tf = get_two_factor()
        if tf is not None and tf.enrolled() and not tf.verify(code):
            # An email alone is not enough once codes are on: a stolen mailbox cannot
            # take over the admin pages.
            error = "The authenticator code (or recovery code) did not work."
        elif password != confirm:
            error = "The two passwords are different."
        else:
            error = get_admin_password().reset(token, password)
        if error:
            get_access().log("admin", "admin_reset_failed", error, ip)
            return _no_store(
                access_routes._page(
                    "Password not changed",
                    f"<p>{html.escape(error)}</p><p><a href='/admin/forgot'>Start again</a></p>",
                    400,
                )
            )
        failed_logins.clear()
        get_access().log("admin", "admin_password_reset", "", ip)
        return _no_store(
            access_routes._page(
                "Password changed",
                "<p>The new admin password is in use. Open <a href='/admin'>the admin "
                "page</a> and sign in with it. BASIC_AUTH_PASSWORD on the server no longer "
                "applies.</p>",
            )
        )

    @app.middleware("http")
    async def request_context(request: Request, call_next):
        rid = uuid.uuid4().hex
        token = request_id_var.set(rid)
        started = time.perf_counter()
        try:
            response = await call_next(request)
        except Exception:
            log.exception("unhandled_error", request_id=rid, path=request.url.path)
            response = JSONResponse(
                {"detail": "Internal error", "request_id": rid}, status_code=500
            )
        try:
            response.headers["X-Request-ID"] = rid
            log.info(
                "request",
                request_id=rid,
                method=request.method,
                path=request.url.path,
                status=response.status_code,
                duration_ms=int((time.perf_counter() - started) * 1000),
            )
            return response
        finally:
            request_id_var.reset(token)

    @app.exception_handler(RateLimitExceeded)
    async def rate_limited(request: Request, exc: RateLimitExceeded):
        return JSONResponse({"detail": "Too many requests, slow down."}, status_code=429)

    rate = limiter.limit(lambda: settings.rate_limit)

    from concurrent.futures import ThreadPoolExecutor

    # Agent runs for /api/chat, so a request can stop waiting on a model that hangs.
    chat_pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="chat")
    resolve_caller = access_routes.install(
        app, settings, get_access, mailer, oauth, secret, Depends(require_admin)
    )

    def caller(
        request: Request, creds: Annotated[HTTPBasicCredentials | None, Depends(basic)]
    ) -> access_routes.Caller:
        return resolve_caller(request, basic_ok(request, creds))

    @app.get("/healthz")
    def healthz():
        body = {"status": "ok", "index_ready": store.is_ready()}
        progress = settings.index_dir / "progress.json"
        if progress.exists():
            try:
                data = json.loads(progress.read_text())
                body["progress"] = {"embedded": data["embedded"], "total": data["total"]}
            except (ValueError, KeyError, TypeError):
                pass
        return body

    crosswalk = Crosswalk(settings.crosswalk_file)

    def _crosswalk_for(result: dict) -> dict:
        """NIST CSF 2.0 / ISO 27001 mappings for the 800-53 controls an answer cites or its
        findings name; looked up per response, so cached answers get a refreshed crosswalk."""
        controls = [
            c.get("control_id")
            for c in result.get("citations", [])
            if c.get("source_id", "").startswith("nist-800-53")
        ]
        controls += [cid for f in result.get("findings", []) for cid in f.get("control_ids", [])]
        return crosswalk.many(dict.fromkeys(controls))

    @app.get("/api/examples")
    def examples():
        path = settings.data_dir / "examples.json"
        try:
            data = json.loads(path.read_text())
        except (OSError, ValueError):
            return []
        if not isinstance(data, list):
            return []
        return [
            {**ex, "crosswalk": _crosswalk_for(ex)} if isinstance(ex, dict) else ex for ex in data
        ]

    @app.get("/api/stats")
    def stats():
        """Live numbers for the intro: indexed chunks per source, audit rules, NIST crosswalk
        size and the last evaluation (null until one exists)."""
        from cra.audit.rules import RULES

        sources: dict[str, int] = {}
        try:
            if store.is_ready() and hasattr(store, "source_counts"):
                sources = {k: v["chunks"] for k, v in store.source_counts().items()}
        except Exception:  # noqa: BLE001 - numbers for a page; never fail it
            sources = {}
        try:
            evaluation = quality()
        except HTTPException:
            evaluation = None
        return {
            "chunks": sum(sources.values()),
            "sources": sources,
            "rules": len(RULES),
            "crosswalk_controls": crosswalk.size(),
            "eval": evaluation,
        }

    @app.get("/api/quality")
    def quality():
        """Headline numbers of the last valid eval, for the page's 'evaluated' badge: the VM's
        latest run when it is valid, otherwise the results committed with the code."""
        for path in (settings.data_dir / "eval" / "results.json", Path("eval/results.json")):
            try:
                res = json.loads(path.read_text())
            except (OSError, ValueError):
                continue
            if res.get("dense_fallbacks", 1) != 0 or res.get("metric_version", 1) < 2:
                continue
            mode = next(iter(res.get("answers", {})), None)
            if mode is None:
                continue
            ans, ret, aud = res["answers"][mode], res["retrieval"].get(mode, {}), res["audit"]
            return {
                "run": res.get("run"),
                "recall_at_5": ret.get("recall_at_5"),
                "faithfulness": ans.get("faithfulness"),
                "citation_accuracy": ans.get("citation_accuracy"),
                "refuses_unanswerable": ans.get("refuses_unanswerable"),
                "injection_passed": aud.get("injection_passed"),
                "injection_total": aud.get("injection_total"),
            }
        raise HTTPException(404, "No evaluation results yet")

    @app.get("/api/eval/results")
    @rate
    def eval_results(request: Request):
        """The server's latest valid eval, whole: results.json and results.md exactly as the
        run wrote them. Only metrics and model names; the eval-sync workflow downloads them
        so the repository's eval/ and README match the live run."""
        eval_dir = settings.data_dir / "eval"
        try:
            res = json.loads((eval_dir / "results.json").read_text())
        except (OSError, ValueError):
            raise HTTPException(404, "No evaluation results on the server yet") from None
        if not isinstance(res, dict) or (
            res.get("dense_fallbacks", 1) != 0 or res.get("metric_version", 1) < 2
        ):
            raise HTTPException(404, "The server's last eval is not a valid baseline")
        try:
            markdown = (eval_dir / "results.md").read_text()
        except OSError:
            markdown = None
        return {"json": res, "markdown": markdown}

    @app.get("/api/crosswalk/{control}")
    @rate
    def crosswalk_lookup(request: Request, control: str):
        """NIST's published mapping of one SP 800-53 control (public data, no sign-in)."""
        entry = crosswalk.lookup(control[:20])
        if entry is None:
            raise HTTPException(404, "No NIST CSF 2.0 or ISO 27001 mapping for that control")
        return entry

    def answer_question(
        request: Request, body: ChatRequest, who, on_event=None, deadline=None, cancel=None
    ):
        """The chat request, shared by /api/chat and /api/chat/stream. deadline: seconds the
        agent may take (None: no limit here; the stream has its own). cancel: a
        threading.Event; once set, the agent stops at its next step (no more model calls)."""
        from cra.agent.agent import DONT_KNOW
        from cra.llm.base import LLMUnavailable
        from cra.ops.store import cache_key

        day = access_routes.today()
        quota_user = who.user if who.kind == "user" else None
        used = get_access().used_today(quota_user.id, day) if quota_user is not None else 0
        if not store.is_ready():
            raise HTTPException(503, NOT_READY)
        snapshot = None
        if body.snapshot is not None:
            raw = json.dumps(body.snapshot)
            if len(raw) > MAX_UPLOAD:
                raise HTTPException(413, "Snapshot is larger than 2 MB")
            snapshot = _parse(raw)
        elif body.use_demo_snapshot:
            snapshot = _demo()
        rid = request_id_var.get()
        docs = None
        if quota_user is not None and get_docs().list(quota_user.id):
            from cra.tenant.docs import UserDocs

            docs = UserDocs(get_docs(), quota_user.id)
        remaining = quota_user.remaining(used) if quota_user is not None else None

        # Only questions that depend on nothing personal are cached: no snapshot, no
        # documents. The key includes the index version, so a rebuild starts fresh.
        key = None
        if snapshot is None and docs is None:
            version = getattr(store, "version", lambda: "")()
            key = cache_key(body.question, version, settings.answer_mode)
            hit = get_cache().get(key)
            if hit is not None:
                get_ledger().outcome("cached", day)
                # A cached answer costs no model call, so it does not use the daily limit.
                return {
                    **hit,
                    "crosswalk": _crosswalk_for(hit),
                    "request_id": rid,
                    "remaining": remaining,
                    "cached": True,
                }

        # Counted before the agent runs, in one SQL statement: parallel requests cannot all
        # see the same count and go past the limit. Given back if no answer comes.
        if quota_user is not None and not get_access().reserve_usage(
            quota_user.id, day, quota_user.daily_limit
        ):
            get_ledger().outcome("quota", day)
            raise HTTPException(
                429,
                f"You have used your daily limit of {quota_user.daily_limit} questions. "
                + access_routes.QUOTA_RESET,
            )
        import contextvars
        from concurrent.futures import TimeoutError as FutureTimeout

        answered = False
        cancel = cancel or threading.Event()
        try:
            extra = {"docs": docs} if docs is not None else {}
            run = agent_factory().run
            if "on_event" in inspect.signature(run).parameters:
                # The agent reports each step through on_event: a timed-out request or a
                # closed stream sets `cancel`, and the next step stops the run, so an
                # answer nobody waits for no longer spends model quota or a chat thread.
                def watched(event, _forward=on_event):
                    if cancel.is_set():
                        raise ChatCancelled
                    if _forward is not None:
                        _forward(event)

                extra["on_event"] = watched
            elif on_event is not None:
                extra["on_event"] = on_event
            if deadline is None:
                answer = run(body.question, snapshot=snapshot, **extra)
            else:
                ctx = contextvars.copy_context()  # keeps request_id in the agent's logs
                job = chat_pool.submit(ctx.run, run, body.question, snapshot=snapshot, **extra)
                # Answer before the load balancer cuts the request (60 s): a model that
                # hangs gets a clear "busy" reply instead of a bare 504.
                answer = job.result(timeout=deadline)
        except FutureTimeout as exc:
            cancel.set()
            log.warning("chat_timeout", request_id=rid, seconds=settings.chat_timeout_s)
            get_ledger().outcome("timeout", day)
            raise HTTPException(503, BUSY) from exc
        except LLMUnavailable as exc:
            log.warning("llm_unavailable", request_id=rid, error=str(exc))
            get_ledger().outcome("llm_unavailable", day)
            daily = "perday" in str(exc).lower().replace(" ", "")
            raise HTTPException(503, DAILY_QUOTA if daily else RATE_LIMITED) from exc
        else:
            answered = True
        finally:
            if quota_user is not None and not answered:
                # Only answered questions count; a model outage does not use the quota.
                get_access().release_usage(quota_user.id, day)
        log.info("agent_trace", request_id=rid, trace=answer.trace)
        get_ledger().record_trace(answer.trace, day)
        get_ledger().outcome("answered", day)
        result = answer.model_dump()
        if key is not None and answer.text != DONT_KNOW:
            get_cache().put(key, result)
        if quota_user is not None:
            remaining = quota_user.remaining(get_access().used_today(quota_user.id, day))
        return {
            **result,
            "crosswalk": _crosswalk_for(result),
            "request_id": rid,
            "remaining": remaining,
            "cached": False,
        }

    @app.post("/api/chat")
    @rate
    def chat(
        request: Request,
        body: ChatRequest,
        who: Annotated[access_routes.Caller, Depends(caller)],
    ):
        return answer_question(request, body, who, deadline=settings.chat_timeout_s)

    @app.post("/api/chat/stream")
    @rate
    def chat_stream(
        request: Request,
        body: ChatRequest,
        who: Annotated[access_routes.Caller, Depends(caller)],
    ):
        """Server-sent events: {"type": "step"} as the agent works, then one {"type":
        "answer"} (the /api/chat body) or {"type": "error", "status", "detail"}. A comment
        line every 10 s keeps the load balancer from closing a quiet connection."""
        import contextvars
        import queue
        import time as _time

        from fastapi.responses import StreamingResponse

        events: queue.Queue = queue.Queue()
        cancel = threading.Event()

        def work():
            try:
                events.put(
                    {
                        "type": "answer",
                        **answer_question(request, body, who, events.put, cancel=cancel),
                    }
                )
            except ChatCancelled:
                log.info("chat_stream_cancelled")
            except HTTPException as exc:
                events.put({"type": "error", "status": exc.status_code, "detail": exc.detail})
            except Exception:  # noqa: BLE001 - the stream must end with an event
                log.exception("chat_stream_failed")
                events.put({"type": "error", "status": 500, "detail": "Internal error"})
            finally:
                events.put(None)

        chat_pool.submit(contextvars.copy_context().run, work)

        def stream():
            ends = _time.monotonic() + settings.chat_stream_timeout_s
            try:
                while True:
                    try:
                        item = events.get(timeout=10)
                    except queue.Empty:
                        if _time.monotonic() > ends:
                            yield (
                                "data: "
                                + json.dumps({"type": "error", "status": 503, "detail": BUSY})
                                + "\n\n"
                            )
                            return
                        yield ": still working\n\n"
                        continue
                    if item is None:
                        return
                    yield f"data: {json.dumps(item)}\n\n"
            finally:
                # Timed out, or the browser went away (the generator is closed): stop the
                # agent at its next step. No effect once the answer is out.
                cancel.set()

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.post("/api/deploy-hook", include_in_schema=False, status_code=202)
    @rate
    def deploy_hook(request: Request):
        """CI on main says a new image is pushed; the VM's cra-deploy.path pulls it now."""
        nonlocal deploy_oidc
        if not settings.deploy_repo or not settings.public_url:
            raise HTTPException(404)
        scheme, _, tok = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not tok:
            raise HTTPException(401, "GitHub Actions OIDC token required")
        if deploy_oidc is None:
            from cra.ops.deploy_hook import GitHubOIDC

            deploy_oidc = GitHubOIDC()
        try:
            claims = deploy_oidc.verify(
                tok,
                audience=settings.public_url.rstrip("/"),
                repository=settings.deploy_repo,
                ref="refs/heads/main",
            )
        except ValueError as exc:
            log.warning("deploy_hook_refused", error=str(exc)[:200])
            raise HTTPException(403, "Token not accepted") from exc
        path = settings.data_dir / "deploy-request"
        tmp = path.with_suffix(".tmp")
        tmp.write_text(
            json.dumps(
                {"sha": claims.get("sha"), "run_id": claims.get("run_id"), "at": time.time()}
            )
        )
        tmp.replace(path)
        log.info("deploy_requested", sha=claims.get("sha"), run_id=claims.get("run_id"))
        return {"status": "deploy requested", "sha": claims.get("sha")}

    @app.get("/metrics", include_in_schema=False)
    def metrics(_: Annotated[None, Depends(require_admin)]):
        return Response(get_ledger().prometheus(), media_type="text/plain; version=0.0.4")

    @app.post("/admin/sources/{source_id}", include_in_schema=False)
    async def upload_source(
        request: Request,
        source_id: str,
        _: Annotated[None, Depends(require_admin)],
        file: Annotated[UploadFile, File()],
        file_name: Annotated[str, Form()] = "",
    ):
        """Owner uploads a source file the server cannot fetch itself (PCI DSS needs a
        licence click; RBI's site answers servers with a CAPTCHA page). file_name picks
        which of a multi-file source's files it is (default: the first). The next ops run
        rebuilds the index from it and then reruns the eval."""
        from cra.corpus.models import load_sources, source_files

        access_routes.check_origin(settings, request)
        sources = {s.id: s for s in load_sources(Path("sources.yaml"))}
        if source_id not in sources:
            raise HTTPException(400, "Unknown source.")
        raw = settings.raw_dir
        names = [dest.name for dest, _url in source_files(raw, sources[source_id])]
        target = file_name or names[0]
        if target not in names:
            raise HTTPException(400, f"Not a file of this source. Use one of: {', '.join(names)}")
        data = await file.read(60 * 1024 * 1024 + 1)
        if len(data) > 60 * 1024 * 1024:
            raise HTTPException(400, "File is larger than 60 MB.")
        if target.endswith(".pdf") and not data.startswith(b"%PDF-"):
            raise HTTPException(400, "Not a PDF (the file does not start with %PDF-).")
        if target.endswith(".html") and (
            data.lstrip().startswith(b"%PDF-") or b"<html" not in data[:20000].lower()
        ):
            raise HTTPException(400, "Not a web page: save the page as HTML in the browser.")
        raw.mkdir(parents=True, exist_ok=True)
        tmp = raw / f".{target}.upload"
        tmp.write_bytes(data)
        tmp.replace(raw / target)
        # cra-ops backup keeps uploaded PDFs: the server cannot fetch them again by itself.
        listed = raw / ".uploaded"
        kept = listed.read_text().split() if listed.exists() else []
        if target not in kept:
            listed.write_text("\n".join([*kept, target]) + "\n")
        (raw / "reindex-requested").touch()
        log.info("source_uploaded", source=source_id, file=target, bytes=len(data))
        return {
            "saved": target,
            "bytes": len(data),
            "next": "The index is rebuilt at the next hourly ops run (or within a minute "
            "when the reindex watcher is on), then the eval runs again.",
        }

    # --- new publishers proposed by discovery (owner decides from an email link) ---

    @app.get("/admin/publisher", include_in_schema=False)
    def publisher_confirm(token: str = ""):
        import html

        from cra.corpus.proposals import read_decision_token

        parsed = read_decision_token(secret, token)
        if parsed is None:
            return access_routes._page(
                "Link expired or invalid", "<p>This link is invalid or expired.</p>", 400
            )
        host, action = parsed
        esc = html.escape
        try:
            state = json.loads((settings.data_dir / "discovery" / "proposals.json").read_text())
        except (OSError, ValueError):
            state = {}
        links = "".join(f"<li>{esc(u)}</li>" for u in state.get(host, {}).get("links", [])[:10])
        body = (
            f"<p>Site: <strong>{esc(host)}</strong>. Trusted documents link to:</p>"
            f"<ul>{links}</ul><p>Approve only if its terms allow indexing its public "
            "documents. Approving lets discovery fetch these documents (only these, on "
            "this site) and index them.</p>"
            "<form method='post' action='/admin/publisher'>"
            f"<input type='hidden' name='token' value='{esc(token)}'>"
            f"<button type='submit'>Confirm: {esc(action)}</button></form>"
        )
        return access_routes._page(f"{action.capitalize()} {esc(host)}?", body)

    @app.post("/admin/publisher", include_in_schema=False)
    def publisher_decide(request: Request, token: Annotated[str, Form()]):
        import html

        from cra.corpus.proposals import decide, read_decision_token

        access_routes.check_origin(settings, request)
        parsed = read_decision_token(secret, token)
        if parsed is None:
            return access_routes._page(
                "Link expired or invalid", "<p>This link is invalid or expired.</p>", 400
            )
        host, action = parsed
        result = decide(
            settings.data_dir / "discovery" / "proposals.json",
            settings.data_dir / "publishers-approved.yaml",
            host,
            action,
        )
        log.info("publisher_decision", host=host, action=action, result=result)
        return access_routes._page("Done", f"<p>{html.escape(host)}: {html.escape(result)}.</p>")

    @app.post("/admin/reindex", include_in_schema=False)
    def reindex_now(request: Request, _: Annotated[None, Depends(require_admin)]):
        """Owner starts the index rebuild now (e.g. right after the embedding quota
        resets) instead of waiting for the hourly run; the eval follows when complete."""
        access_routes.check_origin(settings, request)
        if _pipeline(settings, store)["index_done"]:
            raise HTTPException(409, "The index is complete: nothing to embed.")
        raw = settings.raw_dir
        raw.mkdir(parents=True, exist_ok=True)
        (raw / "reindex-requested").touch()
        log.info("reindex_requested")
        return RedirectResponse("/admin/usage?started=reindex", status_code=303)

    @app.post("/admin/eval", include_in_schema=False)
    def eval_now(request: Request, _: Annotated[None, Depends(require_admin)]):
        """Owner asks for an eval now: run-requested makes it due, start-now wakes the
        service within a minute. It waits if the index is only partly built, and pauses
        and resumes on its own when every model is out of quota."""
        access_routes.check_origin(settings, request)
        if not _pipeline(settings, store)["index_done"]:
            raise HTTPException(409, "Embedding and indexing come first: the index is incomplete.")
        eval_dir = settings.data_dir / "eval"
        eval_dir.mkdir(parents=True, exist_ok=True)
        (eval_dir / "run-requested").touch()
        (eval_dir / "start-now").touch()
        log.info("eval_requested")
        return RedirectResponse("/admin/usage?started=eval", status_code=303)

    @app.get("/admin/usage", include_in_schema=False)
    def usage_page(_: Annotated[None, Depends(require_admin)]):
        import html

        esc = html.escape
        day = access_routes.today()

        def money(v):
            return "" if v is None else f"${v:.4f}"

        usage = "".join(
            f"<tr><td>{esc(r['day'])}</td><td>{esc(r['model'])}</td><td>{r['calls']}</td>"
            f"<td>{r['input_tokens']:,}</td><td>{r['output_tokens']:,}</td>"
            f"<td>{money(r['cost_usd'])}</td></tr>"
            for r in get_ledger().usage(day)
        )
        outcomes = "".join(
            f"<tr><td>{esc(r['day'])}</td><td>{esc(r['outcome'])}</td><td>{r['count']}</td></tr>"
            for r in get_ledger().outcomes(day)
        )
        from cra.ops.store import CooldownStore

        cooling = {r["model"]: r for r in CooldownStore(settings.data_dir / "ops.db").status()}

        # One table of every model: the eval/examples chain order, then any chat-only ones.
        chat_labels = [f"{p}:{m}" for p, m in settings.model_chain_list] or list(cooling)
        batch_labels = [f"{p}:{m}" for p, m in settings.for_batch().model_chain_list]
        has_batch = batch_labels != chat_labels
        order = batch_labels + [m for m in chat_labels if m not in batch_labels]
        reserve = settings.eval_reserve_model.strip()
        pending = False
        if reserve:
            from cra.llm.providers import eval_pending

            pending = eval_pending(settings.data_dir / "eval")

        def used_for(label: str) -> str:
            in_chat, in_batch = label in chat_labels, label in batch_labels and has_batch
            if pending and label == reserve:
                return "user chat (until the eval is done) + eval" if in_batch else "user chat"
            if pending and in_chat:
                return "reserved for eval and examples" if in_batch else "paused for the eval"
            if in_chat and in_batch:
                return "user chat + eval and examples"
            return "user chat" if in_chat else "eval and examples only"

        # The embedding model builds the index; it is not in the chat chain but has its own
        # daily quota, which is what holds the eval back while the index is partial.
        try:
            part = json.loads((settings.index_dir / "partial.json").read_text())
            index_note = f"{int(part['indexed']):,} of {int(part['total']):,} chunks"
        except (OSError, ValueError, KeyError, TypeError):
            part, index_note = None, ""
        rows = []
        for i, label in enumerate(order, start=1):
            c = cooling.get(label)
            if c and c["active"]:
                mins = c["seconds_left"] // 60
                state = f"sitting out, back in {mins // 60} h {mins % 60} min"
                why = esc(c["reason"] or "")
            else:
                state, why = "available", ""
            rows.append(
                f"<tr><td>{i}</td><td>{esc(label)}</td><td>{esc(used_for(label))}</td>"
                f"<td>{state}</td><td><small>{why}</small></td></tr>"
            )
        embed_label = f"gemini:{settings.embed_model}"
        c = cooling.get(embed_label)
        if c and c["active"]:
            mins = c["seconds_left"] // 60
            e_state = f"sitting out, back in {mins // 60} h {mins % 60} min"
            e_why = esc(c["reason"] or "")
        else:
            e_state, e_why = "available", ""
        rows.append(
            f"<tr><td>embed</td><td>{esc(embed_label)}</td><td>"
            + esc(f"index rebuild ({index_note})" if index_note else "search index (embeddings)")
            + f"</td><td>{e_state}</td><td><small>{e_why}</small></td></tr>"
        )
        chain = ""
        if part is not None:
            chain += (
                f"<p><b>The index is {esc(index_note)}</b>, waiting on the embedding quota "
                f"({esc(embed_label)}). The rest is embedded on the first run after the "
                "daily reset (08:00 UTC, 13:30 IST), and the eval runs right after.</p>"
            )
        if pending:
            chain += (
                f"<p><b>User chat now answers with {esc(reserve)} only</b>: the eval is not "
                "complete yet, so every other model's quota is reserved for it.</p>"
            )
        chain += (
            "<table><thead><tr><th>#</th><th>Model</th><th>Used for now</th><th>Status</th>"
            f"<th>Last reason</th></tr></thead><tbody>{''.join(rows)}</tbody></table>"
        )
        # What is in the index, against the sources the golden questions expect: a source
        # with no chunks caps recall (its questions can never be found).
        try:
            counts = store.source_counts() if store.is_ready() else {}
        except Exception:  # noqa: BLE001 - the page must render without the index
            counts = {}
        try:
            golden_sources = sorted(
                {
                    json.loads(line)["expected_source"]
                    for line in Path("eval/golden.jsonl").read_text().splitlines()
                    if line.strip()
                }
                - {"none"}  # unanswerable questions: no source to index
            )
        except OSError:
            golden_sources = []
        src_rows = []
        on_disk = _files_on_disk(settings.raw_dir)
        for sid in sorted(set(counts) | set(golden_sources)):
            c = counts.get(sid)
            if c:
                src_rows.append(
                    f"<tr><td>{esc(sid)}</td><td>{c['chunks']}</td><td>{c['with_control']}</td>"
                    "<td></td></tr>"
                )
            elif on_disk.get(sid):
                # The file is on the server (fetched or uploaded) but no index build has
                # taken it in yet: asking for it again would read as a failed upload.
                names = ", ".join(on_disk[sid])
                src_rows.append(
                    f"<tr><td>{esc(sid)}</td><td>0</td><td>0</td><td><b>uploaded, waiting to "
                    f"be indexed</b> ({esc(names)}): the next index build adds it, once the "
                    "embedding quota allows.</td></tr>"
                )
            else:
                src_rows.append(
                    f"<tr><td>{esc(sid)}</td><td>0</td><td>0</td><td><b>not in the index</b>: "
                    "its golden questions cannot be found. Upload its PDF: "
                    f"<form method='post' action='/admin/sources/{esc(sid)}' "
                    "enctype='multipart/form-data'>"
                    "<input type='file' name='file' accept='application/pdf' required> "
                    "<button type='submit'>Upload</button></form></td></tr>"
                )
        pipe = _pipeline(settings, store)
        building = ""

        def step(n, title, action, label, enabled, state, detail):
            why = (
                "Nothing to do: this step is complete."
                if state == "complete"
                else "Not available now: " + state
            )
            dis = "" if enabled else f" disabled title='{esc(why)}'"
            mark = "&#10003; " if state == "complete" else ""
            return (
                f"<p><b>Step {n}: {title}</b> &mdash; {mark}{esc(state)}. {detail}<br>"
                f"<form method='post' action='{action}' class='inline-form'>"
                f"<button type='submit'{dis}>{label}</button></form></p>"
            )

        if pipe["total"] is not None:
            idx_detail = f"{pipe['embedded']} of {pipe['total']} chunks embedded and indexed."
        else:
            idx_detail = f"{sum(c['chunks'] for c in counts.values())} chunks indexed."
        if not pipe["index_done"] and counts:
            idx_detail += " Chat answers from the indexed chunks meanwhile."
        actions = step(
            1,
            "Embed and index",
            "/admin/reindex",
            "Embed and index now",
            pipe["can_index"],
            pipe["index_state"],
            idx_detail,
        ) + step(
            2,
            "Eval",
            "/admin/eval",
            "Run eval now",
            pipe["can_eval"],
            pipe["eval_state"],
            f"All {pipe['questions']} questions scored; results below."
            if pipe["eval_done"]
            else f"{pipe['scored']} of {pipe['questions']} questions scored so far.",
        )
        sources_html = (
            f"<h1>Indexed sources</h1>{building}{actions}"
            "<table><thead><tr><th>Source</th><th>Chunks</th>"
            "<th>With a control id</th><th>Note</th></tr></thead>"
            f"<tbody>{''.join(src_rows)}</tbody></table>"
            + _missing_files_html(settings.raw_dir, esc)
        )
        eval_dir = settings.data_dir / "eval"
        results = eval_dir / "results.md"
        queued = (
            "<p>Another eval is queued for the next run.</p>"
            if (eval_dir / "run-requested").exists()
            else ""
        )
        progress = ""
        ckpt = eval_dir / "checkpoint.jsonl"
        if ckpt.exists() or (eval_dir / "running").exists():
            scored = 0
            if ckpt.exists():
                for line in ckpt.read_text().splitlines():
                    if line.strip() and not line.startswith('{"key": "retrieval'):
                        scored += 1
            state = (
                "Eval running now"
                if (eval_dir / "running").exists()
                else "Eval paused (models out of quota), resumes at the next hourly check"
            )
            progress = (
                f"<p><b>{state}</b>: {scored} questions scored so far. The results below "
                "are replaced when it finishes.</p>"
            )
        if results.exists():
            from datetime import UTC, datetime

            when = datetime.fromtimestamp(results.stat().st_mtime, UTC)
            latest = (
                f"{progress}<p>Written {when:%Y-%m-%d %H:%M} UTC.</p>{queued}"
                f"<pre>{esc(results.read_text())}</pre>"
            )
        else:
            latest = f"{progress}<p>No eval results yet.</p>{queued}"
        latest += (
            "<p><small>The eval is checked hourly and runs on every model (strong Gemini "
            "first) when "
            "one is due: no results, results that fell back to keyword search, or results "
            "older than 7 days. If every model is out of quota it pauses and resumes next "
            "hour from its checkpoint.</small></p>"
        )
        learning = _learning_html(settings.data_dir, esc)
        body = (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width, initial-scale=1'>"
            "<title>Usage</title>"
            "<link rel='stylesheet' href='/static/styles.css'></head><body class='page'>"
            "<p><a href='/admin'>← Admin</a></p>"
            f"<h1>System and infra health</h1>{_infra_html(settings.data_dir, esc)}"
            "<h1>Model chain</h1><p>Best first. A model that hits a limit sits out until its "
            "provider says it is back (retry delay, rate-limit reset or the daily reset), "
            "then is used again by itself. Order: the eval and examples chain, strong Gemini "
            f"first. Search embeddings use Gemini embedding.</p>{chain}"
            f"<h1>Latest eval</h1>{latest}{sources_html}"
            f"<h1>Learning</h1>{learning}"
            "<h1>Usage, last 14 days</h1>"
            "<h2>Model calls</h2><table><thead><tr><th>Day</th><th>Model</th><th>Calls</th>"
            "<th>Input tokens</th><th>Output tokens</th><th>Cost (if priced)</th></tr></thead>"
            f"<tbody>{usage}</tbody></table>"
            "<h2>Chat outcomes</h2><table><thead><tr><th>Day</th><th>Outcome</th><th>Count</th>"
            f"</tr></thead><tbody>{outcomes}</tbody></table>"
            "<p><small>Every model call is listed, free tiers included: chat, example answers "
            "and eval runs. Cost is filled in only for models with a price in MODEL_PRICES; "
            "blank means free. Prometheus counters: <code>/metrics</code>.</small></p>"
            "</body></html>"
        )
        return HTMLResponse(body)

    def _files_on_disk(raw: Path) -> dict[str, list[str]]:
        """Per source id, the names of its sources.yaml files the server already has."""
        from cra.corpus.models import load_sources, source_files

        try:
            sources = load_sources(Path("sources.yaml"))
        except (OSError, ValueError):
            return {}
        have: dict[str, list[str]] = {}
        for src in sources:
            names = [dest.name for dest, _ in source_files(raw, src) if dest.exists()]
            if names:
                have[src.id] = names
        return have

    def _missing_files_html(raw: Path, esc) -> str:
        """Files of sources.yaml the server has not got, why (last fetch), and an upload
        form for each: some sites answer servers with a CAPTCHA, which is never bypassed."""
        from cra.corpus.models import load_sources, source_files

        try:
            report = json.loads((raw / ".fetch-report.json").read_text())
        except (OSError, ValueError):
            report = {}
        rows = []
        for src in load_sources(Path("sources.yaml")):
            for dest, url in source_files(raw, src):
                if dest.exists():
                    continue
                fails = report.get(src.id) or []
                why = next((f for f in fails if dest.name in f), fails[0] if fails else "")
                kind = "PDF" if dest.suffix == ".pdf" else "web page (save as HTML)"
                accept = "application/pdf" if dest.suffix == ".pdf" else "text/html,.html,.htm"
                rows.append(
                    f"<tr><td>{esc(src.id)}</td><td>{esc(dest.name)}</td>"
                    f"<td>{esc(why[:300]) or 'not fetched yet'}</td>"
                    f"<td><a href='{esc(url)}' rel='noopener noreferrer'>open the official "
                    f"{kind}</a> in your browser, then upload it:"
                    f"<form method='post' action='/admin/sources/{esc(src.id)}' "
                    "enctype='multipart/form-data'>"
                    f"<input type='hidden' name='file_name' value='{esc(dest.name)}'>"
                    f"<input type='file' name='file' accept='{accept}' required> "
                    "<button type='submit'>Upload</button></form></td></tr>"
                )
        if not rows:
            return ""
        return (
            "<h2>Files the server could not download</h2><p>The fetch retries every run. "
            "Sites that answer servers with a CAPTCHA or a block page (RBI does) need the "
            "file from your browser.</p><table><thead><tr><th>Source</th><th>File</th>"
            f"<th>Last fetch</th><th>Fix</th></tr></thead><tbody>{''.join(rows)}</tbody></table>"
        )

    def _infra_html(data_dir: Path, esc) -> str:
        """The VM's own view (data/ops/health.json, written every 5 minutes by
        cra-health.timer on the host): systemd jobs, disk, memory, the container, TLS,
        the A1 retry, the last backup and deduplicated recent errors. No SSH needed."""
        from datetime import UTC, datetime

        path = data_dir / "ops" / "health.json"
        try:
            snap = json.loads(path.read_text())
        except (OSError, ValueError):
            return (
                "<p>No snapshot from the VM yet. <code>cra-ops health</code> writes "
                "<code>data/ops/health.json</code> every 5 minutes once the next config "
                "sync has installed <code>cra-health-snapshot</code>.</p>"
            )
        if not isinstance(snap, dict):
            return "<p>The VM's snapshot could not be read.</p>"

        def when(value) -> str:
            if not value:
                return "&mdash;"
            try:
                t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            except ValueError:
                return esc(str(value))
            return f"{t.astimezone(UTC):%Y-%m-%d %H:%M} UTC"

        def pill(ok: bool | None, text: str) -> str:
            kind = "warn" if ok is None else ("ok" if ok else "bad")
            return f"<span class='state-pill {kind}'>{esc(text)}</span>"

        def table(head: list[str], rows: list[str]) -> str:
            th = "".join(f"<th>{h}</th>" for h in head)
            return (
                f"<div class='table-scroll'><table><thead><tr>{th}</tr></thead>"
                f"<tbody>{''.join(rows)}</tbody></table></div>"
            )

        problems: list[str] = []
        out = []
        try:
            gen = datetime.fromisoformat(str(snap.get("generated_at")))
            age_min = (datetime.now(UTC) - gen).total_seconds() / 60
        except (TypeError, ValueError):
            age_min = None
        if age_min is None or age_min > 15:
            problems.append("snapshot is stale: cra-health.timer may not be running")
        jobs = [j for j in snap.get("jobs") or [] if isinstance(j, dict)]
        rows = []
        for j in jobs:
            if j.get("error"):
                rows.append(
                    f"<tr><td>{esc(str(j.get('unit')))}</td><td>{pill(None, 'unknown')}</td>"
                    f"<td colspan='2'><small>{esc(str(j['error']))}</small></td></tr>"
                )
                continue
            ok = j.get("result") == "success"
            if not ok:
                problems.append(f"{j.get('unit')} failed")
            label = "OK" if ok else f"FAILED ({j.get('result')}, exit {j.get('exit_status')})"
            if j.get("active") == "activating":
                label, ok = "running now", None
            rows.append(
                f"<tr><td>{esc(str(j.get('unit')))}</td><td>{pill(ok, label)}</td>"
                f"<td>{when(j.get('last_run'))}</td><td>{when(j.get('next_run'))}</td></tr>"
            )
            lines = [str(x) for x in j.get("last_lines") or []]
            if lines:
                rows.append(
                    "<tr><td></td><td colspan='3'><details><summary>Last lines of the failed "
                    f"run</summary><pre>{esc(chr(10).join(lines))}</pre></details></td></tr>"
                )
        if rows:
            out.append(
                "<h2>Jobs</h2>" + table(["Job", "Last result", "Last run", "Next run"], rows)
            )

        res_rows = []
        for d in snap.get("disk") or []:
            if not isinstance(d, dict):
                continue
            if d.get("error"):
                res_rows.append(
                    f"<tr><td>Disk {esc(str(d.get('mount')))}</td><td>{pill(None, 'unknown')}"
                    f"</td><td><small>{esc(str(d['error']))}</small></td></tr>"
                )
                continue
            pct = d.get("used_pct") or 0
            if pct >= 85:
                problems.append(f"disk {d.get('mount')} {pct}% full")
            res_rows.append(
                f"<tr><td>Disk {esc(str(d.get('mount')))}</td>"
                f"<td>{pill(pct < 85, f'{pct}% used')}</td>"
                f"<td>{d.get('free_gb')} GB free of {d.get('size_gb')} GB</td></tr>"
            )
        mem = snap.get("memory") or {}
        if isinstance(mem, dict) and not mem.get("error"):
            ram = mem.get("ram_used_pct") or 0
            res_rows.append(
                f"<tr><td>RAM</td><td>{pill(ram < 90, f'{ram}% used')}</td>"
                f"<td>{mem.get('ram_total_mb')} MB, load {mem.get('load_1m')}</td></tr>"
            )
            if ram >= 90:
                problems.append(f"RAM {ram}% used")
            if mem.get("swap_total_mb"):
                sw = mem.get("swap_used_pct") or 0
                res_rows.append(
                    f"<tr><td>Swap</td><td>{pill(sw < 75, f'{sw}% used')}</td>"
                    f"<td>{mem.get('swap_total_mb')} MB</td></tr>"
                )
                if sw >= 75:
                    problems.append(f"swap {sw}% used")
        if res_rows:
            out.append("<h2>Disk and memory</h2>" + table(["", "Use", "Detail"], res_rows))

        facts = []
        c = snap.get("container") or {}
        if isinstance(c, dict):
            if c.get("error"):
                problems.append("app container: " + str(c["error"]))
                facts.append(("App container", pill(False, str(c["error"]))))
            else:
                healthy = c.get("health") == "healthy"
                if not healthy:
                    problems.append(f"app container {c.get('health') or c.get('status')}")
                facts.append(
                    (
                        "App container",
                        pill(healthy, f"{c.get('status')}, {c.get('health') or 'no check'}")
                        + f" {esc(str(c.get('name') or ''))}, up since "
                        + when(c.get("started_at")),
                    )
                )
                facts.append(
                    (
                        "Image",
                        f"<code>{esc(str(c.get('digest') or c.get('image_id') or ''))}</code> "
                        f"built {when(c.get('image_created'))}",
                    )
                )
            rb = c.get("last_rollback")
            if isinstance(rb, dict):
                facts.append(
                    (
                        "Last rollback",
                        pill(None, when(rb.get("at")))
                        + f" image <code>{esc(str(rb.get('bad_image')))}</code> was "
                        f"{esc(str(rb.get('health')))}, back to "
                        f"<code>{esc(str(rb.get('back_to')))}</code>",
                    )
                )
            else:
                facts.append(("Last rollback", "none recorded"))
            facts.append(("Images refused as unhealthy", str(int(c.get("bad_images") or 0))))
        t = snap.get("tls") or {}
        if isinstance(t, dict):
            if t.get("error"):
                problems.append("TLS check: " + str(t["error"]))
                facts.append(("TLS certificate", pill(False, str(t["error"]))))
            else:
                days = int(t.get("days_left") or 0)
                if days < 14:
                    problems.append(f"TLS certificate expires in {days} days")
                facts.append(
                    (
                        "TLS certificate",
                        pill(days >= 14, f"{days} days left")
                        + f" {esc(str(t.get('domain')))}, until {when(t.get('not_after'))}"
                        + (f", {esc(str(t['issuer']))}" if t.get("issuer") else ""),
                    )
                )
        b = snap.get("backup")
        bjob = next((j for j in jobs if j.get("unit") == "cra-backup"), {})
        if isinstance(b, dict):
            try:
                b_age_h = (
                    datetime.now(UTC)
                    - datetime.fromisoformat(str(b.get("at")).replace("Z", "+00:00"))
                ).total_seconds() / 3600
            except ValueError:
                b_age_h = None
            fresh = b_age_h is not None and b_age_h < 36
            if not fresh:
                problems.append("no good backup in the last 36 hours")
            size = int(b.get("size_bytes") or 0)
            facts.append(
                (
                    "Last good backup",
                    pill(fresh and bjob.get("result", "success") == "success", when(b.get("at")))
                    + f" {esc(str(b.get('name') or ''))}, {size / 2**20:.1f} MB",
                )
            )
        elif bjob.get("result") == "success" and bjob.get("last_run"):
            # Backups made before cra-ops recorded last-backup.json have no marker yet:
            # the job's own result says the last run uploaded one.
            facts.append(
                (
                    "Last good backup",
                    pill(True, when(bjob.get("last_run")))
                    + " (cra-backup OK; size shows after the next run)",
                )
            )
        else:
            facts.append(("Last good backup", "none recorded yet"))
        a1 = snap.get("a1_retry")
        if isinstance(a1, dict):
            text = (
                f"done: {esc(str(a1['done']))}"
                if a1.get("done")
                else f"{int(a1.get('attempts') or 0)} attempts; latest: "
                + esc(str(a1.get("last") or "no answer yet"))
            )
            facts.append(("Ampere A1 retry", text))
        if facts:
            out.append(
                "<h2>Container, TLS and backups</h2>"
                + table(["", "State"], [f"<tr><td>{k}</td><td>{v}</td></tr>" for k, v in facts])
            )

        e = snap.get("errors") or {}
        if isinstance(e, dict):
            items = [i for i in e.get("items") or [] if isinstance(i, dict)]
            head = (
                f"<h2>Recent warnings and errors (last {int(e.get('since_hours') or 24)} h)</h2>"
                f"<p>{int(e.get('total') or 0)} lines from the cra-* jobs and the app, "
                f"grouped; scanned {when(e.get('refreshed_at'))}.</p>"
            )
            if items:
                rows = [
                    f"<tr><td>{esc(str(i.get('source')))}</td><td>{int(i.get('count') or 0)}"
                    f"</td><td>{when(i.get('last_seen'))}</td>"
                    f"<td><small>{esc(str(i.get('message')))}</small></td></tr>"
                    for i in items
                ]
                out.append(head + table(["Source", "Count", "Last seen", "Message"], rows))
            else:
                out.append(head)
            if e.get("notes"):
                out.append(f"<p><small>{esc('; '.join(map(str, e['notes'])))}</small></p>")

        summary = (
            pill(False, f"{len(problems)} need attention") + " " + esc("; ".join(problems))
            if problems
            else pill(True, "all good")
        )
        return (
            f"<p>{summary}</p><p><small>From {esc(str(snap.get('host') or 'the VM'))}, "
            f"written {when(snap.get('generated_at'))} (every 5 minutes).</small></p>"
            + "".join(out)
        )

    def _learning_html(data_dir: Path, esc) -> str:
        """Discovery, self-test and the retrieval settings in use, from the files the daily
        jobs write (the same text as the weekly email, without the chat part)."""
        from datetime import UTC, datetime

        from cra.eval.weekly_report import build_report

        _, text = build_report(data_dir, [])
        text = text.split("== Chat", 1)[0].rstrip()
        runs = []
        for label, path in (
            ("Discovery", data_dir / "discovery" / "report.json"),
            ("Self-test", data_dir / "selftest" / "report.json"),
        ):
            if path.exists():
                when = datetime.fromtimestamp(path.stat().st_mtime, UTC)
                runs.append(f"{label} last ran {when:%Y-%m-%d %H:%M} UTC")
            else:
                runs.append(f"{label} has not run yet")
        try:
            tuning = json.loads((data_dir / "tuning.json").read_text())
            in_use = ", ".join(f"{k} {v}" for k, v in sorted(tuning.items()))
        except (OSError, ValueError):
            in_use = "default retrieval settings (pool 20, rrf_k 60)"
        return (
            f"<p>{esc('; '.join(runs))}. In use: {esc(in_use)}.</p>"
            f"<pre>{esc(text)}</pre>"
            "<p><small>Discovery runs daily (HTTP only). The self-test is checked daily and "
            "runs when the index changed or a week has passed; settings are adopted only if "
            "the golden set does not get worse. The report email goes out weekly.</small></p>"
        )

    def doc_owner(who: access_routes.Caller, request: Request) -> int:
        if who.kind == "user" and who.user is not None:
            return who.user.id
        if who.kind == "admin":
            # The owner's browser sends the /admin Basic credentials on every request once
            # /admin was opened: documents still belong to the signed-in user, if any.
            user = resolve_caller(request, False, required=False)
            if user is not None and user.user is not None:
                return user.user.id
        raise HTTPException(403, "Sign in with Google or GitHub to keep your own documents.")

    @app.get("/api/docs")
    def list_docs(request: Request, who: Annotated[access_routes.Caller, Depends(caller)]):
        uid = doc_owner(who, request)
        limits = get_docs().limits
        return {
            "docs": [vars(d) for d in get_docs().list(uid)],
            "limits": {"max_docs": limits.max_docs, "max_bytes": limits.max_bytes},
        }

    @app.post("/api/docs")
    @rate
    async def upload_doc(
        request: Request,
        who: Annotated[access_routes.Caller, Depends(caller)],
        file: Annotated[UploadFile, File()],
    ):
        from cra.llm.base import LLMUnavailable
        from cra.tenant.docs import DocError

        uid = doc_owner(who, request)
        day = access_routes.today()
        if get_access().count_log("doc_upload", day, actor=f"user:{uid}") >= (
            settings.doc_uploads_per_day
        ):
            raise HTTPException(
                429,
                f"You can upload {settings.doc_uploads_per_day} documents a day. "
                + access_routes.QUOTA_RESET,
            )
        limit = get_docs().limits.max_bytes
        data = await file.read(limit + 1)
        try:
            doc = await run_in_threadpool(get_docs().add, uid, file.filename or "", data)
        except DocError as exc:
            raise HTTPException(400, str(exc)) from exc
        except LLMUnavailable as exc:
            raise HTTPException(503, RATE_LIMITED) from exc
        get_access().log(f"user:{uid}", "doc_upload", f"{doc.id}:{doc.name}")
        return vars(doc)

    # POST alias: the OCI WAF's recommended rules allow only GET, HEAD, POST and OPTIONS,
    # so a browser DELETE never reaches the app behind the load balancer.
    @app.post("/api/docs/{doc_id}/delete", status_code=204)
    @app.delete("/api/docs/{doc_id}", status_code=204)
    def delete_doc(
        request: Request, doc_id: int, who: Annotated[access_routes.Caller, Depends(caller)]
    ):
        uid = doc_owner(who, request)
        if not get_docs().delete(uid, doc_id):
            raise HTTPException(404, "No such document")
        get_access().log(f"user:{uid}", "doc_delete", str(doc_id))
        return Response(status_code=204)

    @app.post("/api/audit")
    @rate
    async def audit_snapshot(
        request: Request,
        creds: Annotated[HTTPBasicCredentials | None, Depends(basic)],
        file: Annotated[UploadFile | None, File()] = None,
        use_demo_snapshot: Annotated[bool, Form()] = False,
    ):
        if file is not None:
            # The demo snapshot is public; auditing your own snapshot needs access.
            resolve_caller(request, basic_ok(request, creds))
            raw = await file.read(MAX_UPLOAD + 1)
            if len(raw) > MAX_UPLOAD:
                raise HTTPException(413, "Snapshot is larger than 2 MB")
            snapshot = _parse(raw)
        elif use_demo_snapshot:
            snapshot = _demo()
        else:
            raise HTTPException(
                400,
                "Upload a snapshot: this app's JSON, terraform show -json output, a Cloud "
                "Asset export, or a Checkov or Trivy JSON report; or use the demo snapshot",
            )
        findings = audit(snapshot)
        return {
            "project_id": snapshot.project_id,
            "findings": [f.model_dump() for f in findings],
            "fixes": [propose_fix(f, snapshot).model_dump() for f in findings],
            "crosswalk": _crosswalk_for({"findings": [f.model_dump() for f in findings]}),
            # Terraform and Cloud Asset exports are converted; the chat sends this form back.
            "snapshot": snapshot.model_dump(mode="json"),
        }

    index_html = versioned_index()

    @app.get("/")
    def index():
        return HTMLResponse(index_html, headers={"Cache-Control": "no-cache"})

    app.mount("/static", RevalidatedStatic(directory=STATIC), name="static")
    return app


def __getattr__(name: str):
    # `uvicorn cra.api.app:app` builds the real app lazily, so importing this
    # module (e.g. in tests) never needs an API key.
    if name == "app":
        return create_app()
    raise AttributeError(name)
