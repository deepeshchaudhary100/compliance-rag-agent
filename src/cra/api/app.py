"""HTTP API and static UI."""

import json
import secrets
import time
import uuid
from collections import defaultdict, deque
from collections.abc import Callable
from functools import lru_cache
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from starlette.middleware.sessions import SessionMiddleware

from cra.access import routes as access_routes
from cra.access.store import AccessStore
from cra.agent.agent import Agent
from cra.audit.fixes import propose_fix
from cra.audit.rules import audit
from cra.audit.snapshot import Snapshot, SnapshotError, load_snapshot
from cra.config import Settings, get_settings
from cra.logging import configure_logging, get_logger, request_id_var

STATIC = Path(__file__).parent / "static"
DEMO_SNAPSHOT = Path(__file__).resolve().parents[3] / "samples" / "gcp_snapshot_demo.json"
MAX_UPLOAD = 2 * 1024 * 1024
RATE_LIMITED = "The model is rate-limited, try again in a minute"
DAILY_QUOTA = "The model's free daily quota is used up; try again tomorrow"
MAX_FAILED_LOGINS = 10
FAILED_LOGIN_WINDOW = 300  # seconds
NOT_READY = "Index not built; run make ingest"
AUTH_NOT_CONFIGURED = (
    "Authentication is not configured: set BASIC_AUTH_USER and BASIC_AUTH_PASSWORD, "
    "or ALLOW_ANONYMOUS=true for local use"
)

log = get_logger("cra.api")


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


def create_app(
    settings: Settings | None = None,
    store=None,
    agent_factory: Callable[[], Agent] | None = None,
    access_store: AccessStore | None = None,
    mailer=None,
    oauth=None,
    doc_store=None,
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
            & secrets.compare_digest(creds.password.encode(), password.encode())
        )
        if not ok:
            recent.append(time.monotonic())
            raise HTTPException(401, "Authentication required", {"WWW-Authenticate": "Basic"})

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

    resolve_caller = access_routes.install(
        app, settings, get_access, mailer, oauth, secret, Depends(require_auth)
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

    @app.get("/api/examples")
    def examples():
        path = settings.data_dir / "examples.json"
        try:
            data = json.loads(path.read_text())
        except (OSError, ValueError):
            return []
        return data if isinstance(data, list) else []

    @app.post("/api/chat")
    @rate
    def chat(
        request: Request,
        body: ChatRequest,
        who: Annotated[access_routes.Caller, Depends(caller)],
    ):
        from cra.llm.base import LLMUnavailable

        quota_user = who.user if who.kind == "user" else None
        used = 0
        if quota_user is not None:
            used = get_access().used_today(quota_user.id, access_routes.today())
            if quota_user.remaining(used) == 0:
                raise HTTPException(
                    429,
                    f"You have used your daily limit of {quota_user.daily_limit} questions. "
                    + access_routes.QUOTA_RESET,
                )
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
        try:
            extra = {"docs": docs} if docs is not None else {}
            answer = agent_factory().run(body.question, snapshot=snapshot, **extra)
        except LLMUnavailable as exc:
            log.warning("llm_unavailable", request_id=rid, error=str(exc))
            daily = "perday" in str(exc).lower().replace(" ", "")
            raise HTTPException(503, DAILY_QUOTA if daily else RATE_LIMITED) from exc
        log.info("agent_trace", request_id=rid, trace=answer.trace)
        remaining = None
        if quota_user is not None:
            # Only answered questions count; a model outage does not use the quota.
            get_access().add_usage(quota_user.id, access_routes.today())
            remaining = quota_user.remaining(used + 1)
        return {**answer.model_dump(), "request_id": rid, "remaining": remaining}

    def doc_owner(who: access_routes.Caller) -> int:
        if who.kind != "user" or who.user is None:
            raise HTTPException(403, "Sign in with Google or GitHub to keep your own documents.")
        return who.user.id

    @app.get("/api/docs")
    def list_docs(who: Annotated[access_routes.Caller, Depends(caller)]):
        uid = doc_owner(who)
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

        uid = doc_owner(who)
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

    @app.delete("/api/docs/{doc_id}", status_code=204)
    def delete_doc(doc_id: int, who: Annotated[access_routes.Caller, Depends(caller)]):
        uid = doc_owner(who)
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
            raise HTTPException(400, "Upload a snapshot JSON file or use the demo snapshot")
        findings = audit(snapshot)
        return {
            "project_id": snapshot.project_id,
            "findings": [f.model_dump() for f in findings],
            "fixes": [propose_fix(f, snapshot).model_dump() for f in findings],
        }

    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html")

    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    return app


def __getattr__(name: str):
    # `uvicorn cra.api.app:app` builds the real app lazily, so importing this
    # module (e.g. in tests) never needs an API key.
    if name == "app":
        return create_app()
    raise AttributeError(name)
