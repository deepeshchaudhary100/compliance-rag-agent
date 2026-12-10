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
from fastapi.responses import FileResponse, JSONResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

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
    limiter = Limiter(key_func=get_remote_address)
    app.state.limiter = limiter
    basic = HTTPBasic(auto_error=False)
    failed_logins: dict[str, deque[float]] = defaultdict(deque)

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

    @app.get("/healthz")
    def healthz():
        return {"status": "ok", "index_ready": store.is_ready()}

    @app.post("/api/chat", dependencies=[Depends(require_auth)])
    @rate
    def chat(request: Request, body: ChatRequest):
        from cra.llm.base import LLMUnavailable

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
        try:
            answer = agent_factory().run(body.question, snapshot=snapshot)
        except LLMUnavailable as exc:
            log.warning("llm_unavailable", request_id=rid, error=str(exc))
            daily = "perday" in str(exc).lower().replace(" ", "")
            raise HTTPException(503, DAILY_QUOTA if daily else RATE_LIMITED) from exc
        log.info("agent_trace", request_id=rid, trace=answer.trace)
        return {**answer.model_dump(), "request_id": rid}

    @app.post("/api/audit", dependencies=[Depends(require_auth)])
    @rate
    async def audit_snapshot(
        request: Request,
        file: Annotated[UploadFile | None, File()] = None,
        use_demo_snapshot: Annotated[bool, Form()] = False,
    ):
        if file is not None:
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

    @app.get("/", dependencies=[Depends(require_auth)])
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
