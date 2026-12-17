"""Application settings, read from environment variables (and .env)."""

import json
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict

RetrievalMode = Literal["dense", "hybrid", "hybrid_rerank"]
ChatProvider = Literal["gemini", "openai_compat"]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    gemini_api_key: str | None = None
    # Gemini chat model (also used for grounded web search). Google recommends 3.x for new
    # projects; 2.5 models are limited to projects that already used them.
    chat_model: str = "gemini-3.8-flash"
    # Which provider answers chat, and which takes over when it is rate-limited or down.
    # Embeddings always use Gemini. "openai_compat" covers Groq, OpenRouter, Cerebras, OpenAI.
    chat_provider: ChatProvider = "gemini"
    fallback_provider: ChatProvider | Literal["none"] = "openai_compat"
    # More Gemini models to try, in order, after CHAT_MODEL and before FALLBACK_PROVIDER
    # (comma-separated). Each model has its own free-tier limits. Models must support
    # function calling: Gemma models do not, so they are not suitable here.
    gemini_fallback_models: str = ""
    # Tried after FALLBACK_PROVIDER, as a last resort (comma-separated). Gemma models are
    # allowed here: they run without tools, so they answer from general knowledge only.
    gemini_last_resort_models: str = ""
    openai_compat_base_url: str = "https://api.groq.com/openai/v1"
    openai_compat_api_key: str | None = None
    openai_compat_model: str = "openai/gpt-oss-120b"
    # Estimated input tokens sent to an OpenAI-compatible model at most (0: no cap). Groq's
    # free tier refuses a request bigger than the model's tokens-per-minute limit (413:
    # gpt-oss-120b 8,000, qwen3 7,000), so long retrieved passages are shortened to fit.
    openai_compat_max_input_tokens: int = 6000
    # Seconds to keep sending chat to the fallback after the primary fails.
    # Sit-out after an error with no provider reset time (503/504 spikes clear in about a
    # minute). Quota limits use the provider's own reset time instead.
    failover_cooldown_s: float = 60.0
    # A chat request answers within this many seconds (the load balancer cuts at 60).
    chat_timeout_s: float = 45.0
    # The streaming chat keeps the connection alive, so a slow model may take longer.
    chat_stream_timeout_s: float = 150.0
    # Ordered model chain, best first: comma-separated provider:model, provider being
    # gemini, groq or openai_compat (groq = the OpenAI-compatible endpoint above). When set
    # it replaces CHAT_MODEL / the fallback settings for the app; entries whose provider has
    # no API key are skipped. Each model sits out until its provider says it is back.
    model_chain: str = ""
    # Eval and the public example answers (showcase jobs): the strong Gemini models first,
    # whose small daily quotas are kept off user chat. Empty: same chain as chat.
    batch_model_chain: str = ""
    # The eval: only the strong Gemini models, so its scores describe them. When their
    # daily quota runs out the eval pauses and resumes from its checkpoint.
    eval_model_chain: str = ""
    # User chat uses only this model while an eval runs or is paused (provider:model).
    eval_reserve_model: str = ""
    # Share model cooldowns between processes (app, example build, eval) through ops.db.
    shared_cooldowns: bool = True
    embed_model: str = "gemini-embedding-001"
    # Embedding tokens sent per minute during ingest (free tier allows 30,000; 0 = no pacing).
    embed_tokens_per_minute: int = 25_000
    data_dir: Path = Path("data")
    models_dir: Path = Path("data/models")
    basic_auth_user: str | None = None
    basic_auth_password: str | None = None
    # Without basic auth the API refuses requests unless this is explicitly true (local use).
    allow_anonymous: bool = False
    # Admin pages (/admin, /admin/usage, /metrics) also need the owner signed in with
    # Google/GitHub (their 2FA), not just the password. Off only when no OAuth is set up.
    admin_owner_session: bool = True
    # GitHub repository whose main-branch CI may trigger an immediate deploy through
    # /api/deploy-hook (GitHub Actions OIDC, no secret). Empty turns the hook off.
    deploy_repo: str = "deepeshchaudhary100/compliance-rag-agent"
    # Sign-in emails allowed to open admin pages (comma-separated). Empty: OWNER_EMAIL.
    # Separate because the mailbox that gets alerts need not be a Google/GitHub login.
    admin_emails: str = ""

    @property
    def admin_email_set(self) -> set[str]:
        raw = self.admin_emails or self.owner_email or ""
        return {e.strip().lower() for e in raw.split(",") if e.strip()}

    rate_limit: str = "20/minute"
    retrieval_mode: RetrievalMode = "hybrid_rerank"
    # TinyBERT (ms-marco-TinyBERT-L-2-v2, ~4 MB) suits 1 GB VMs; MiniLM is more accurate.
    rerank_model: str = "ms-marco-MiniLM-L-12-v2"
    # Lets the agent search the web (Gemini grounding with Google Search) for current facts.
    web_search_enabled: bool = True
    # "open" answers any question and labels answers not backed by the sources;
    # "grounded" refuses anything the indexed sources do not support.
    answer_mode: Literal["grounded", "open"] = "open"
    # --- access control (see docs/adr/0007-access-control.md) ---
    # Public base URL, used in email links and to check the Origin of browser POSTs.
    public_url: str | None = None
    # Signs session cookies and email decision links. Unset: a random one per process.
    session_secret: str | None = None
    # Owner: gets access-request emails and is auto-approved with no daily limit.
    owner_email: str | None = None
    # Weekly learning report and new-version notices (default: owner_email).
    report_email: str | None = None
    # Discovery adds no new documents past this many indexed chunks (RAM on a small VM).
    max_index_chunks: int = 8000
    google_client_id: str | None = None
    google_client_secret: str | None = None
    github_client_id: str | None = None
    github_client_secret: str | None = None
    smtp_host: str = "smtp.resend.com"
    smtp_port: int = 465
    smtp_user: str = "resend"
    smtp_password: str | None = None
    mail_from: str = "Compliance RAG Agent <noreply@notify.vexibit.com>"
    default_daily_limit: int = 10
    # Owner emails for access requests per day (UTC); past it requests still wait on /admin.
    # Anyone can open GitHub accounts, so this keeps a burst from flooding the inbox.
    access_request_emails_per_day: int = 20
    # Document uploads per signed-in user per day (UTC). Each one spends Gemini embedding
    # quota (up to 300 chunks), the same free quota that embeds the standards.
    doc_uploads_per_day: int = 10
    # Answers to the same question (no snapshot, no user documents) are reused this long.
    cache_ttl_hours: int = 168
    # Optional USD prices per million tokens, e.g. {"gemini-3.8-flash": [0.3, 2.5]}.
    # Models without a price show tokens only.
    model_prices: str = ""
    # Bump when the Terms or Privacy Policy change: users accept again at next sign-in.
    terms_version: str = "2026-12-11"

    def for_batch(self) -> "Settings":
        """These settings with the batch chain as the model chain (eval, examples)."""
        if not self.batch_model_chain.strip():
            return self
        return self.model_copy(
            update={"model_chain": self.batch_model_chain, "eval_reserve_model": ""}
        )

    def for_eval(self) -> "Settings":
        """These settings with the eval chain (falls back to the batch chain)."""
        chain = self.eval_model_chain.strip() or self.batch_model_chain.strip()
        return (
            self.model_copy(update={"model_chain": chain, "eval_reserve_model": ""})
            if chain
            else self
        )

    @property
    def model_chain_list(self) -> list[tuple[str, str]]:
        out = []
        for entry in self.model_chain.split(","):
            provider, sep, model = entry.strip().partition(":")
            if sep and model.strip():
                provider = "openai_compat" if provider.strip() == "groq" else provider.strip()
                out.append((provider, model.strip()))
        return out

    @property
    def gemini_fallback_list(self) -> list[str]:
        return [m.strip() for m in self.gemini_fallback_models.split(",") if m.strip()]

    @property
    def gemini_last_resort_list(self) -> list[str]:
        return [m.strip() for m in self.gemini_last_resort_models.split(",") if m.strip()]

    @property
    def model_price_map(self) -> dict[str, tuple[float, float]]:
        if not self.model_prices.strip():
            return {}
        data = json.loads(self.model_prices)
        return {str(k): (float(v[0]), float(v[1])) for k, v in data.items()}

    @property
    def app_db(self) -> Path:
        return self.data_dir / "app.db"

    @property
    def crosswalk_file(self) -> Path:
        return self.data_dir / "crosswalk.json"

    @property
    def index_dir(self) -> Path:
        return self.data_dir / "index"

    @property
    def raw_dir(self) -> Path:
        return self.data_dir / "raw"


@lru_cache
def get_settings() -> Settings:
    return Settings()
