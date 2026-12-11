"""Application settings, read from environment variables (and .env)."""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict

RetrievalMode = Literal["dense", "hybrid", "hybrid_rerank"]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    gemini_api_key: str | None = None
    chat_model: str = "gemini-2.5-flash"
    embed_model: str = "gemini-embedding-001"
    data_dir: Path = Path("data")
    models_dir: Path = Path("data/models")
    basic_auth_user: str | None = None
    basic_auth_password: str | None = None
    # Without basic auth the API refuses requests unless this is explicitly true (local use).
    allow_anonymous: bool = False
    rate_limit: str = "20/minute"
    retrieval_mode: RetrievalMode = "hybrid_rerank"
    # TinyBERT (ms-marco-TinyBERT-L-2-v2, ~4 MB) suits 1 GB VMs; MiniLM is more accurate.
    rerank_model: str = "ms-marco-MiniLM-L-12-v2"
    # Lets the agent search the web (Gemini grounding with Google Search) for current facts.
    web_search_enabled: bool = True

    @property
    def index_dir(self) -> Path:
        return self.data_dir / "index"

    @property
    def raw_dir(self) -> Path:
        return self.data_dir / "raw"


@lru_cache
def get_settings() -> Settings:
    return Settings()
