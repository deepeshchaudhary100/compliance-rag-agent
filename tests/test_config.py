from cra.config import Settings


def test_defaults(monkeypatch):
    for var in ("CHAT_MODEL", "EMBED_MODEL", "RETRIEVAL_MODE"):
        monkeypatch.delenv(var, raising=False)
    settings = Settings(_env_file=None)
    assert settings.chat_model == "gemini-2.5-flash"
    assert settings.embed_model == "gemini-embedding-001"
    assert settings.retrieval_mode == "hybrid_rerank"
    assert settings.rate_limit == "20/minute"


def test_env_override(monkeypatch):
    monkeypatch.setenv("RETRIEVAL_MODE", "dense")
    assert Settings(_env_file=None).retrieval_mode == "dense"
