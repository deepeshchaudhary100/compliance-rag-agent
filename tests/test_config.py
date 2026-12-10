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


def test_models_dir_default_and_override(monkeypatch):
    from pathlib import Path

    monkeypatch.delenv("MODELS_DIR", raising=False)
    assert Settings(_env_file=None).models_dir == Path("data/models")
    monkeypatch.setenv("MODELS_DIR", "/app/models")
    assert Settings(_env_file=None).models_dir == Path("/app/models")


def test_rerank_model_setting_reaches_reranker(monkeypatch):
    import cra.agent.factory as factory

    seen = {}

    class Spy:
        def __init__(self, model, cache_dir):
            seen["model"] = model

        def rerank(self, query, chunks):
            return []

    monkeypatch.setattr(factory, "FlashrankReranker", Spy)
    s = Settings(_env_file=None, rerank_model="ms-marco-TinyBERT-L-2-v2")
    factory.build_agent(s, store=object())
    assert seen["model"] == "ms-marco-TinyBERT-L-2-v2"
    assert Settings(_env_file=None).rerank_model == "ms-marco-MiniLM-L-12-v2"
