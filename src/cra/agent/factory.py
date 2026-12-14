"""Wire the real components together from settings."""

import sys

from cra.agent.agent import Agent
from cra.config import Settings, get_settings
from cra.crosswalk import Crosswalk
from cra.index.store import IndexStore
from cra.llm.gemini import GeminiEmbedder, GeminiWebSearch
from cra.llm.providers import build_chat
from cra.logging import get_logger
from cra.retrieval.hybrid import FlashrankReranker, HybridRetriever

log = get_logger(__name__)


def build_store(settings: Settings) -> IndexStore:
    return IndexStore(settings.index_dir, GeminiEmbedder(settings))


def build_agent(settings: Settings, store: IndexStore | None = None) -> Agent:
    reranker = None
    if settings.retrieval_mode == "hybrid_rerank":
        try:
            reranker = FlashrankReranker(
                model=settings.rerank_model, cache_dir=str(settings.models_dir)
            )
        except Exception as exc:  # model download blocked or not cached
            log.warning("reranker_load_failed", error=str(exc))
    retriever = HybridRetriever(
        store or build_store(settings), reranker, tuning_file=settings.data_dir / "tuning.json"
    )
    web = GeminiWebSearch(settings) if settings.web_search_enabled else None
    return Agent(
        build_chat(settings),
        retriever,
        retrieval_mode=settings.retrieval_mode,
        web_searcher=web,
        mode=settings.answer_mode,
        crosswalk=Crosswalk(settings.crosswalk_file),
    )


if __name__ == "__main__":
    answer = build_agent(get_settings()).run(" ".join(sys.argv[1:]))
    print(answer.text)
    for c in answer.citations:
        print(f"  [{c.chunk_id}] {c.url}")
