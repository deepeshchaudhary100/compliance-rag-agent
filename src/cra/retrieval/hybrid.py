"""Hybrid retrieval: BM25 + dense, fused with reciprocal rank fusion, optional rerank."""

from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol

from cra.corpus.models import Chunk
from cra.index.store import IndexStore
from cra.logging import get_logger
from cra.retrieval.tuning import Tuning, load_tuning

Mode = Literal["dense", "hybrid", "hybrid_rerank"]
POOL = 20
log = get_logger(__name__)


@dataclass(frozen=True)
class Hit:
    chunk: Chunk
    score: float


class Reranker(Protocol):
    def rerank(self, query: str, chunks: list[Chunk]) -> list[tuple[Chunk, float]]: ...


def rrf_fuse(rankings: list[list[str]], k: int = 60) -> list[tuple[str, float]]:
    scores: dict[str, float] = {}
    for ranking in rankings:
        for rank, cid in enumerate(ranking, start=1):
            scores[cid] = scores.get(cid, 0.0) + 1.0 / (k + rank)
    return sorted(scores.items(), key=lambda p: p[1], reverse=True)


class FlashrankReranker:
    """Small ONNX cross-encoder; runs on CPU without torch."""

    def __init__(self, model: str = "ms-marco-MiniLM-L-12-v2", cache_dir: str = "data/models"):
        from flashrank import Ranker

        self._ranker = Ranker(model_name=model, cache_dir=cache_dir)

    def rerank(self, query: str, chunks: list[Chunk]) -> list[tuple[Chunk, float]]:
        from flashrank import RerankRequest

        passages = [{"id": i, "text": c.text} for i, c in enumerate(chunks)]
        results = self._ranker.rerank(RerankRequest(query=query, passages=passages))
        return [(chunks[r["id"]], float(r["score"])) for r in results]


class HybridRetriever:
    def __init__(
        self,
        store: IndexStore,
        reranker: Reranker | None = None,
        tuning_file: Path | None = None,
        tuning: Tuning | None = None,
    ):
        self.store = store
        self.reranker = reranker
        # tuning: fixed settings (the self-test trying one); tuning_file: the adopted ones.
        self._fixed = tuning
        self._tuning_file = tuning_file
        # Searches answered by BM25 alone because embedding failed (an eval reports this).
        self.dense_fallbacks = 0

    def tuning(self) -> Tuning:
        return self._fixed or load_tuning(self._tuning_file)

    def search(self, query: str, k: int = 5, mode: Mode = "hybrid_rerank") -> list[Hit]:
        t = self.tuning()
        pool = t.pool
        try:
            dense = self.store.dense_search(query, pool)
        except Exception as exc:  # embedding quota or outage: keyword search still answers
            self.dense_fallbacks += 1
            log.warning("dense_search_unavailable", fallback="bm25", error=str(exc)[:200])
            dense, mode = [], ("hybrid" if mode == "dense" else mode)
        if mode == "dense":
            return [Hit(self.store.get(cid), s) for cid, s in dense[:k]]

        fused = rrf_fuse(
            [[cid for cid, _ in dense], [cid for cid, _ in self.store.bm25_search(query, pool)]],
            k=t.rrf_k,
        )
        if mode == "hybrid_rerank" and self.reranker is None:
            log.warning("reranker_unavailable", fallback="hybrid")
            mode = "hybrid"
        if mode == "hybrid":
            return [Hit(self.store.get(cid), s) for cid, s in fused[:k]]

        candidates = [self.store.get(cid) for cid, _ in fused[:pool]]
        reranked = self.reranker.rerank(query, candidates)
        return [Hit(c, s) for c, s in reranked[:k]]
