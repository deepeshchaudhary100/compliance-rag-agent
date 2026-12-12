import pytest

from cra.retrieval.hybrid import HybridRetriever, rrf_fuse


def test_rrf_known_values():
    fused = rrf_fuse([["a", "b"], ["b", "c"]], k=60)
    assert [cid for cid, _ in fused] == ["b", "a", "c"]
    assert fused[0][1] == pytest.approx(1 / 61 + 1 / 62)


def test_hybrid_finds_exact_id(store):
    hits = HybridRetriever(store).search("requirement SC-7", k=3, mode="hybrid")
    assert "nist-800-53r5:SC-7:0" in [h.chunk.id for h in hits]


def test_dense_mode_skips_bm25(store):
    calls = []
    original = store.bm25_search
    store.bm25_search = lambda q, k: calls.append(q) or original(q, k)
    hits = HybridRetriever(store).search("boundary traffic", k=3, mode="dense")
    assert len(hits) == 3
    assert calls == []


def test_rerank_fallback_without_reranker(store):
    r = HybridRetriever(store, reranker=None)
    a = [h.chunk.id for h in r.search("remote access", k=4, mode="hybrid")]
    b = [h.chunk.id for h in r.search("remote access", k=4, mode="hybrid_rerank")]
    assert a == b


def test_reranker_reorders(store):
    class Reverse:
        def rerank(self, query, chunks):
            return [(c, float(i)) for i, c in enumerate(chunks)][::-1]

    r = HybridRetriever(store, reranker=Reverse())
    plain = [h.chunk.id for h in r.search("remote access", k=20, mode="hybrid")]
    reranked = [h.chunk.id for h in r.search("remote access", k=20, mode="hybrid_rerank")]
    assert reranked == plain[::-1]


@pytest.mark.parametrize("mode", ["hybrid", "hybrid_rerank", "dense"])
def test_embedding_outage_falls_back_to_keyword_search(store, mode):
    """Out of embedding quota: answer from BM25 instead of hanging or failing the chat."""
    from cra.llm.base import LLMUnavailable

    def down(texts, task):
        raise LLMUnavailable("429 embedding quota")

    store.embedder.embed = down
    hits = HybridRetriever(store).search("requirement SC-7", k=3, mode=mode)
    assert "nist-800-53r5:SC-7:0" in [h.chunk.id for h in hits]


def test_same_query_is_embedded_once(store):
    calls = []
    original = store.embedder.embed
    store.embedder.embed = lambda texts, task: calls.append(task) or original(texts, task)
    store.dense_search("boundary traffic", 3)
    store.dense_search("boundary traffic", 3)
    assert calls.count("query") == 1


def test_fallbacks_are_counted_so_an_eval_can_say_so(store):
    from cra.llm.base import LLMUnavailable

    def down(texts, task):
        raise LLMUnavailable("429")

    r = HybridRetriever(store)
    r.search("boundary traffic", k=3, mode="hybrid")
    assert r.dense_fallbacks == 0
    store.embedder.embed = down
    r.search("remote access", k=3, mode="hybrid")
    assert r.dense_fallbacks == 1
