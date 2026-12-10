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
