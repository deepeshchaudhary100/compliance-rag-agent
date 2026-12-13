from cra.corpus.models import Chunk
from cra.index.store import IndexStore
from cra.llm.fakes import FakeEmbedder


def _chunks():
    rows = [
        ("AC-6", "AC-6 LEAST PRIVILEGE grant only the access needed for assigned tasks"),
        ("SC-7", "SC-7 BOUNDARY PROTECTION monitor and control traffic at the boundary"),
        ("IA-5", "IA-5 AUTHENTICATOR MANAGEMENT rotate keys and passwords on a schedule"),
        ("AU-2", "AU-2 EVENT LOGGING decide which events the system logs"),
        (None, "Use Identity-Aware Proxy instead of opening SSH to the internet"),
    ]
    return [
        Chunk(
            id=f"src:{cid or 'sec'}:0",
            source_id="src",
            control_id=cid,
            section=text.split(" ")[0],
            text=text,
            url="https://example.test",
        )
        for cid, text in rows
    ]


def test_empty_not_ready(tmp_path):
    assert IndexStore(tmp_path, FakeEmbedder()).is_ready() is False


def test_build_then_reload(tmp_path):
    chunks = _chunks()
    IndexStore(tmp_path, FakeEmbedder()).build(chunks)
    store = IndexStore(tmp_path, FakeEmbedder())
    assert store.is_ready() is True
    assert store.get("src:SC-7:0") == chunks[1]
    hits = store.dense_search("boundary traffic control", k=2)
    assert hits[0][0] == "src:SC-7:0"
    assert len(hits) == 2


def test_bm25_exact_id(tmp_path):
    store = IndexStore(tmp_path, FakeEmbedder())
    store.build(_chunks())
    assert store.bm25_search("SC-7", k=3)[0][0] == "src:SC-7:0"


def test_rebuild_replaces_old_chunks(tmp_path):
    store = IndexStore(tmp_path, FakeEmbedder())
    store.build(_chunks())
    store.build(_chunks()[:2])
    assert len(store.dense_search("anything", k=10)) == 2


class _QuotaAfter(FakeEmbedder):
    """Embeds texts it has seen in `known`; anything new hits the daily quota."""

    def __init__(self, known):
        super().__init__()
        self.known = {c.text for c in known}

    def embed(self, texts, task):
        from cra.llm.base import LLMUnavailable

        if any(t not in self.known for t in texts):
            raise LLMUnavailable("429 daily quota", retry_after=70000)
        return super().embed(texts, task)


_QuotaAfter.__name__ = "FakeEmbedder"  # same embedder id: shares the on-disk vector cache


def _extra():
    return [
        Chunk(
            id=f"new:{n}",
            source_id="new",
            control_id=None,
            section="s",
            text=f"new source text number {n} about encryption at rest",
            url="https://x.test",
        )
        for n in range(2)
    ]


def test_quota_mid_rebuild_keeps_serving_and_indexes_what_was_embedded(tmp_path):
    import json

    import pytest

    from cra.index.store import IndexIncomplete

    old = _chunks()
    IndexStore(tmp_path, FakeEmbedder()).build(old)
    store = IndexStore(tmp_path, _QuotaAfter(old))
    with pytest.raises(IndexIncomplete) as err:
        store.build(old + _extra())
    assert (err.value.indexed, err.value.total) == (5, 7)
    assert store.is_ready()  # chat keeps answering from the embedded part
    assert len(IndexStore(tmp_path, FakeEmbedder()).dense_search("boundary", k=10)) == 5
    assert json.loads((tmp_path / "partial.json").read_text())["total"] == 7
    # Quota back: the next run finishes the job and clears the marker.
    IndexStore(tmp_path, FakeEmbedder()).build(old + _extra())
    assert not (tmp_path / "partial.json").exists()
    assert len(IndexStore(tmp_path, FakeEmbedder()).dense_search("x", k=10)) == 7


def test_quota_before_anything_new_leaves_the_old_index_untouched(tmp_path):
    import pytest

    from cra.llm.base import LLMUnavailable

    IndexStore(tmp_path, FakeEmbedder()).build(_chunks())
    store = IndexStore(tmp_path, _QuotaAfter([]))
    with pytest.raises(LLMUnavailable):
        store.build(_extra())
    assert store.is_ready()
    assert store.get("src:SC-7:0").control_id == "SC-7"
