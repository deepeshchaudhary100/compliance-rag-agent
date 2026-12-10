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
