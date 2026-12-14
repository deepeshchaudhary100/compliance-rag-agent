"""Self-test: questions written from the index itself, and retrieval tuning that is
adopted only when the golden set does not get worse."""

import json

from cra.corpus.models import Chunk
from cra.eval.selftest import adopt, make_questions, sample_chunks, score
from cra.llm.base import LLMResponse
from cra.retrieval.tuning import Tuning, load_tuning


def _chunk(i, source="s", text=None):
    return Chunk(
        id=f"{source}:c{i}:0",
        source_id=source,
        control_id=f"C-{i}",
        section="x",
        text=text or f"control {i} requires encryption of data at rest with managed keys " * 4,
        url="u",
    )


def test_sampling_covers_every_source_and_is_repeatable():
    chunks = [_chunk(i, "big") for i in range(100)] + [_chunk(i, "small") for i in range(5)]
    a = sample_chunks(chunks, n=20, seed=7)
    assert sample_chunks(chunks, n=20, seed=7) == a
    assert {c.source_id for c in a} == {"big", "small"}
    assert len(a) == 20
    assert all(len(c.text) >= 200 for c in a)


class QLLM:
    def __init__(self):
        self.calls = 0

    def generate(self, messages, tools):
        self.calls += 1
        return LLMResponse(text='{"question": "How must data at rest be protected?"}')


def test_questions_are_cached_per_chunk_text(tmp_path):
    cache = tmp_path / "q.jsonl"
    llm = QLLM()
    chunks = [_chunk(1), _chunk(2)]
    qs = make_questions(llm, chunks, cache)
    assert [q["chunk_id"] for q in qs] == ["s:c1:0", "s:c2:0"] and llm.calls == 2
    make_questions(llm, chunks, cache)
    assert llm.calls == 2  # reused
    changed = [_chunk(1, text="a different passage about multi-factor authentication " * 5)]
    make_questions(llm, changed, cache)
    assert llm.calls == 3  # the chunk changed: a new question


class FakeRetriever:
    def __init__(self, ranks):
        self.ranks = ranks  # question -> list of chunk ids

    def search(self, q, k=5, mode="hybrid_rerank"):
        from cra.retrieval.hybrid import Hit

        return [
            Hit(
                _chunk(0)
                if False
                else Chunk(id=c, source_id="s", control_id=None, section="", text="", url=""),
                1.0,
            )
            for c in self.ranks[q][:k]
        ]


def test_score_counts_the_source_chunk_in_the_top_five():
    qs = [{"question": "a", "chunk_id": "x"}, {"question": "b", "chunk_id": "y"}]
    r = FakeRetriever({"a": ["x", "1"], "b": ["1", "2", "3", "4", "5", "y"]})
    hit, mrr = score(r, qs)
    assert hit == 0.5 and mrr == 0.5


def test_tuning_is_adopted_only_when_the_golden_set_does_not_regress(tmp_path):
    path = tmp_path / "tuning.json"
    current, better = Tuning(), Tuning(pool=40)
    ok = adopt(
        path,
        current,
        better,
        golden_current=(0.84, 0.68),
        golden_new=(0.86, 0.68),
        evidence={"synthetic": [0.7, 0.8]},
    )
    assert ok and load_tuning(path) == better
    worse = Tuning(pool=10)
    ok = adopt(
        path, better, worse, golden_current=(0.86, 0.68), golden_new=(0.80, 0.70), evidence={}
    )
    assert not ok and load_tuning(path) == better  # unchanged
    history = [
        json.loads(line) for line in (tmp_path / "tuning-history.jsonl").read_text().splitlines()
    ]
    assert [h["adopted"] for h in history] == [True, False]


def test_retriever_reads_the_tuning_file(tmp_path):
    from cra.index.store import IndexStore
    from cra.llm.fakes import FakeEmbedder
    from cra.retrieval.hybrid import HybridRetriever

    store = IndexStore(tmp_path / "idx", FakeEmbedder())
    store.build([_chunk(i) for i in range(30)])
    path = tmp_path / "tuning.json"
    r = HybridRetriever(store, None, tuning_file=path)
    assert r.tuning().pool == 20
    path.write_text(json.dumps({"pool": 30, "rrf_k": 40}))
    assert r.tuning() == Tuning(pool=30, rrf_k=40)
    assert len(r.search("encryption", k=5, mode="hybrid")) == 5


def test_selftest_runs_weekly_on_the_vm():
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    ops = (root / "deploy/ops.sh").read_text()
    assert "deploy/systemd/cra-selftest.timer:/etc/systemd/system/cra-selftest.timer" in ops
    assert "cra-selftest.timer" in ops[ops.index("ensure_units() {") :]
    assert "--selftest)" in (root / "deploy/run-eval.sh").read_text()
