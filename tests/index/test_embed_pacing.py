"""Ingest must stay under the free tier's embedding tokens-per-minute limit."""

from cra.corpus.models import Chunk
from cra.index.store import IndexStore, TokenPacer, estimate_tokens, token_batches
from cra.llm.fakes import FakeEmbedder


class _Clock:
    def __init__(self):
        self.now = 0.0
        self.slept: list[float] = []

    def __call__(self):
        return self.now

    def sleep(self, s: float):
        self.slept.append(s)
        self.now += s


def test_estimate_tokens_is_conservative():
    assert estimate_tokens("a" * 1500) >= 1500 // 4


def test_batches_never_exceed_token_budget_or_item_cap():
    texts = ["x" * 1500] * 250  # ~375+ tokens each: 100 of them would be ~37k tokens
    batches = token_batches(texts, list(range(250)), max_tokens=10_000, max_items=100)
    assert sum(len(b) for b in batches) == 250
    assert sorted(i for b in batches for i in b) == list(range(250))
    for b in batches:
        assert sum(estimate_tokens(texts[i]) for i in b) <= 10_000
        assert len(b) <= 100


def test_oversized_single_text_still_gets_its_own_batch():
    texts = ["y" * 200_000]
    assert token_batches(texts, [0], max_tokens=10_000, max_items=100) == [[0]]


def test_pacer_waits_when_minute_budget_is_spent():
    clock = _Clock()
    pacer = TokenPacer(tokens_per_minute=20_000, clock=clock, sleep=clock.sleep)
    pacer.acquire(15_000)
    assert clock.slept == []
    pacer.acquire(10_000)  # would make 25k within the minute
    assert sum(clock.slept) >= 60
    pacer.acquire(5_000)
    assert sum(clock.slept) < 61  # the first 15k has aged out; 15k in window now


def test_disabled_pacer_never_sleeps():
    clock = _Clock()
    pacer = TokenPacer(tokens_per_minute=0, clock=clock, sleep=clock.sleep)
    for _ in range(10):
        pacer.acquire(50_000)
    assert clock.slept == []


def test_build_sends_token_sized_batches(tmp_path):
    class Recording(FakeEmbedder):
        def __init__(self):
            super().__init__()
            self.batches: list[int] = []

        def embed(self, texts, task):
            self.batches.append(sum(estimate_tokens(t) for t in texts))
            return super().embed(texts, task)

    chunks = [
        Chunk(
            id=f"s:c{i}:0",
            source_id="s",
            control_id=None,
            section="x",
            text=f"{i} " + "word " * 300,
            url="https://example.test",
        )
        for i in range(60)
    ]
    emb = Recording()
    clock = _Clock()
    store = IndexStore(tmp_path, emb, tokens_per_minute=8_000, clock=clock, sleep=clock.sleep)
    store.build(chunks)
    assert store.is_ready()
    assert max(emb.batches) <= 8_000 * 0.8
    assert len(emb.batches) > 1


def test_progress_file_tracks_embedding(tmp_path):
    import json

    class Recorder(FakeEmbedder):
        def __init__(self, path):
            super().__init__()
            self.seen = []
            self.path = path

        def embed(self, texts, task="document"):
            p = self.path / "progress.json"
            if p.exists():
                self.seen.append(json.loads(p.read_text())["embedded"])
            return super().embed(texts, task)

    path = tmp_path / "index"
    emb = Recorder(path)
    chunks = [
        Chunk(
            id=f"s:C-{i}:0",
            source_id="s",
            control_id=f"C-{i}",
            section="x",
            text="z" * 3000,
            url="u",
        )
        for i in range(6)
    ]
    clock = _Clock()
    IndexStore(path, emb, tokens_per_minute=2000, clock=clock, sleep=clock.sleep).build(chunks)
    final = json.loads((path / "progress.json").read_text())
    assert final["embedded"] == final["total"] == 6
    assert emb.seen and emb.seen == sorted(emb.seen) and emb.seen[-1] < 6
