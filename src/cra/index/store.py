"""Persistent dense (Chroma) and keyword (BM25) indexes over the same chunks.

Build is safe to interrupt: embeddings are cached on disk so a rerun only embeds new text,
and the live index keeps serving until the new vectors are in hand. If the embedding quota
runs out part way, the chunks already embedded are indexed (partial.json records it) and
IndexIncomplete is raised so the rest is embedded on a later run.
"""

import hashlib
import json
import re
import threading
import time
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import chromadb
from chromadb.config import Settings as ChromaSettings
from rank_bm25 import BM25Okapi

from cra.corpus.models import Chunk
from cra.llm.base import Embedder, LLMUnavailable

_COLLECTION = "chunks"
_TOKEN = re.compile(r"[a-z0-9]+(?:[.\-][a-z0-9]+)*")
_EMBED_BATCH = 100


def tokenize(text: str) -> list[str]:
    """Lowercase tokens that keep IDs like 'sc-7' and '1.3.1' whole."""
    return _TOKEN.findall(text.lower())


def estimate_tokens(text: str) -> int:
    """Upper-bound token estimate (about 3 characters per token for dense standards text)."""
    return len(text) // 3 + 1


def token_batches(
    texts: list[str], indices: list[int], max_tokens: int, max_items: int
) -> list[list[int]]:
    """Group indices so each batch stays under max_tokens and max_items (a lone oversized
    text still gets a batch of its own)."""
    batches: list[list[int]] = []
    current: list[int] = []
    used = 0
    for i in indices:
        n = estimate_tokens(texts[i])
        if current and (used + n > max_tokens or len(current) >= max_items):
            batches.append(current)
            current, used = [], 0
        current.append(i)
        used += n
    if current:
        batches.append(current)
    return batches


class TokenPacer:
    """Keep the tokens sent in any 60-second window under a per-minute limit (0 = off)."""

    def __init__(
        self,
        tokens_per_minute: int,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.limit = tokens_per_minute
        self._clock = clock
        self._sleep = sleep
        self._sent: deque[tuple[float, int]] = deque()

    def acquire(self, tokens: int) -> None:
        if self.limit <= 0:
            return
        while True:
            now = self._clock()
            while self._sent and self._sent[0][0] <= now - 60:
                self._sent.popleft()
            used = sum(n for _, n in self._sent)
            if not self._sent or used + tokens <= self.limit:
                break
            self._sleep(self._sent[0][0] + 60 - now)
        self._sent.append((self._clock(), tokens))


class IndexIncomplete(Exception):
    """Only part of the chunks could be embedded (quota); those are indexed and serving."""

    def __init__(self, indexed: int, total: int, reason: str):
        super().__init__(f"indexed {indexed} of {total} chunks: {reason}")
        self.indexed, self.total, self.reason = indexed, total, reason


def _embedder_id(embedder: Embedder) -> str:
    return f"{type(embedder).__name__}:{getattr(embedder, 'model', '')}"


class IndexStore:
    def __init__(
        self,
        path: Path,
        embedder: Embedder,
        tokens_per_minute: int = 0,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.path = Path(path)
        self.embedder = embedder
        # Repeat questions (examples, eval, popular asks) skip the embedding API.
        self._query_vectors: dict[str, list[float]] = {}
        # Free-tier embedding quotas are per minute in tokens: a batch above the limit can
        # never succeed, so batches are sized to 80% of it and sends are paced.
        self._pacer = TokenPacer(tokens_per_minute, clock, sleep)
        self._batch_tokens = int(tokens_per_minute * 0.8) if tokens_per_minute > 0 else 10**9
        self._lock = threading.Lock()
        self._loaded_mtime: int | None = None
        self._chunks: dict[str, Chunk] = {}
        self._bm25: BM25Okapi | None = None
        self._bm25_ids: list[str] = []
        self._client = None

    @property
    def _chunks_file(self) -> Path:
        return self.path / "chunks.jsonl"

    @property
    def _cache_file(self) -> Path:
        return self.path / "embed_cache.jsonl"

    def _chroma(self):
        if self._client is None:
            self.path.mkdir(parents=True, exist_ok=True)
            self._client = chromadb.PersistentClient(
                path=str(self.path / "chroma"),
                settings=ChromaSettings(anonymized_telemetry=False),
            )
        return self._client

    def _collection(self):
        return self._chroma().get_or_create_collection(
            _COLLECTION, embedding_function=None, metadata={"hnsw:space": "cosine"}
        )

    def version(self) -> str:
        """Changes whenever a build completes (used to invalidate cached answers)."""
        try:
            return str(self._chunks_file.stat().st_mtime_ns)
        except FileNotFoundError:
            return ""

    def is_ready(self) -> bool:
        return self._chunks_file.exists() and self._chunks_file.stat().st_size > 0

    # --- build ---------------------------------------------------------------

    def _cached_embed(
        self, texts: list[str]
    ) -> tuple[list[list[float] | None], LLMUnavailable | None]:
        """Vectors for texts (None where the provider refused), and the refusal if any."""
        prefix = _embedder_id(self.embedder)
        keys = [f"{prefix}:{hashlib.sha256(t.encode()).hexdigest()}" for t in texts]
        cache: dict[str, list[float]] = {}
        if self._cache_file.exists():
            with self._cache_file.open() as f:
                for line in f:
                    row = json.loads(line)
                    cache[row["k"]] = row["v"]
        todo = [i for i, k in enumerate(keys) if k not in cache]
        done = len(keys) - len(todo)
        self._write_progress(done, len(keys))
        refused: LLMUnavailable | None = None
        for batch in token_batches(texts, todo, self._batch_tokens, _EMBED_BATCH):
            self._pacer.acquire(sum(estimate_tokens(texts[i]) for i in batch))
            try:
                vectors = self.embedder.embed([texts[i] for i in batch], task="document")
            except LLMUnavailable as e:  # quota: keep what is embedded, finish later
                refused = e
                break
            with self._cache_file.open("a") as f:  # persisted per batch: a rerun resumes
                for i, vec in zip(batch, vectors, strict=True):
                    cache[keys[i]] = vec
                    f.write(json.dumps({"k": keys[i], "v": vec}) + "\n")
            done += len(batch)
            self._write_progress(done, len(keys))
        return [cache.get(k) for k in keys], refused

    def _write_progress(self, embedded: int, total: int) -> None:
        """Ingest progress for /healthz, written atomically after every batch."""
        tmp = self.path / "progress.tmp"
        tmp.write_text(
            json.dumps(
                {
                    "embedded": embedded,
                    "total": total,
                    "updated_at": datetime.now(UTC).isoformat(timespec="seconds"),
                }
            )
        )
        tmp.replace(self.path / "progress.json")

    def build(self, chunks: list[Chunk]) -> None:
        self.path.mkdir(parents=True, exist_ok=True)
        all_vectors, refused = self._cached_embed([c.text for c in chunks])
        have = [i for i, v in enumerate(all_vectors) if v is not None]
        if refused is not None and not have:
            raise refused  # nothing to add: the current index keeps serving unchanged
        total = len(chunks)
        chunks = [chunks[i] for i in have]
        vectors = [all_vectors[i] for i in have]
        # Swap: from here to the rename below (seconds), the index is briefly not ready.
        self._chunks_file.unlink(missing_ok=True)
        client = self._chroma()
        if _COLLECTION in [c.name for c in client.list_collections()]:
            client.delete_collection(_COLLECTION)
        collection = self._collection()
        for i in range(0, len(chunks), 500):
            batch = chunks[i : i + 500]
            collection.add(ids=[c.id for c in batch], embeddings=vectors[i : i + 500])
        tmp = self._chunks_file.with_suffix(".tmp")
        with tmp.open("w") as f:
            for c in chunks:
                f.write(c.model_dump_json() + "\n")
        tmp.replace(self._chunks_file)
        partial = self.path / "partial.json"
        if refused is None:
            partial.unlink(missing_ok=True)
            return
        reason = str(refused)[:300]
        partial.write_text(json.dumps({"indexed": len(chunks), "total": total, "reason": reason}))
        raise IndexIncomplete(len(chunks), total, reason)

    # --- read ----------------------------------------------------------------

    def _load(self) -> None:
        mtime = self._chunks_file.stat().st_mtime_ns
        if mtime == self._loaded_mtime:
            return
        with self._lock:
            if mtime == self._loaded_mtime:
                return
            chunks: dict[str, Chunk] = {}
            with self._chunks_file.open() as f:
                for line in f:
                    chunk = Chunk(**json.loads(line))
                    chunks[chunk.id] = chunk
            ids = list(chunks)
            bm25 = BM25Okapi([tokenize(f"{c.control_id or ''} {c.text}") for c in chunks.values()])
            # Swap in fully built structures only, so readers never see a half-loaded index.
            self._chunks, self._bm25_ids, self._bm25 = chunks, ids, bm25
            self._loaded_mtime = mtime

    def source_counts(self) -> dict[str, dict[str, int]]:
        """Chunks per source, and how many carry a control id (what the eval matches on)."""
        self._load()
        out: dict[str, dict[str, int]] = {}
        for c in self._chunks.values():
            row = out.setdefault(c.source_id, {"chunks": 0, "with_control": 0})
            row["chunks"] += 1
            row["with_control"] += bool(c.control_id)
        return out

    def chunks(self) -> list[Chunk]:
        """Every indexed chunk (the self-test samples from these)."""
        self._load()
        return list(self._chunks.values())

    def get(self, chunk_id: str) -> Chunk:
        self._load()
        return self._chunks[chunk_id]

    def dense_search(self, query: str, k: int) -> list[tuple[str, float]]:
        self._load()
        vector = self._query_vectors.get(query)
        if vector is None:
            vector = self.embedder.embed([query], task="query")[0]
            if len(self._query_vectors) >= 512:  # bounded: drop the oldest
                self._query_vectors.pop(next(iter(self._query_vectors)))
            self._query_vectors[query] = vector
        res = self._collection().query(query_embeddings=[vector], n_results=k)
        pairs = zip(res["ids"][0], res["distances"][0], strict=True)
        return [(cid, 1.0 - dist) for cid, dist in pairs]

    def bm25_search(self, query: str, k: int) -> list[tuple[str, float]]:
        self._load()
        scores = self._bm25.get_scores(tokenize(query))
        ranked = sorted(zip(self._bm25_ids, scores, strict=True), key=lambda p: p[1], reverse=True)
        return [(cid, float(s)) for cid, s in ranked[:k] if s > 0]
