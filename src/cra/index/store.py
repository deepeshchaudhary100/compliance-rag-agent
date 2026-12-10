"""Persistent dense (Chroma) and keyword (BM25) indexes over the same chunks.

Build is safe to interrupt: chunks.jsonl (the "ready" marker) is removed first and
written last, and embeddings are cached on disk so a rerun only embeds new text.
"""

import hashlib
import json
import re
import threading
from pathlib import Path

import chromadb
from chromadb.config import Settings as ChromaSettings
from rank_bm25 import BM25Okapi

from cra.corpus.models import Chunk
from cra.llm.base import Embedder

_COLLECTION = "chunks"
_TOKEN = re.compile(r"[a-z0-9]+(?:[.\-][a-z0-9]+)*")
_EMBED_BATCH = 100


def tokenize(text: str) -> list[str]:
    """Lowercase tokens that keep IDs like 'sc-7' and '1.3.1' whole."""
    return _TOKEN.findall(text.lower())


def _embedder_id(embedder: Embedder) -> str:
    return f"{type(embedder).__name__}:{getattr(embedder, 'model', '')}"


class IndexStore:
    def __init__(self, path: Path, embedder: Embedder):
        self.path = Path(path)
        self.embedder = embedder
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

    def is_ready(self) -> bool:
        return self._chunks_file.exists() and self._chunks_file.stat().st_size > 0

    # --- build ---------------------------------------------------------------

    def _cached_embed(self, texts: list[str]) -> list[list[float]]:
        prefix = _embedder_id(self.embedder)
        keys = [f"{prefix}:{hashlib.sha256(t.encode()).hexdigest()}" for t in texts]
        cache: dict[str, list[float]] = {}
        if self._cache_file.exists():
            with self._cache_file.open() as f:
                for line in f:
                    row = json.loads(line)
                    cache[row["k"]] = row["v"]
        todo = [i for i, k in enumerate(keys) if k not in cache]
        for start in range(0, len(todo), _EMBED_BATCH):
            batch = todo[start : start + _EMBED_BATCH]
            vectors = self.embedder.embed([texts[i] for i in batch], task="document")
            with self._cache_file.open("a") as f:  # persisted per batch: a rerun resumes
                for i, vec in zip(batch, vectors, strict=True):
                    cache[keys[i]] = vec
                    f.write(json.dumps({"k": keys[i], "v": vec}) + "\n")
        return [cache[k] for k in keys]

    def build(self, chunks: list[Chunk]) -> None:
        self.path.mkdir(parents=True, exist_ok=True)
        self._chunks_file.unlink(missing_ok=True)  # not ready until the build completes
        vectors = self._cached_embed([c.text for c in chunks])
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

    def get(self, chunk_id: str) -> Chunk:
        self._load()
        return self._chunks[chunk_id]

    def dense_search(self, query: str, k: int) -> list[tuple[str, float]]:
        self._load()
        vector = self.embedder.embed([query], task="query")[0]
        res = self._collection().query(query_embeddings=[vector], n_results=k)
        pairs = zip(res["ids"][0], res["distances"][0], strict=True)
        return [(cid, 1.0 - dist) for cid, dist in pairs]

    def bm25_search(self, query: str, k: int) -> list[tuple[str, float]]:
        self._load()
        scores = self._bm25.get_scores(tokenize(query))
        ranked = sorted(zip(self._bm25_ids, scores, strict=True), key=lambda p: p[1], reverse=True)
        return [(cid, float(s)) for cid, s in ranked[:k] if s > 0]
