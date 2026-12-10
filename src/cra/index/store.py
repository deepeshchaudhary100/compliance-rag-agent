"""Persistent dense (Chroma) and keyword (BM25) indexes over the same chunks."""

import json
import re
from pathlib import Path

import chromadb
from chromadb.config import Settings as ChromaSettings
from rank_bm25 import BM25Okapi

from cra.corpus.models import Chunk
from cra.llm.base import Embedder

_COLLECTION = "chunks"
_TOKEN = re.compile(r"[a-z0-9]+(?:[.\-][a-z0-9]+)*")


def tokenize(text: str) -> list[str]:
    """Lowercase tokens that keep IDs like 'sc-7' and '1.3.1' whole."""
    return _TOKEN.findall(text.lower())


class IndexStore:
    def __init__(self, path: Path, embedder: Embedder):
        self.path = Path(path)
        self.embedder = embedder
        self._chunks: dict[str, Chunk] | None = None
        self._bm25: BM25Okapi | None = None
        self._bm25_ids: list[str] = []
        self._client = None

    @property
    def _chunks_file(self) -> Path:
        return self.path / "chunks.jsonl"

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

    def build(self, chunks: list[Chunk]) -> None:
        client = self._chroma()
        if _COLLECTION in [c.name for c in client.list_collections()]:
            client.delete_collection(_COLLECTION)
        collection = self._collection()
        vectors = self.embedder.embed([c.text for c in chunks], task="document")
        for i in range(0, len(chunks), 500):
            batch = chunks[i : i + 500]
            collection.add(ids=[c.id for c in batch], embeddings=vectors[i : i + 500])
        with self._chunks_file.open("w") as f:
            for c in chunks:
                f.write(c.model_dump_json() + "\n")
        self._chunks, self._bm25 = None, None

    def _load(self) -> None:
        if self._chunks is not None:
            return
        self._chunks = {}
        with self._chunks_file.open() as f:
            for line in f:
                chunk = Chunk(**json.loads(line))
                self._chunks[chunk.id] = chunk
        self._bm25_ids = list(self._chunks)
        self._bm25 = BM25Okapi(
            [tokenize(f"{c.control_id or ''} {c.text}") for c in self._chunks.values()]
        )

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
