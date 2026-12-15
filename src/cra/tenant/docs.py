"""Each signed-in user's own documents (policies, runbooks), searchable next to the standards.

Isolation is structural: every query takes the owner's user id and filters on it in SQL,
and no API route accepts a user id from the client. The store is small by design (a few
documents per user), so dense search is a brute-force cosine over that user's vectors and
BM25 is built per query from the same rows; nothing is shared between users.
"""

from __future__ import annotations

import io
import json
import math
import re
import sqlite3
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from rank_bm25 import BM25Okapi

from cra.corpus.chunk import chunk_document
from cra.corpus.models import Chunk, Source
from cra.index.store import tokenize
from cra.llm.base import Embedder
from cra.retrieval.hybrid import Hit, rrf_fuse

_SCHEMA = """
CREATE TABLE IF NOT EXISTS docs (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  bytes INTEGER NOT NULL,
  chunks INTEGER NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS doc_chunks (
  id TEXT PRIMARY KEY,
  doc_id INTEGER NOT NULL REFERENCES docs(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL,
  section TEXT NOT NULL,
  text TEXT NOT NULL,
  vector TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS doc_chunks_user ON doc_chunks(user_id);
"""
ALLOWED = {".pdf", ".txt", ".md"}
_UNSAFE = re.compile(r"[^A-Za-z0-9._ -]+")
POOL = 20


class DocError(ValueError):
    """A document was refused; the message is safe to show to the user."""


@dataclass(frozen=True)
class DocLimits:
    max_bytes: int = 2 * 1024 * 1024
    max_docs: int = 5
    max_chunks: int = 300  # per document; keeps embedding cost and search time small


@dataclass(frozen=True)
class Doc:
    id: int
    name: str
    bytes: int
    chunks: int
    created_at: str


def safe_name(name: str) -> str:
    base = Path(name.replace("\\", "/")).name
    cleaned = _UNSAFE.sub("_", base).strip(" .") or "document"
    return cleaned[:120]


def extract_text(name: str, data: bytes) -> str:
    suffix = Path(name).suffix.lower()
    if suffix not in ALLOWED:
        raise DocError("Upload a PDF, .txt or .md file")
    if suffix == ".pdf":
        from pypdf import PdfReader

        try:
            reader = PdfReader(io.BytesIO(data))
            text = "\n".join(page.extract_text() or "" for page in reader.pages)
        except Exception as exc:
            raise DocError("The PDF could not be read") from exc
    else:
        text = data.decode("utf-8", errors="replace")
    if not text.strip():
        raise DocError("The file has no text (a scanned PDF needs OCR first)")
    return text


def _cosine(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(y * y for y in b)) or 1.0
    return dot / (na * nb)


class DocStore:
    def __init__(self, path: Path, embedder: Embedder, limits: DocLimits | None = None):
        self.path = Path(path)
        self.embedder = embedder
        self.limits = limits or DocLimits()
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.executescript(_SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("PRAGMA journal_mode = WAL")
        return db

    # --- write -----------------------------------------------------------

    def add(self, user_id: int, name: str, data: bytes) -> Doc:
        name = safe_name(name)
        if len(data) > self.limits.max_bytes:
            raise DocError(f"The file is larger than {self.limits.max_bytes // (1024 * 1024)} MB")
        # The cheap check first: a user at the limit costs no PDF parsing.
        if len(self.list(user_id)) >= self.limits.max_docs:
            raise DocError(f"You can keep up to {self.limits.max_docs} documents; delete one first")
        text = extract_text(name, data)
        source = Source(id="doc", name=name, url="", licence="user", fetch="manual")
        pieces = chunk_document(source, text)
        if len(pieces) > self.limits.max_chunks:
            raise DocError("The document is too long; split it or upload the relevant part")
        # Embed before taking the lock or writing anything: a model failure leaves no row.
        vectors = self.embedder.embed([p.text for p in pieces], task="document")
        now = datetime.now(UTC).isoformat(timespec="seconds")
        with self._lock, self._connect() as db:
            cur = db.execute(
                "INSERT INTO docs (user_id, name, bytes, chunks, created_at) VALUES (?,?,?,?,?)",
                (user_id, name, len(data), len(pieces), now),
            )
            doc_id = cur.lastrowid
            db.executemany(
                "INSERT INTO doc_chunks (id, doc_id, user_id, section, text, vector) "
                "VALUES (?,?,?,?,?,?)",
                [
                    (
                        f"doc:{doc_id}:{i}",
                        doc_id,
                        user_id,
                        f"{name} · {p.section}" if p.section != name else name,
                        p.text,
                        json.dumps(vec),
                    )
                    for i, (p, vec) in enumerate(zip(pieces, vectors, strict=True))
                ],
            )
        return Doc(doc_id, name, len(data), len(pieces), now)

    def delete(self, user_id: int, doc_id: int) -> bool:
        with self._lock, self._connect() as db:
            db.execute("DELETE FROM doc_chunks WHERE doc_id = ? AND user_id = ?", (doc_id, user_id))
            cur = db.execute("DELETE FROM docs WHERE id = ? AND user_id = ?", (doc_id, user_id))
            return cur.rowcount == 1

    def delete_user(self, user_id: int) -> None:
        with self._lock, self._connect() as db:
            db.execute("DELETE FROM doc_chunks WHERE user_id = ?", (user_id,))
            db.execute("DELETE FROM docs WHERE user_id = ?", (user_id,))

    # --- read ------------------------------------------------------------

    def list(self, user_id: int) -> list[Doc]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT id, name, bytes, chunks, created_at FROM docs WHERE user_id = ? "
                "ORDER BY id",
                (user_id,),
            ).fetchall()
        return [Doc(**dict(r)) for r in rows]

    def _chunk(self, row: sqlite3.Row) -> Chunk:
        return Chunk(
            id=row["id"],
            source_id="doc",
            control_id=None,
            section=row["section"],
            text=row["text"],
            url="",
        )

    def get_chunk(self, user_id: int, chunk_id: str) -> Chunk | None:
        with self._connect() as db:
            row = db.execute(
                "SELECT id, section, text FROM doc_chunks WHERE id = ? AND user_id = ?",
                (chunk_id, user_id),
            ).fetchone()
        return self._chunk(row) if row else None

    def search(self, user_id: int, query: str, k: int = 5) -> list[Hit]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT id, section, text, vector FROM doc_chunks WHERE user_id = ?", (user_id,)
            ).fetchall()
        if not rows:
            return []
        qvec = self.embedder.embed([query], task="query")[0]
        dense = sorted(
            ((r["id"], _cosine(qvec, json.loads(r["vector"]))) for r in rows),
            key=lambda p: p[1],
            reverse=True,
        )[:POOL]
        bm25 = BM25Okapi([tokenize(f"{r['section']} {r['text']}") for r in rows])
        scores = bm25.get_scores(tokenize(query))
        keyword = sorted(
            ((r["id"], float(s)) for r, s in zip(rows, scores, strict=True) if s > 0),
            key=lambda p: p[1],
            reverse=True,
        )[:POOL]
        # A dense hit with no shared words and a low score is noise in a tiny corpus.
        dense = [(cid, s) for cid, s in dense if s >= 0.2 or cid in dict(keyword)]
        fused = rrf_fuse([[c for c, _ in dense], [c for c, _ in keyword]])
        by_id = {r["id"]: r for r in rows}
        return [Hit(self._chunk(by_id[cid]), s) for cid, s in fused[:k]]


class UserDocs:
    """A DocStore bound to one user, the only form the agent ever gets."""

    def __init__(self, store: DocStore, user_id: int):
        self._store = store
        self._user_id = user_id

    def search(self, query: str, k: int) -> list[Hit]:
        return self._store.search(self._user_id, query, k)


if __name__ == "__main__":  # account closure: python -m cra.tenant.docs delete-user <id>
    import sys

    from cra.config import get_settings
    from cra.llm.fakes import FakeEmbedder

    if len(sys.argv) != 3 or sys.argv[1] != "delete-user":
        sys.exit("usage: python -m cra.tenant.docs delete-user <user_id>")
    store = DocStore(get_settings().data_dir / "docs.db", FakeEmbedder())  # no embedding needed
    store.delete_user(int(sys.argv[2]))
    print(f"deleted documents of user {sys.argv[2]}")
