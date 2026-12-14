"""Weekly self-test: questions written from the index itself, then retrieval tuning.

Each sampled chunk gets one question from a cheap model; the chunk it came from is the
right answer, so no person has to label anything. Retrieval settings are scored on these
questions; the best is adopted only if the human-labelled golden set does not get worse.
"""

import hashlib
import json
import random
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path

from cra.corpus.models import Chunk
from cra.llm.base import Message
from cra.retrieval.tuning import Tuning

PROMPT = """Write one question that a compliance or cloud-security engineer might ask and
that this passage answers. Use your own words: do not copy phrases from the passage and do
not name the document, its section number or control ID. Reply with JSON only:
{{"question": "..."}}

Passage:
{text}"""


def sample_chunks(chunks: list[Chunk], n: int, seed: int) -> list[Chunk]:
    """n chunks with real content, spread over every source (at least one each)."""
    by_source: dict[str, list[Chunk]] = defaultdict(list)
    for c in chunks:
        if len(c.text) >= 200:
            by_source[c.source_id].append(c)
    rng = random.Random(seed)
    sources = sorted(by_source)
    total = sum(len(v) for v in by_source.values())
    picked: list[Chunk] = []
    for sid in sources:
        pool = sorted(by_source[sid], key=lambda c: c.id)
        share = max(1, round(n * len(pool) / total)) if total else 0
        picked += rng.sample(pool, min(share, len(pool)))
    rng.shuffle(picked)
    return picked[:n]


def _key(chunk: Chunk) -> str:
    return f"{chunk.id}:{hashlib.sha256(chunk.text.encode()).hexdigest()[:16]}"


def make_questions(llm, chunks: list[Chunk], cache: Path) -> list[dict]:
    """One question per chunk, cached by chunk id and text (a changed chunk gets a new one)."""
    known: dict[str, dict] = {}
    if cache.exists():
        for line in cache.read_text().splitlines():
            if line.strip():
                row = json.loads(line)
                known[row["key"]] = row
    out = []
    for c in chunks:
        key = _key(c)
        if key not in known:
            resp = llm.generate([Message("user", PROMPT.format(text=c.text[:3000]))], tools=[])
            raw = (resp.text or "").strip()
            start, end = raw.find("{"), raw.rfind("}")
            try:
                q = json.loads(raw[start : end + 1])["question"].strip()
            except (ValueError, KeyError, TypeError, AttributeError):
                continue
            if len(q) < 10:
                continue
            row = {"key": key, "chunk_id": c.id, "source_id": c.source_id, "question": q}
            known[key] = row
            cache.parent.mkdir(parents=True, exist_ok=True)
            with cache.open("a") as f:
                f.write(json.dumps(row) + "\n")
        out.append(known[key])
    return out


def score(retriever, questions: list[dict], mode: str = "hybrid_rerank") -> tuple[float, float]:
    """hit@5 (the source chunk is in the top 5) and MRR over the questions."""
    hits, rr = [], []
    for q in questions:
        ids = [h.chunk.id for h in retriever.search(q["question"], k=5, mode=mode)]
        rank = ids.index(q["chunk_id"]) + 1 if q["chunk_id"] in ids else 0
        hits.append(1.0 if rank else 0.0)
        rr.append(1.0 / rank if rank else 0.0)
    n = len(questions) or 1
    return round(sum(hits) / n, 4), round(sum(rr) / n, 4)


CANDIDATES = [
    Tuning(),
    Tuning(pool=30),
    Tuning(pool=40),
    Tuning(rrf_k=30),
    Tuning(pool=30, rrf_k=30),
    Tuning(pool=15),
]


def adopt(
    path: Path,
    current: Tuning,
    new: Tuning,
    golden_current: tuple[float, float],
    golden_new: tuple[float, float],
    evidence: dict,
) -> bool:
    """Write new as the live tuning only if golden recall@5 is not lower and golden MRR
    is not lower by more than 0.01. Every decision is kept in tuning-history.jsonl."""
    ok = golden_new[0] >= golden_current[0] and golden_new[1] >= golden_current[1] - 0.01
    record = {
        "at": datetime.now(UTC).isoformat(timespec="seconds"),
        "current": current.model_dump(),
        "candidate": new.model_dump(),
        "golden_current": golden_current,
        "golden_candidate": golden_new,
        "adopted": ok,
        **evidence,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.with_name("tuning-history.jsonl").open("a") as f:
        f.write(json.dumps(record) + "\n")
    if ok:
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps({**new.model_dump(), "adopted_at": record["at"]}, indent=2))
        tmp.replace(path)
    return ok
