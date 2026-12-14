"""Retrieval settings the weekly self-test may change (data/tuning.json)."""

import json
from pathlib import Path

from pydantic import BaseModel, Field

_cache: dict[Path, tuple[int, "Tuning"]] = {}


class Tuning(BaseModel, frozen=True):
    pool: int = Field(default=20, ge=5, le=60)  # candidates from dense and BM25 each
    rrf_k: int = Field(default=60, ge=1, le=200)  # reciprocal rank fusion constant


def load_tuning(path: Path | None) -> Tuning:
    """The adopted tuning, or the defaults (re-read when the file changes)."""
    if path is None:
        return Tuning()
    path = Path(path)
    try:
        mtime = path.stat().st_mtime_ns
    except OSError:
        return Tuning()
    hit = _cache.get(path)
    if hit and hit[0] == mtime:
        return hit[1]
    try:
        data = json.loads(path.read_text())
        tuning = Tuning(**{k: data[k] for k in Tuning.model_fields if k in data})
    except (OSError, ValueError, TypeError):
        tuning = Tuning()
    _cache[path] = (mtime, tuning)
    return tuning
