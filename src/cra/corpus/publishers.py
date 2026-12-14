"""Trusted publishers: where discovery may look for new documents (publishers.yaml)."""

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field


class Crawl(BaseModel):
    # Pages to start from; links matching `follow` are opened (up to `depth` levels) and
    # links matching `documents` are the documents to index.
    seeds: list[str]
    follow: str = r"^$"
    documents: str
    depth: int = Field(default=1, ge=0, le=3)
    # Seeds that match `documents` are documents themselves (approved publishers: the
    # exact documents trusted sites linked to).
    include_seeds: bool = False


class Watch(BaseModel):
    # A page that names the current version (licensed documents are never downloaded).
    url: str
    version: str


class Publisher(BaseModel):
    id: str = Field(pattern=r"^[a-z0-9-]{2,30}$")
    name: str
    domains: list[str]
    licence: Literal["open", "licensed"]
    licence_note: str = ""
    crawl: Crawl | None = None
    watch: Watch | None = None
    max_new_per_run: int = Field(default=3, ge=0, le=20)


def load_publishers(path: Path, extra: Path | None = None) -> list[Publisher]:
    """publishers.yaml, plus those the owner approved (extra: data/publishers-approved.yaml)."""
    data = yaml.safe_load(Path(path).read_text()) or {}
    out = [Publisher(**p) for p in data.get("publishers", [])]
    if extra is not None and Path(extra).exists():
        ids = {p.id for p in out}
        more = (yaml.safe_load(Path(extra).read_text()) or {}).get("publishers", [])
        out += [Publisher(**p) for p in more if p.get("id") not in ids]
    return out
