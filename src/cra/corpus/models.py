"""Corpus data types."""

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel


class Source(BaseModel):
    id: str
    name: str
    url: str
    licence: str
    fetch: Literal["auto", "manual"]
    # Regex for a control ID; matched only at the start of a line. Empty: no IDs.
    id_pattern: str = ""
    # Extra pages for multi-page HTML sources (fetched and concatenated).
    extra_urls: list[str] = []


class Chunk(BaseModel):
    id: str
    source_id: str
    control_id: str | None
    section: str
    text: str
    url: str


def load_sources(path: Path) -> list[Source]:
    data = yaml.safe_load(Path(path).read_text())
    return [Source(**item) for item in data["sources"]]


def source_files(raw_dir: Path, source: Source) -> list[tuple[Path, str]]:
    """Where each of a source's documents is stored, paired with the URL it came from."""
    if source.fetch == "manual":
        return [(Path(raw_dir) / f"{source.id}.pdf", source.url)]
    out = []
    for i, url in enumerate([source.url, *source.extra_urls]):
        suffix = ".pdf" if url.lower().endswith(".pdf") else ".html"
        name = f"{source.id}{suffix}" if i == 0 else f"{source.id}-{i}{suffix}"
        out.append((Path(raw_dir) / name, url))
    return out
