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
    # A page that links to the current version of the main document, and a regex for that
    # link (RBI puts an amended Master Direction behind a new link). Checked daily.
    page: str = ""
    page_link: str = ""


class Chunk(BaseModel):
    id: str
    source_id: str
    control_id: str | None
    section: str
    text: str
    url: str
    # 1-based page of a PDF source where the chunk starts (citations link to it).
    page: int | None = None


def load_sources(path: Path, extra: Path | None = None) -> list[Source]:
    """sources.yaml, plus documents found by discovery (extra: data/raw/sources-auto.yaml).
    sources.yaml wins when both use the same id."""
    data = yaml.safe_load(Path(path).read_text())
    out = [Source(**item) for item in data["sources"]]
    if extra is not None and Path(extra).exists():
        ids = {s.id for s in out}
        more = (yaml.safe_load(Path(extra).read_text()) or {}).get("sources", [])
        out += [Source(**item) for item in more if item.get("id") not in ids]
    return out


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
