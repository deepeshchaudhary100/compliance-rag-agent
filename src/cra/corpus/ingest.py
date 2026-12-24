"""Turn downloaded source files into chunks; one bad file never stops the rest."""

import bisect
import hashlib
import json
from pathlib import Path

from cra.corpus.chunk import chunk_document
from cra.corpus.models import Chunk, Source, source_files
from cra.corpus.parse import parse_file, parse_pdf

# Bump when parse_file's output changes, so cached text is parsed again.
PARSE_VERSION = 1
# Bump when chunks gain or change fields without their text changing (2: PDF page
# numbers), so the server rebuilds the index once. Embeddings are cached by text, so a
# rebuild with unchanged text costs no embedding quota.
CHUNK_VERSION = 2


def _cached(path: Path, cache_dir: Path | None) -> tuple[Path | None, Path | None]:
    if cache_dir is None:
        return None, None
    digest = hashlib.sha256(path.read_bytes()).hexdigest()[:32]
    text = Path(cache_dir) / f"{path.name}.v{PARSE_VERSION}.{digest}.txt"
    return text, text.with_suffix(".pages.json")


def _write(path: Path, data: str) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(data, encoding="utf-8")
    tmp.replace(path)


def _parsed(path: Path, cache_dir: Path | None) -> tuple[str, list[int] | None]:
    """The file's text, and for a PDF where each page starts in it; cached by file
    content, so an unchanged file is not parsed again."""
    is_pdf = path.suffix.lower() == ".pdf"
    text_file, pages_file = _cached(path, cache_dir)
    if text_file is not None and text_file.exists():
        if not is_pdf:
            return text_file.read_text(encoding="utf-8"), None
        if pages_file.exists():
            return text_file.read_text(encoding="utf-8"), json.loads(pages_file.read_text())
    if is_pdf:
        text, starts = parse_pdf(path)
    else:
        text, starts = parse_file(path), None
    if text_file is None:
        return text, starts
    Path(cache_dir).mkdir(parents=True, exist_ok=True)
    for old in Path(cache_dir).glob(f"{path.name}.v*"):  # drop older versions
        if old.name not in {text_file.name, pages_file.name}:
            old.unlink(missing_ok=True)
    _write(text_file, text)
    if starts is not None:
        _write(pages_file, json.dumps(starts))
    return text, starts


def assign_pages(chunks: list[Chunk], text: str, starts: list[int]) -> None:
    """Set each chunk's page: where its text starts in the document. Chunks come in
    document order, so the search moves forward; a chunk that cannot be found keeps None."""
    cursor = 0
    for chunk in chunks:
        probes = [chunk.text[:120]]
        if "\n" in chunk.text:  # a later window repeats its section heading first
            probes.append(chunk.text.split("\n", 1)[1][:120])
        at = -1
        for probe in probes:
            if probe.strip():
                at = text.find(probe, cursor)
                if at < 0:
                    at = text.find(probe)
            if at >= 0:
                break
        if at < 0:
            continue
        cursor = at + 1
        chunk.page = bisect.bisect_right(starts, at)


def build_chunks(
    raw_dir: Path, sources: list[Source], cache_dir: Path | None = None
) -> tuple[list[Chunk], list[str]]:
    chunks: list[Chunk] = []
    problems: list[str] = []
    for source in sources:
        counters: dict = {}
        for path, url in source_files(raw_dir, source):
            if not path.exists():
                problems.append(f"missing {path.name} (run fetch, or download it manually)")
                continue
            try:
                text, starts = _parsed(path, cache_dir)
            except Exception as exc:  # corrupt or mislabelled file
                problems.append(f"could not parse {path.name}: {exc}")
                continue
            pieces = chunk_document(source, text, url=url, counters=counters)
            if starts:
                assign_pages(pieces, text, starts)
            chunks.extend(pieces)
    return chunks, problems
