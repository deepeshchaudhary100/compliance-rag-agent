"""Turn downloaded source files into chunks; one bad file never stops the rest."""

import hashlib
from pathlib import Path

from cra.corpus.chunk import chunk_document
from cra.corpus.models import Chunk, Source, source_files
from cra.corpus.parse import parse_file

# Bump when parse_file's output changes, so cached text is parsed again.
PARSE_VERSION = 1


def _parsed(path: Path, cache_dir: Path | None) -> str:
    """parse_file, cached by file content: an unchanged file is not parsed again."""
    if cache_dir is None:
        return parse_file(path)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()[:32]
    cached = Path(cache_dir) / f"{path.name}.v{PARSE_VERSION}.{digest}.txt"
    if cached.exists():
        return cached.read_text(encoding="utf-8")
    text = parse_file(path)
    Path(cache_dir).mkdir(parents=True, exist_ok=True)
    for old in Path(cache_dir).glob(f"{path.name}.v*.txt"):  # drop older versions
        old.unlink(missing_ok=True)
    tmp = cached.with_suffix(".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(cached)
    return text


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
                text = _parsed(path, cache_dir)
            except Exception as exc:  # corrupt or mislabelled file
                problems.append(f"could not parse {path.name}: {exc}")
                continue
            chunks.extend(chunk_document(source, text, url=url, counters=counters))
    return chunks, problems
