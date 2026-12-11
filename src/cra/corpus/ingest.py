"""Turn downloaded source files into chunks; one bad file never stops the rest."""

from pathlib import Path

from cra.corpus.chunk import chunk_document
from cra.corpus.models import Chunk, Source, source_files
from cra.corpus.parse import parse_file


def build_chunks(raw_dir: Path, sources: list[Source]) -> tuple[list[Chunk], list[str]]:
    chunks: list[Chunk] = []
    problems: list[str] = []
    for source in sources:
        counters: dict = {}
        for path, url in source_files(raw_dir, source):
            if not path.exists():
                problems.append(f"missing {path.name} (run fetch, or download it manually)")
                continue
            try:
                text = parse_file(path)
            except Exception as exc:  # corrupt or mislabelled file
                problems.append(f"could not parse {path.name}: {exc}")
                continue
            chunks.extend(chunk_document(source, text, url=url, counters=counters))
    return chunks, problems
