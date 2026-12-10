"""Parse downloaded sources, chunk them and build the search index."""

import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cra.config import get_settings  # noqa: E402
from cra.corpus.chunk import chunk_document  # noqa: E402
from cra.corpus.models import load_sources, source_files  # noqa: E402
from cra.corpus.parse import parse_file  # noqa: E402
from cra.index.store import IndexStore  # noqa: E402
from cra.llm.gemini import GeminiEmbedder  # noqa: E402


def main() -> int:
    settings = get_settings()
    chunks = []
    for source in load_sources(Path("sources.yaml")):
        counters: dict = {}
        for path, url in source_files(settings.raw_dir, source):
            if not path.exists():
                print(f"[warn] missing {path}; run make fetch (or download it manually)")
                continue
            chunks.extend(chunk_document(source, parse_file(path), url=url, counters=counters))
    if not chunks:
        print("[error] nothing to index")
        return 1
    counts = Counter(c.source_id for c in chunks)
    for source_id, n in counts.items():
        print(f"[chunks] {source_id}: {n}")
    IndexStore(settings.index_dir, GeminiEmbedder(settings)).build(chunks)
    print(f"[ok] indexed {len(chunks)} chunks into {settings.index_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
