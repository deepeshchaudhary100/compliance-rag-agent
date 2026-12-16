"""Parse downloaded sources, chunk them and build the search index."""

import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cra.config import get_settings  # noqa: E402
from cra.corpus.ingest import build_chunks  # noqa: E402
from cra.corpus.models import load_sources  # noqa: E402
from cra.index.store import IndexIncomplete, IndexStore  # noqa: E402
from cra.llm.gemini import GeminiEmbedder, seconds_until_pacific_midnight  # noqa: E402
from cra.ops.store import CooldownStore  # noqa: E402

PARTIAL = 4


def main() -> int:
    settings = get_settings()
    chunks, problems = build_chunks(
        settings.raw_dir,
        load_sources(Path("sources.yaml"), extra=settings.raw_dir / "sources-auto.yaml"),
        cache_dir=settings.index_dir / "parse-cache",
    )
    for problem in problems:
        print(f"[warn] {problem}")
    if not chunks:
        print("[error] nothing to index")
        return 1
    for source_id, n in Counter(c.source_id for c in chunks).items():
        print(f"[chunks] {source_id}: {n}")
    # The embedding model's daily quota goes in the same cooldown table as the chat models,
    # so /admin/usage shows it sitting out and when it is back.
    cooldowns = CooldownStore(settings.data_dir / "ops.db")
    embed_label = f"gemini:{settings.embed_model}"
    try:
        IndexStore(
            settings.index_dir,
            GeminiEmbedder(settings),
            tokens_per_minute=settings.embed_tokens_per_minute,
        ).build(chunks)
    except IndexIncomplete as e:
        print(f"[partial] {e}; the rest is embedded on a later run")
        reason = str(e)
        if "429" in reason or "RESOURCE_EXHAUSTED" in reason.upper():
            cooldowns.set(embed_label, time.time() + seconds_until_pacific_midnight(), reason[:300])
        return PARTIAL
    cooldowns.set(embed_label, time.time(), "")  # back: no longer sitting out
    print(f"[ok] indexed {len(chunks)} chunks into {settings.index_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
