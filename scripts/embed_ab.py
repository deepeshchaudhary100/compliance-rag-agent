"""Retrieval A/B: Gemini embedding (the live index) vs a local CPU model (bge-small).

Retrieval only (recall@5, MRR on the golden set): no answer or judge model is called.
The local index is built in data/index-ab/ from the same chunks (parsed text is cached),
so the live index is untouched. Refuses to run with less than 4 GB of RAM (the 1 GB VM
would run out of memory); meant for the A1 VM:

  docker compose run --rm app sh -c "pip install --user fastembed && python scripts/embed_ab.py"
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cra.agent.factory import build_store  # noqa: E402
from cra.config import get_settings  # noqa: E402
from cra.corpus.ingest import build_chunks  # noqa: E402
from cra.corpus.models import load_sources  # noqa: E402
from cra.eval.run import NUMERIC, _load, eval_retrieval  # noqa: E402
from cra.index.store import IndexStore  # noqa: E402
from cra.llm.local_embed import LocalEmbedder, enough_memory  # noqa: E402
from cra.retrieval.hybrid import FlashrankReranker, HybridRetriever  # noqa: E402

MODE = "hybrid_rerank"


def main(argv: list[str]) -> int:
    if "--force" not in argv and not enough_memory(Path("/proc/meminfo").read_text(), 4):
        print("refusing: less than 4 GB of RAM (run on the A1 VM, or pass --force)")
        return 3
    settings = get_settings()
    golden = _load("eval/golden.jsonl")
    chunks, problems = build_chunks(
        settings.raw_dir,
        load_sources(Path("sources.yaml"), extra=settings.raw_dir / "sources-auto.yaml"),
        cache_dir=settings.index_dir / "parse-cache",
    )
    for p in problems:
        print(f"[warn] {p}")
    if not chunks:
        print("refusing: no source files to index (run on the server, where data/raw is)")
        return 3
    try:
        local = LocalEmbedder(cache_dir=str(settings.models_dir))
    except ImportError:
        print(
            "refusing: fastembed is not installed (pip install fastembed, or the local-embed extra)"
        )
        return 3
    ab_dir = settings.data_dir / "index-ab" / local.model.replace("/", "_")
    local_store = IndexStore(ab_dir, local)
    local_store.build(chunks)
    reranker = FlashrankReranker(model=settings.rerank_model, cache_dir=str(settings.models_dir))
    rows = {}
    for name, store in (
        ("gemini-embedding-001", build_store(settings)),
        (local.model, local_store),
    ):
        NUMERIC.clear()
        row = eval_retrieval(HybridRetriever(store, reranker), golden, MODE)
        rows[name] = row
    lines = [
        "# Embedding A/B (retrieval only)\n",
        f"{len(chunks)} chunks, {sum(r['answerable'] for r in golden)} golden questions, "
        f"mode {MODE}.\n",
        "| embedding | recall@5 | MRR | p50 | p95 |",
        "|---|---|---|---|---|",
    ]
    lines += [
        f"| {n} | {r['recall@5']} | {r['MRR']} | {r['p50']} | {r['p95']} |" for n, r in rows.items()
    ]
    report = "\n".join(lines) + "\n"
    print(report)
    out = settings.data_dir / "eval" / "embed-ab.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
