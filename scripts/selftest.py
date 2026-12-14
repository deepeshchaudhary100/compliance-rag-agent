"""Weekly self-test and retrieval tuning (see cra.eval.selftest). Retrieval only: one cheap
model call per new question, and query embeddings; no answer or judge calls.

Writes data/selftest/report.json (+ history.jsonl) and, when a better setting passes the
golden-set guard, data/tuning.json, which the live app reads on its next search.
"""

import json
import sys
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cra.agent.factory import build_store  # noqa: E402
from cra.config import get_settings  # noqa: E402
from cra.eval import run as evalrun  # noqa: E402
from cra.eval.pacing import PatientLLM  # noqa: E402
from cra.eval.selftest import CANDIDATES, adopt, make_questions, sample_chunks, score  # noqa: E402
from cra.llm.gemini import GeminiChat  # noqa: E402
from cra.ops.store import MeteredLLM, UsageLedger  # noqa: E402
from cra.retrieval.hybrid import FlashrankReranker, HybridRetriever  # noqa: E402
from cra.retrieval.tuning import load_tuning  # noqa: E402

MODE = "hybrid_rerank"
QUESTION_MODEL = "gemini-3.1-flash-lite"
N_QUESTIONS = 40


def golden(store, reranker, tuning, rows) -> tuple[float, float]:
    evalrun.NUMERIC.clear()
    evalrun.eval_retrieval(HybridRetriever(store, reranker, tuning=tuning), rows, MODE)
    r = evalrun.NUMERIC["retrieval"][MODE]
    return r["recall_at_5"], r["mrr"]


def main() -> int:
    settings = get_settings()
    if (settings.index_dir / "partial.json").exists() or (
        settings.raw_dir / "reindex-requested"
    ).exists():
        print("index not complete; self-test next week")
        return 0
    store = build_store(settings)
    if not store.is_ready():
        print("no index")
        return 0
    out = settings.data_dir / "selftest"
    out.mkdir(parents=True, exist_ok=True)
    ledger = UsageLedger(settings.data_dir / "ops.db", prices=settings.model_price_map)
    llm = PatientLLM(MeteredLLM(GeminiChat(settings, model=QUESTION_MODEL), ledger))
    week = datetime.now(UTC).isocalendar().week
    chunks = sample_chunks(store.chunks(), n=N_QUESTIONS, seed=week)
    questions = make_questions(llm, chunks, out / "questions.jsonl")
    reranker = FlashrankReranker(model=settings.rerank_model, cache_dir=str(settings.models_dir))

    tuning_path = settings.data_dir / "tuning.json"
    current = load_tuning(tuning_path)
    candidates = [current, *[c for c in CANDIDATES if c != current]]
    scored = []
    for t in candidates:
        hit, mrr = score(HybridRetriever(store, reranker, tuning=t), questions, MODE)
        scored.append({"tuning": t.model_dump(), "hit5": hit, "mrr": mrr})
        print(f"{t.model_dump()}: hit@5 {hit:.0%}, MRR {mrr:.2f}")
    best = max(scored, key=lambda s: (s["hit5"], s["mrr"]))

    # Where retrieval is weak: per-source hit@5 with the current settings.
    per_source: dict[str, list[float]] = {}
    r_now = HybridRetriever(store, reranker, tuning=current)
    for q in questions:
        ids = [h.chunk.id for h in r_now.search(q["question"], k=5, mode=MODE)]
        per_source.setdefault(q["source_id"], []).append(1.0 if q["chunk_id"] in ids else 0.0)
    weak = {s: round(sum(v) / len(v), 2) for s, v in per_source.items()}

    report = {
        "run": datetime.now(UTC).isoformat(timespec="seconds"),
        "questions": len(questions),
        "current": current.model_dump(),
        "scored": scored,
        "per_source_hit5": weak,
        "adopted": None,
    }
    chosen = type(current)(**best["tuning"])
    if chosen != current and best["hit5"] > scored[0]["hit5"]:
        rows = evalrun._load("eval/golden.jsonl")
        g_now = golden(store, reranker, current, rows)
        g_new = golden(store, reranker, chosen, rows)
        ok = adopt(
            tuning_path,
            current,
            chosen,
            g_now,
            g_new,
            evidence={"synthetic_current": scored[0], "synthetic_candidate": best},
        )
        report["adopted"] = chosen.model_dump() if ok else None
        report["golden"] = {"current": g_now, "candidate": g_new, "adopted": ok}
    (out / "report.json").write_text(json.dumps(report, indent=2))
    with (out / "history.jsonl").open("a") as f:
        f.write(json.dumps(report) + "\n")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
