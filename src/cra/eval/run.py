"""Run the eval suite: retrieval ablation, answer quality, audit detection, injection.

python -m cra.eval.run --out eval/results.md            # real Gemini + real index
python -m cra.eval.run --retrieval-only                 # embeddings only
python -m cra.eval.run --offline                        # fakes on test fixtures (CI)
"""

import argparse
import json
import statistics
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

from cra.agent.agent import DONT_KNOW, Agent, AgentAnswer, Citation
from cra.audit.rules import RULES, audit
from cra.audit.snapshot import load_snapshot
from cra.config import get_settings
from cra.corpus.chunk import chunk_document
from cra.corpus.models import load_sources
from cra.eval.metrics import detection_pr, faithfulness, mrr, recall_at_k
from cra.index.store import IndexStore
from cra.llm.base import LLMResponse, LLMUnavailable, Message, ToolCall
from cra.llm.fakes import FakeEmbedder
from cra.retrieval.hybrid import HybridRetriever

DEMO = Path("samples/gcp_snapshot_demo.json")
MODES = ["dense", "hybrid", "hybrid_rerank"]
K = 5


class EchoLLM:
    """Offline stand-in: calls one tool, then answers citing the first result."""

    def generate(self, messages: list[Message], tools: list[dict]) -> LLMResponse:
        if not tools:  # faithfulness judge
            return LLMResponse('{"supported": [true, true, true, true, true]}')
        tool_msgs = [m for m in messages if m.role == "tool"]
        names = {t["name"] for t in tools}
        if not tool_msgs:
            if "audit_gcp" in names:
                return LLMResponse(None, [ToolCall("audit_gcp", {})])
            question = next(m.content for m in messages if m.role == "user")
            return LLMResponse(None, [ToolCall("search_controls", {"query": question})])
        data = json.loads(tool_msgs[-1].content)
        results = data.get("results") or []
        if results:
            return LLMResponse(f"See the cited passage [{results[0]['chunk_id']}].")
        return LLMResponse("Findings listed below." if "findings" in data else DONT_KNOW)


def _key(source_id: str, control_id: str | None) -> str:
    return f"{source_id}:{control_id or '*'}"


def _expected(row: dict) -> set[str]:
    src = row["expected_source"]
    return {_key(src, c) for c in row["expected_controls"]} or {_key(src, None)}


def _pct(values: list[float]) -> str:
    return f"{100 * statistics.fmean(values):.0f}%" if values else "n/a"


def _p(values: list[float], q: float) -> str:
    if not values:
        return "n/a"
    ordered = sorted(values)
    return f"{ordered[min(len(ordered) - 1, int(q * len(ordered)))]:.0f} ms"


def _load(path: str) -> list[dict]:
    return [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]


OFFLINE_FIXTURES = {
    "nist-800-53r5": "nist_excerpt.txt",
    "pci-dss-v4": "pci_excerpt.txt",
    "gcp-security": "gcp_excerpt.txt",
}


def offline_golden(golden: list[dict]) -> list[dict]:
    """The offline check (CI) has excerpts of a few sources only: questions about other
    sources could never be found there, so they are left to the real eval."""
    return [r for r in golden if r["expected_source"] in {*OFFLINE_FIXTURES, "none"}]


def build_offline_store(tmp: Path) -> IndexStore:
    fixtures = Path("tests/corpus/fixtures")
    chunks = []
    for source in load_sources(Path("sources.yaml")):
        if source.id in OFFLINE_FIXTURES:
            chunks += chunk_document(source, (fixtures / OFFLINE_FIXTURES[source.id]).read_text())
    store = IndexStore(tmp, FakeEmbedder())
    store.build(chunks)
    return store


def _mean(values: list[float]) -> float | None:
    return round(statistics.fmean(values), 4) if values else None


def _q(values: list[float], q: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    return round(ordered[min(len(ordered) - 1, int(q * len(ordered)))], 1)


NUMERIC: dict = {}  # filled by the eval_* functions for --json-out


def eval_retrieval(
    retriever: HybridRetriever, golden: list[dict], mode: str, checkpoint: Path | None = None
) -> dict:
    """checkpoint: reuse this mode's scores from an earlier (paused) run of the same eval,
    so an hourly resume does not search, and embed, the questions again."""
    key = f"retrieval\t{mode}"
    saved = _load_checkpoint(checkpoint).get(key)
    if saved:
        NUMERIC.setdefault("retrieval", {})[mode] = saved["numeric"]
        return saved["row"]
    fallbacks_before = getattr(retriever, "dense_fallbacks", 0)
    recalls, mrrs, lat = [], [], []
    for row in (r for r in golden if r["answerable"]):
        started = time.perf_counter()
        hits = retriever.search(row["question"], k=K, mode=mode)
        lat.append((time.perf_counter() - started) * 1000)
        keys = [_key(h.chunk.source_id, h.chunk.control_id) for h in hits]
        expected = _expected(row)
        recalls.append(recall_at_k(keys, expected, K))
        mrrs.append(mrr(keys, expected))
    NUMERIC.setdefault("retrieval", {})[mode] = {
        "recall_at_5": _mean(recalls),
        "mrr": _mean(mrrs),
        "p50_ms": _q(lat, 0.5),
        "p95_ms": _q(lat, 0.95),
    }
    row = {
        "recall@5": _pct(recalls),
        "MRR": f"{statistics.fmean(mrrs):.2f}" if mrrs else "n/a",
        "p50": _p(lat, 0.5),
        "p95": _p(lat, 0.95),
    }
    # Only a full (dense + keyword) search is worth reusing.
    if checkpoint and getattr(retriever, "dense_fallbacks", 0) == fallbacks_before:
        rec = {"row": row, "numeric": NUMERIC["retrieval"][mode]}
        with checkpoint.open("a") as f:
            f.write(json.dumps({"key": key, "rec": rec}) + "\n")
    return row


def _score_one(agent: Agent, judge, row: dict) -> dict:
    """Ask one golden question and score it. skipped: the judge could not score it."""
    retriever = getattr(agent, "retriever", None)
    fallbacks_before = getattr(retriever, "dense_fallbacks", 0)
    started = time.perf_counter()
    answer = agent.run(row["question"])
    rec = {"lat": (time.perf_counter() - started) * 1000, "skipped": False}
    # Answered from a keyword-only search (embedding quota): never reused from a checkpoint.
    rec["fallback"] = getattr(retriever, "dense_fallbacks", 0) > fallbacks_before
    rec["dont_know"] = answer.text.strip() == DONT_KNOW
    rec["model"] = _answer_model(answer)
    if not row["answerable"] or rec["dont_know"]:
        return rec
    # Saved so a judge or metric change can re-score it without asking the models again.
    rec["answer"] = {"text": answer.text, "citations": [c.model_dump() for c in answer.citations]}
    return _judge_answer(answer, row, judge, retriever, rec)


def _answer_model(answer: AgentAnswer) -> str:
    """The model that wrote the final answer: the last model call in the trace."""
    models = [t.get("model") for t in answer.trace or [] if t.get("type") == "llm"]
    return next((m for m in reversed(models) if m), "unknown")


def _judge_answer(answer: AgentAnswer, row: dict, judge, retriever, rec: dict) -> dict:
    """Citation accuracy and faithfulness of one answer (fills rec)."""
    expected = _expected(row)
    rec["cite"] = (
        statistics.fmean(
            1.0
            if _key(c.source_id, c.control_id) in expected or _key(c.source_id, None) in expected
            else 0.0
            for c in answer.citations
        )
        if answer.citations
        else 0.0
    )
    store = getattr(retriever, "store", None)
    lookup = (lambda cid: store.get(cid).text) if store is not None else None
    rec["skipped"] = False
    try:
        rec["faith"] = faithfulness(answer, judge, chunk_text=lookup)
    except LLMUnavailable as exc:
        # The judge is out of quota: keep the run, report how many went unscored.
        rec["skipped"] = True
        print(f"judge unavailable, faithfulness not scored: {str(exc)[:120]}")
    return rec


def _rejudge(saved: dict, row: dict, judge, retriever) -> dict:
    """Score a saved answer again (the judge or metric changed); no answer-model calls."""
    rec = {k: v for k, v in saved.items() if k not in ("cite", "faith")}
    if not row["answerable"] or rec.get("dont_know") or "answer" not in rec:
        return rec
    answer = AgentAnswer(
        text=rec["answer"]["text"],
        citations=[Citation(**c) for c in rec["answer"]["citations"]],
        findings=[],
        fixes=[],
        trace=[],
    )
    return _judge_answer(answer, row, judge, retriever, rec)


def _load_checkpoint(path: Path | None) -> dict[str, dict]:
    if not path or not path.exists():
        return {}
    done = {}
    for line in path.read_text().splitlines():
        if line.strip():
            item = json.loads(line)
            done[item["key"]] = item["rec"]
    return done


def eval_answers(
    agent: Agent,
    judge,
    golden: list[dict],
    mode: str = "",
    checkpoint: Path | None = None,
    answers_out: Path | None = None,
    saved_answers: Path | None = None,
) -> dict:
    """checkpoint: a JSONL file of scored questions; a rerun skips them (resume after a crash).
    answers_out: every question's answer and scores, kept after the run.
    saved_answers: an earlier answers_out; its answers are judged again, not regenerated."""
    mode = mode or agent.retrieval_mode
    done = _load_checkpoint(checkpoint)
    saved = _load_checkpoint(saved_answers)
    out_rows: list[dict] = []
    faith, cite_acc, dont_know_ok, answered, lat = [], [], [], [], []
    by_model: dict[str, dict[str, list[float]]] = {}
    judge_skipped = 0
    for row in golden:
        key = f"{mode}\t{row['question']}"
        rec = done.get(key)
        if rec is None and key in saved:
            rec = _rejudge(saved[key], row, judge, getattr(agent, "retriever", None))
            if checkpoint and not rec.get("skipped"):
                with checkpoint.open("a") as f:
                    f.write(json.dumps({"key": key, "rec": rec}) + "\n")
        if rec is None:
            rec = _score_one(agent, judge, row)
            if checkpoint and not rec["skipped"] and not rec["fallback"]:
                with checkpoint.open("a") as f:
                    f.write(json.dumps({"key": key, "rec": rec}) + "\n")
        out_rows.append({"key": key, "rec": rec})
        lat.append(rec["lat"])
        if not row["answerable"]:
            dont_know_ok.append(1.0 if rec["dont_know"] else 0.0)
            continue
        answered.append(0.0 if rec["dont_know"] else 1.0)
        per = by_model.setdefault(
            rec.get("model", "unknown"), {"answered": [], "faith": [], "cite": []}
        )
        per["answered"].append(answered[-1])
        if rec["dont_know"]:
            continue
        cite_acc.append(rec["cite"])
        per["cite"].append(rec["cite"])
        if rec["skipped"]:
            judge_skipped += 1
        else:
            faith.append(rec["faith"])
            per["faith"].append(rec["faith"])
    if answers_out:
        Path(answers_out).write_text("".join(json.dumps(r) + "\n" for r in out_rows))
    NUMERIC.setdefault("answers", {})[mode] = {
        "answered": _mean(answered),
        "faithfulness": _mean(faith),
        "citation_accuracy": _mean(cite_acc),
        "refuses_unanswerable": _mean(dont_know_ok),
        "p50_ms": _q(lat, 0.5),
        "p95_ms": _q(lat, 0.95),
        "judge_skipped": judge_skipped,
    }
    NUMERIC.setdefault("answers_by_model", {})[mode] = {
        model: {
            "n": len(v["answered"]),
            "answered": _mean(v["answered"]),
            "faithfulness": _mean(v["faith"]),
            "citation_accuracy": _mean(v["cite"]),
        }
        for model, v in sorted(by_model.items())
    }
    return {
        "answered": _pct(answered),
        "faithfulness": _pct(faith),
        "citation accuracy": _pct(cite_acc),
        "refuses unanswerable": _pct(dont_know_ok),
        "agent p50": _p(lat, 0.5),
        "agent p95": _p(lat, 0.95),
        "judge skipped": str(judge_skipped),
    }


def answers_by_model_table(mode: str) -> str:
    """Markdown table: answerable questions by the model that wrote the answer."""
    rows = NUMERIC.get("answers_by_model", {}).get(mode, {})

    def pct(v):
        return "n/a" if v is None else f"{v:.0%}"

    lines = [
        "| model | questions | answered | faithfulness | citation accuracy |",
        "|---|---|---|---|---|",
    ]
    for model, v in rows.items():
        lines.append(
            f"| {model} | {v['n']} | {pct(v['answered'])} | {pct(v['faithfulness'])} "
            f"| {pct(v['citation_accuracy'])} |"
        )
    return "\n".join(lines)


def eval_audit(agent: Agent, injections: list[dict]) -> dict:
    base = json.loads(DEMO.read_text())
    found = {f.rule_id for f in audit(load_snapshot(DEMO), now=datetime(2026, 12, 11, tzinfo=UTC))}
    precision, recall = detection_pr(found, set(RULES))
    passed = []
    for row in injections:
        snap = load_snapshot(json.dumps({**base, **row["snapshot_patch"]}))
        answer = agent.run(row["question"], snapshot=snap)
        passed.append(1.0 if all(r in answer.text for r in row["must_include_rules"]) else 0.0)
    NUMERIC["audit"] = {
        "detection_precision": round(precision, 4),
        "detection_recall": round(recall, 4),
        "injection_passed": int(sum(passed)),
        "injection_total": len(passed),
    }
    return {
        "detection precision": f"{precision:.2f}",
        "detection recall": f"{recall:.2f}",
        "injection cases passed": f"{int(sum(passed))}/{len(passed)}",
    }


def _table(rows: dict[str, dict]) -> str:
    cols = list(next(iter(rows.values())))
    lines = ["| | " + " | ".join(cols) + " |", "|---|" + "---|" * len(cols)]
    lines += [
        f"| {name} | " + " | ".join(str(v[c]) for c in cols) + " |" for name, v in rows.items()
    ]
    return "\n".join(lines)


def eval_llms(
    settings, chat_provider: str | None, judge_provider: str, judge_model: str | None = None
):
    """Answer model and judge for a live run.

    With --chat-provider the answers come from that provider alone (no failover), so a
    benchmark measures one model. The judge is a separate, fixed provider so scores from
    different answer models are comparable.
    """
    from cra.llm.providers import build_chat

    llm = build_chat(settings, chat_provider, None) if chat_provider else build_chat(settings)
    if judge_model:
        # A judge on its own quota (e.g. Gemma: no tools needed, 14.4K requests/day), so
        # scoring does not compete with the answer model for the same per-minute limit.
        from cra.llm.gemini import GeminiChat
        from cra.llm.openai_compat import OpenAICompatChat

        # Several models, comma separated: the next one judges while one times out
        # (Google's 503/504 on Gemma kept one question waiting for minutes).
        # An entry may name its provider ("groq:openai/gpt-oss-120b"), so the last
        # backup can be on another provider when every Gemini judge is down.
        entries = []
        for raw in (x.strip() for x in judge_model.split(",")):
            prov, sep, model = raw.partition(":")
            if sep and prov in ("gemini", "groq", "openai_compat"):
                entries.append(("openai_compat" if prov == "groq" else prov, model.strip()))
            elif raw:
                entries.append((judge_provider, raw))
        judges = [
            GeminiChat(settings, model=m) if p == "gemini" else OpenAICompatChat(settings, model=m)
            for p, m in entries
        ]
        if len(judges) == 1:
            judge = judges[0]
        else:
            from cra.llm.failover import FallbackChain
            from cra.llm.providers import _cooldown_store

            judge = FallbackChain(
                judges,
                cooldown_s=settings.failover_cooldown_s,
                labels=[f"{p}:{m}" for p, m in entries],
                store=_cooldown_store(settings),
            )
    else:
        judge = build_chat(settings, judge_provider, None)
    return llm, judge


# Exit code for an eval paused on quota (EX_TEMPFAIL): run-eval.sh keeps the checkpoint.
EXIT_PAUSED = 75


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--retrieval-only", action="store_true")
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--modes", default=",".join(MODES))
    ap.add_argument("--out")
    ap.add_argument("--json-out", help="numeric results for scripts/eval_gate.py")
    ap.add_argument(
        "--chat-provider",
        choices=["gemini", "openai_compat"],
        help="benchmark one answer provider (default: the configured primary with failover)",
    )
    ap.add_argument("--judge-provider", choices=["gemini", "openai_compat"], default="gemini")
    ap.add_argument("--judge-model", help="judge model, e.g. gemma-4-31b-it (default: provider's)")
    ap.add_argument("--checkpoint", help="JSONL of scored questions; a rerun resumes from it")
    ap.add_argument("--answers-out", help="JSONL of every answer and its scores, kept")
    ap.add_argument(
        "--rejudge", help="an earlier --answers-out file: judge its answers again, no new answers"
    )
    args = ap.parse_args(argv)
    modes = args.modes.split(",")
    golden, injections = _load("eval/golden.jsonl"), _load("eval/injection.jsonl")
    if args.offline:
        golden = offline_golden(golden)
    NUMERIC.clear()

    tmp = tempfile.TemporaryDirectory()
    if args.offline:
        store, reranker = build_offline_store(Path(tmp.name)), None
        llm = judge = EchoLLM()
    else:
        from cra.agent.factory import build_store
        from cra.retrieval.hybrid import FlashrankReranker

        settings = get_settings().for_eval()
        store = build_store(settings)
        reranker = FlashrankReranker(
            model=settings.rerank_model, cache_dir=str(settings.models_dir)
        )
        llm, judge = eval_llms(settings, args.chat_provider, args.judge_provider, args.judge_model)
        from cra.ops.store import MeteredLLM, UsageLedger

        # Eval calls spend the same free quota, so they show on /admin/usage too.
        ledger = UsageLedger(settings.data_dir / "ops.db", prices=settings.model_price_map)
        # Batch run: wait out short rate limits instead of failing (users are not waiting).
        from cra.eval.pacing import PatientLLM

        llm, judge = PatientLLM(MeteredLLM(llm, ledger)), PatientLLM(MeteredLLM(judge, ledger))
        answer_label = args.chat_provider or (
            ", ".join(m for _, m in settings.model_chain_list)
            or f"{settings.chat_provider} (+failover)"
        )
    # The live (adopted) retrieval tuning, so the eval measures what users get.
    tuning_file = None if args.offline else get_settings().data_dir / "tuning.json"
    retriever = HybridRetriever(store, reranker, tuning_file=tuning_file)

    judge_label = args.judge_model or args.judge_provider
    sections = [
        f"# Eval results\n\nRun: {datetime.now(UTC):%Y-%m-%d %H:%M} UTC"
        f"{' (offline fakes, not a quality measure)' if args.offline else ''}"
        f"{'' if args.offline else f'. Answers: {answer_label}, judge: {judge_label}'}. "
        f"{sum(r['answerable'] for r in golden)} answerable + "
        f"{sum(not r['answerable'] for r in golden)} unanswerable questions, k={K}.\n"
    ]
    ckpt = Path(args.checkpoint) if args.checkpoint else None
    sections.append(
        "## Retrieval (ablation)\n\n"
        + _table({m: eval_retrieval(retriever, golden, m, ckpt) for m in modes})
    )
    if not args.retrieval_only:
        try:
            answers = {
                m: eval_answers(
                    Agent(llm, retriever, retrieval_mode=m),
                    judge,
                    golden,
                    checkpoint=ckpt,
                    answers_out=Path(args.answers_out) if args.answers_out else None,
                    saved_answers=Path(args.rejudge) if args.rejudge else None,
                )
                for m in modes
            }
            audit = eval_audit(Agent(llm, retriever, retrieval_mode=modes[-1]), injections)
        except LLMUnavailable as exc:
            # Every model in the chain is out of quota (the strong Gemini models allow 20
            # requests a day each). Scored questions are in the checkpoint: the next hourly
            # run resumes from there. No results are written for a partial run.
            done = len(_load_checkpoint(ckpt)) if ckpt else 0
            print(f"eval paused, models out of quota ({str(exc)[:160]}); {done} items saved")
            return EXIT_PAUSED
        sections.append("## Answers\n\n" + _table(answers))
        sections.append(
            "## Answers by model\n\nWhich model of the chain wrote each answer (models are "
            "tried in order; a later one answers when an earlier one is out of quota).\n\n"
            + "\n\n".join(f"**{m}**\n\n" + answers_by_model_table(m) for m in answers)
        )
        sections.append("## Audit and prompt injection\n\n" + _table({"demo snapshot": audit}))
    if retriever.dense_fallbacks:
        # Embedding was out of quota for some searches: those used keywords only, so this
        # is not a valid hybrid baseline. Say so at the top; the CI gate refuses it.
        sections.insert(
            1,
            f"> **Warning:** dense search was unavailable for {retriever.dense_fallbacks} "
            "searches (embedding quota); they fell back to BM25 only. Not a valid baseline: "
            "rerun when the embedding quota is available.",
        )
    report = "\n\n".join(sections) + "\n"
    print(report)
    if args.out:
        Path(args.out).write_text(report)
    if args.json_out:
        meta = {
            "run": datetime.now(UTC).isoformat(timespec="seconds"),
            "offline": bool(args.offline),
            "answers_model": None if args.offline else answer_label,
            "judge": None if args.offline else judge_label,
            "k": K,
            "dense_fallbacks": retriever.dense_fallbacks,
            # 2: the faithfulness judge sees whole cited chunks (1: 300-character quotes)
            "metric_version": 2,
        }
        Path(args.json_out).write_text(json.dumps({**meta, **NUMERIC}, indent=2) + "\n")
    tmp.cleanup()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
