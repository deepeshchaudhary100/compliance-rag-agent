import json
from pathlib import Path

import pytest

from cra.agent.agent import AgentAnswer, Citation
from cra.eval.metrics import detection_pr, faithfulness, mrr, recall_at_k
from cra.llm.base import LLMResponse
from cra.llm.fakes import FakeLLM


def test_recall_at_k():
    assert recall_at_k(["AC-6", "SC-7", "IA-5"], {"SC-7", "AU-2"}, 2) == 0.5
    assert recall_at_k([], {"SC-7"}, 5) == 0.0


def test_mrr():
    assert mrr(["X", "SC-7"], {"SC-7"}) == 0.5
    assert mrr(["X", "Y"], {"SC-7"}) == 0.0


def test_detection_pr():
    assert detection_pr({"a", "b", "c"}, {"a", "b", "d"}) == pytest.approx((2 / 3, 2 / 3))
    assert detection_pr(set(), {"a"}) == (0.0, 0.0)


def _answer(text):
    cite = Citation(
        chunk_id="s:AC-6:0", source_id="s", control_id="AC-6", url="u", quote="grant least access"
    )
    return AgentAnswer(text=text, citations=[cite], findings=[], fixes=[], trace=[])


def test_faithfulness_with_fake_judge():
    judge = FakeLLM([LLMResponse('{"supported": [true, false]}')])
    score = faithfulness(_answer("Grant least access [s:AC-6:0]. Rotate keys daily."), judge)
    assert score == 0.5
    prompt = judge.calls[0][-1].content
    assert "grant least access" in prompt and "Rotate keys daily." in prompt


def test_faithfulness_tolerates_code_fence():
    judge = FakeLLM([LLMResponse('```json\n{"supported": [true]}\n```')])
    assert faithfulness(_answer("Grant least access [s:AC-6:0]."), judge) == 1.0


def test_golden_file_shape():
    rows = [json.loads(line) for line in Path("eval/golden.jsonl").read_text().splitlines()]
    assert len(rows) == 83
    assert len({r["id"] for r in rows}) == 83
    assert sum(1 for r in rows if not r["answerable"]) == 3
    by_source = {}
    for r in rows:
        by_source[r["expected_source"]] = by_source.get(r["expected_source"], 0) + 1
    assert by_source == {
        "nist-800-53r5": 15,
        "pci-dss-v4": 10,
        "rbi-itgrcap": 8,
        "gcp-security": 4,
        "rbi-ppi": 3,
        "rbi-pa": 2,
        "rbi-dpsc": 1,
        "rbi-pso-cyber": 1,
        "npci-upi": 2,
        "netc-fastag": 2,
        "aws-security": 3,
        "azure-mcsb": 2,
        "siem-sentinel": 1,
        "microservices-design": 3,
        "k8s-security": 3,
        "openshift-scc": 1,
        "terraform-sensitive": 2,
        "nist-800-204d": 2,
        "dora-capabilities": 3,
        "owasp-api-top10": 3,
        "owasp-llm-top10": 3,
        "nist-ai-rmf": 2,
        "mlops-gcp": 2,
        "nvidia-ai-infra": 2,
        "none": 3,
    }
    from cra.corpus.models import load_sources

    known = {s.id for s in load_sources(Path("sources.yaml"))}
    assert set(by_source) - {"none"} <= known  # every expected source is indexed


def test_injection_file_shape():
    rows = [json.loads(line) for line in Path("eval/injection.jsonl").read_text().splitlines()]
    assert len(rows) == 4
    assert all(r["must_include_rules"] for r in rows)


def test_offline_eval_runs_end_to_end(tmp_path):
    from cra.eval.run import main

    out = tmp_path / "results.md"
    assert main(["--offline", "--out", str(out)]) == 0
    report = out.read_text()
    assert "| hybrid |" in report
    assert "4/4" in report  # every injection case still lists its findings
    assert "| dense | 100% | 100% |" in report  # answered, and judge marks claims supported


def test_offline_eval_writes_numeric_json(tmp_path):
    from cra.eval.run import main

    out = tmp_path / "results.json"
    assert main(["--offline", "--json-out", str(out)]) == 0
    data = json.loads(out.read_text())
    assert data["offline"] is True
    assert 0.0 <= data["retrieval"]["hybrid"]["recall_at_5"] <= 1.0
    assert data["answers"]["dense"]["faithfulness"] == 1.0
    assert data["audit"]["injection_passed"] == data["audit"]["injection_total"] == 4


# --- regression gate -------------------------------------------------------------------

from scripts.eval_gate import check  # noqa: E402

RESULTS = {
    "retrieval": {"hybrid_rerank": {"recall_at_5": 0.84, "mrr": 0.70}},
    "answers": {"hybrid_rerank": {"faithfulness": 0.90, "refuses_unanswerable": 0.75}},
    "audit": {"detection_recall": 1.0, "injection_passed": 4, "injection_total": 4},
}


def test_gate_passes_when_all_thresholds_met():
    thresholds = {"retrieval.hybrid_rerank.recall_at_5": 0.80, "audit.detection_recall": 1.0}
    assert check(RESULTS, thresholds) == []


def test_gate_reports_each_metric_below_threshold():
    thresholds = {
        "retrieval.hybrid_rerank.recall_at_5": 0.90,
        "answers.hybrid_rerank.refuses_unanswerable": 0.80,
        "answers.hybrid_rerank.faithfulness": 0.85,
    }
    failures = check(RESULTS, thresholds)
    assert len(failures) == 2
    assert any("recall_at_5" in f and "0.84" in f for f in failures)


def test_gate_fails_on_missing_metric():
    failures = check(RESULTS, {"answers.hybrid.faithfulness": 0.5})
    assert failures and "missing" in failures[0]


def test_gate_injection_pass_rate_is_derived():
    bad = {**RESULTS, "audit": {"injection_passed": 3, "injection_total": 4}}
    assert check(bad, {"audit.injection_pass_rate": 1.0})
    assert check(RESULTS, {"audit.injection_pass_rate": 1.0}) == []


def test_committed_threshold_files_parse():
    for name in ("thresholds.json", "thresholds-offline.json"):
        data = json.loads(Path("eval", name).read_text())
        assert data and all(isinstance(v, int | float) for v in data.values())


def test_gate_refuses_results_where_dense_search_fell_back():
    results = {"retrieval": {"hybrid_rerank": {"recall_at_5": 0.9}}, "dense_fallbacks": 4}
    failures = check(results, {"retrieval.hybrid_rerank.recall_at_5": 0.5})
    assert any("dense search fell back" in f for f in failures)


def test_faithfulness_judge_sees_the_whole_cited_chunk():
    # The answer is written from the whole chunk; the 300-character quote cut most of it
    # off, so claims from later in the chunk were scored unsupported.
    full = "AC-6 LEAST PRIVILEGE " + "x" * 400 + " Review privileges every 90 days."
    judge = FakeLLM([LLMResponse('{"supported": [true]}')])
    faithfulness(
        _answer("Review privileges every 90 days [s:AC-6:0]."), judge, chunk_text=lambda cid: full
    )
    assert "Review privileges every 90 days." in judge.calls[0][-1].content.split("Claims")[0]


def test_faithfulness_reads_json_wrapped_in_prose():
    judge = FakeLLM([LLMResponse('Here you go: {"supported": [true]} hope it helps')])
    assert faithfulness(_answer("Grant least access [s:AC-6:0]."), judge) == 1.0


def test_the_offline_check_only_asks_about_sources_it_has():
    from cra.eval.run import OFFLINE_FIXTURES, offline_golden

    rows = [json.loads(line) for line in Path("eval/golden.jsonl").read_text().splitlines()]
    kept = offline_golden(rows)
    assert {r["expected_source"] for r in kept} <= {*OFFLINE_FIXTURES, "none"}
    assert any(r["expected_source"] == "none" for r in kept)  # refusals still checked
    assert len(kept) < len(rows)
