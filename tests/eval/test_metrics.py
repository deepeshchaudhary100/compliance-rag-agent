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
    assert len(rows) == 40
    assert len({r["id"] for r in rows}) == 40
    assert sum(1 for r in rows if not r["answerable"]) == 3
    by_source = {}
    for r in rows:
        by_source[r["expected_source"]] = by_source.get(r["expected_source"], 0) + 1
    assert by_source == {
        "nist-800-53r5": 15,
        "pci-dss-v4": 10,
        "rbi-itgrcap": 8,
        "gcp-security": 4,
        "none": 3,
    }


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
