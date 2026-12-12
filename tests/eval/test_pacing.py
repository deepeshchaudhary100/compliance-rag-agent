import pytest

from cra.agent.agent import AgentAnswer, Citation
from cra.eval.pacing import PatientLLM
from cra.eval.run import eval_answers
from cra.llm.base import LLMResponse, LLMUnavailable


class Flaky:
    """Raises the given errors in order, then answers."""

    def __init__(self, errors):
        self.errors = list(errors)
        self.calls = 0

    def generate(self, messages, tools):
        self.calls += 1
        if self.errors:
            raise self.errors.pop(0)
        return LLMResponse(text="ok", tool_calls=[], usage={})


def test_waits_for_a_short_rate_limit_then_answers():
    slept = []
    inner = Flaky([LLMUnavailable("429", retry_after=40)])
    llm = PatientLLM(inner, sleep=slept.append)
    assert llm.generate([], []).text == "ok"
    assert slept == [41]  # the reset time plus a second of slack


def test_unknown_wait_uses_the_default():
    slept = []
    llm = PatientLLM(Flaky([LLMUnavailable("busy")]), sleep=slept.append, default_wait=20)
    llm.generate([], [])
    assert slept == [20]


def test_daily_quota_is_not_waited_out():
    slept = []
    llm = PatientLLM(Flaky([LLMUnavailable("daily", retry_after=6 * 3600)]), sleep=slept.append)
    with pytest.raises(LLMUnavailable):
        llm.generate([], [])
    assert slept == []


def test_gives_up_after_the_last_try():
    errors = [LLMUnavailable("429", retry_after=5) for _ in range(10)]
    llm = PatientLLM(Flaky(errors), sleep=lambda s: None, tries=3)
    with pytest.raises(LLMUnavailable):
        llm.generate([], [])


class OneAnswerAgent:
    retrieval_mode = "hybrid_rerank"

    def run(self, question):
        cite = Citation(chunk_id="s:AC-6:0", source_id="s", control_id="AC-6", url="u", quote="q")
        return AgentAnswer(
            text="Grant least access.", citations=[cite], findings=[], fixes=[], trace=[]
        )


class DownJudge:
    def generate(self, messages, tools):
        raise LLMUnavailable("429", retry_after=6 * 3600)


def test_a_judge_outage_skips_the_score_instead_of_ending_the_run():
    golden = [
        {"question": "q", "answerable": True, "expected_source": "s", "expected_controls": ["AC-6"]}
    ]
    row = eval_answers(OneAnswerAgent(), DownJudge(), golden)
    assert row["faithfulness"] == "n/a"
    assert row["judge skipped"] == "1"
