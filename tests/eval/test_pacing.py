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


class CountingAgent(OneAnswerAgent):
    def __init__(self):
        self.calls = 0

    def run(self, question):
        self.calls += 1
        return super().run(question)


class OkJudge:
    def generate(self, messages, tools):
        return LLMResponse(text='{"supported": [true]}', tool_calls=[], usage={})


def test_checkpoint_resumes_without_asking_again(tmp_path):
    golden = [
        {
            "question": f"q{i}",
            "answerable": True,
            "expected_source": "s",
            "expected_controls": ["AC-6"],
        }
        for i in range(3)
    ]
    ckpt = tmp_path / "ckpt.jsonl"
    first = CountingAgent()
    row1 = eval_answers(first, OkJudge(), golden, checkpoint=ckpt)
    again = CountingAgent()
    row2 = eval_answers(again, OkJudge(), golden, checkpoint=ckpt)
    assert first.calls == 3
    assert again.calls == 0  # every question came from the checkpoint
    assert row1 == {**row2, "agent p50": row1["agent p50"], "agent p95": row1["agent p95"]}


def test_unscored_answer_is_not_checkpointed_so_a_resume_scores_it(tmp_path):
    golden = [
        {"question": "q", "answerable": True, "expected_source": "s", "expected_controls": ["AC-6"]}
    ]
    ckpt = tmp_path / "ckpt.jsonl"
    eval_answers(OneAnswerAgent(), DownJudge(), golden, checkpoint=ckpt)
    again = CountingAgent()
    row = eval_answers(again, OkJudge(), golden, checkpoint=ckpt)
    assert again.calls == 1
    assert row["faithfulness"] == "100%"


def test_judge_model_picks_a_separate_model():
    from cra.config import Settings
    from cra.eval.run import eval_llms

    s = Settings(_env_file=None, gemini_api_key="k", openai_compat_api_key="k")
    _, judge = eval_llms(s, None, "gemini", judge_model="gemma-4-31b-it")
    assert judge.model == "gemma-4-31b-it"


class FallbackRetriever:
    """Counts dense fallbacks like HybridRetriever; `fail` makes the next search fall back."""

    def __init__(self, fail):
        self.dense_fallbacks = 0
        self.fail = fail


class RetrievingAgent(CountingAgent):
    def __init__(self, retriever):
        super().__init__()
        self.retriever = retriever

    def run(self, question):
        if self.retriever.fail:
            self.retriever.dense_fallbacks += 1
        return super().run(question)


def test_answers_from_a_keyword_only_search_are_not_checkpointed(tmp_path):
    """Run during an embedding outage, then resume after the reset: the BM25-only answers
    must be asked again with full search, not reused."""
    golden = [
        {"question": "q", "answerable": True, "expected_source": "s", "expected_controls": ["AC-6"]}
    ]
    ckpt = tmp_path / "ckpt.jsonl"
    eval_answers(RetrievingAgent(FallbackRetriever(fail=True)), OkJudge(), golden, checkpoint=ckpt)
    later = RetrievingAgent(FallbackRetriever(fail=False))
    eval_answers(later, OkJudge(), golden, checkpoint=ckpt)
    assert later.calls == 1


def test_retrieval_scores_come_from_the_checkpoint_on_resume(tmp_path, monkeypatch):
    from cra.eval import run

    calls = []

    class R:
        dense_fallbacks = 0

        def search(self, q, k, mode):
            calls.append(q)
            return []

    golden = [
        {"question": "q", "answerable": True, "expected_source": "s", "expected_controls": ["AC-6"]}
    ]
    ckpt = tmp_path / "ckpt.jsonl"
    first = run.eval_retrieval(R(), golden, "hybrid_rerank", checkpoint=ckpt)
    again = run.eval_retrieval(R(), golden, "hybrid_rerank", checkpoint=ckpt)
    assert first == again and calls == ["q"]  # second run did not search (or embed)


def test_judge_models_listed_with_commas_fail_over():
    from cra.config import Settings
    from cra.eval.run import eval_llms
    from cra.llm.failover import FallbackChain

    s = Settings(_env_file=None, gemini_api_key="k", openai_compat_api_key="k")
    _, judge = eval_llms(s, None, "gemini", judge_model="gemma-4-31b-it,gemini-3.1-flash-lite")
    assert isinstance(judge, FallbackChain)


def test_run_eval_gives_the_judge_backups():
    from pathlib import Path

    script = (Path(__file__).resolve().parents[2] / "deploy/run-eval.sh").read_text()
    # Flash-Lite first: it answers in seconds, while Gemma's 504s cost ~90 s per question.
    # 500 requests/day each is far above the ~80 judge calls of a run; Gemma stays as backup.
    # Groq gpt-oss-120b last: a judge on another provider when every Gemini judge is down.
    assert (
        "--judge-model gemini-3.1-flash-lite,gemini-3.5-flash-lite,gemma-4-31b-it,"
        "groq:openai/gpt-oss-120b" in script
    )


def test_saved_answers_can_be_rejudged_without_asking_again(tmp_path):
    import json

    golden = [
        {
            "question": f"q{i}",
            "answerable": True,
            "expected_source": "s",
            "expected_controls": ["AC-6"],
        }
        for i in range(2)
    ] + [{"question": "nope", "answerable": False}]
    answers = tmp_path / "answers.jsonl"
    first = CountingAgent()
    eval_answers(first, OkJudge(), golden, answers_out=answers)
    saved = [json.loads(line) for line in answers.read_text().splitlines()]
    assert len(saved) == 3
    assert saved[0]["rec"]["answer"]["text"] == "Grant least access."

    class CountingJudge(OkJudge):
        calls = 0

        def generate(self, messages, tools):
            CountingJudge.calls += 1
            return super().generate(messages, tools)

    again = CountingAgent()
    row = eval_answers(again, CountingJudge(), golden, saved_answers=answers)
    assert again.calls == 0  # answers came from the file: no answer-model calls
    assert CountingJudge.calls == 2  # only the judge ran, once per answer
    assert row["faithfulness"] == "100%" and row["answered"] == "100%"


def test_judge_chain_can_end_on_another_provider():
    from cra.config import Settings
    from cra.eval.run import eval_llms
    from cra.llm.failover import FallbackChain
    from cra.llm.gemini import GeminiChat
    from cra.llm.openai_compat import OpenAICompatChat

    s = Settings(_env_file=None, gemini_api_key="k", openai_compat_api_key="k")
    _, judge = eval_llms(
        s, None, "gemini", judge_model="gemini-3.1-flash-lite,groq:openai/gpt-oss-120b"
    )
    assert isinstance(judge, FallbackChain)
    first, last = judge.members[0], judge.members[-1]
    assert isinstance(first, GeminiChat) and first.model == "gemini-3.1-flash-lite"
    assert isinstance(last, OpenAICompatChat) and last.model == "openai/gpt-oss-120b"


class TwoModelAgent(OneAnswerAgent):
    """Answers alternate between two models (the chain fell back on every other question)."""

    def __init__(self):
        self.calls = 0

    def run(self, question):
        self.calls += 1
        answer = super().run(question)
        model = "gemini:a" if self.calls % 2 else "groq:b"
        answer.trace = [{"type": "llm", "model": "router"}, {"type": "llm", "model": model}]
        return answer


def test_scores_are_split_by_the_model_that_wrote_the_answer(tmp_path):
    from cra.eval.run import NUMERIC, answers_by_model_table

    golden = [
        {
            "question": f"q{i}",
            "answerable": True,
            "expected_source": "s",
            "expected_controls": ["AC-6"],
        }
        for i in range(3)
    ]
    out = tmp_path / "answers.jsonl"
    eval_answers(TwoModelAgent(), OkJudge(), golden, mode="m", answers_out=out)
    by_model = NUMERIC["answers_by_model"]["m"]
    assert by_model["gemini:a"]["n"] == 2 and by_model["groq:b"]["n"] == 1
    assert by_model["gemini:a"]["faithfulness"] == 1.0
    assert by_model["groq:b"]["citation_accuracy"] == 1.0
    assert '"model": "gemini:a"' in out.read_text()  # kept for a later re-judge
    table = answers_by_model_table("m")
    assert "| gemini:a | 2 |" in table and "| groq:b | 1 |" in table
