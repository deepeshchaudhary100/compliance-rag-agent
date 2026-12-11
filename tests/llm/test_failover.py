import pytest

from cra.llm.base import LLMResponse, LLMUnavailable, Message
from cra.llm.failover import FailoverChat


class _Stub:
    def __init__(self, name: str, fail: bool = False):
        self.name = name
        self.fail = fail
        self.calls = 0

    def generate(self, messages, tools):
        self.calls += 1
        if self.fail:
            raise LLMUnavailable(f"{self.name} down")
        return LLMResponse(text=self.name, model=self.name)


class _Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


MSGS = [Message("user", "q")]


def test_uses_primary_when_healthy():
    primary, fallback = _Stub("primary"), _Stub("fallback")
    chat = FailoverChat(primary, fallback)
    assert chat.generate(MSGS, []).text == "primary"
    assert fallback.calls == 0


def test_falls_back_when_primary_unavailable():
    primary, fallback = _Stub("primary", fail=True), _Stub("fallback")
    assert FailoverChat(primary, fallback).generate(MSGS, []).text == "fallback"


def test_skips_primary_during_cooldown_then_retries_it():
    clock = _Clock()
    primary, fallback = _Stub("primary", fail=True), _Stub("fallback")
    chat = FailoverChat(primary, fallback, cooldown_s=300, clock=clock)

    chat.generate(MSGS, [])
    clock.now += 60
    chat.generate(MSGS, [])
    assert primary.calls == 1  # second call went straight to the fallback

    primary.fail = False
    clock.now += 300
    assert chat.generate(MSGS, []).text == "primary"
    assert primary.calls == 2


def test_raises_when_both_unavailable():
    chat = FailoverChat(_Stub("primary", fail=True), _Stub("fallback", fail=True))
    with pytest.raises(LLMUnavailable):
        chat.generate(MSGS, [])


def test_non_availability_errors_are_not_masked():
    class Broken:
        def generate(self, messages, tools):
            raise ValueError("bug")

    fallback = _Stub("fallback")
    with pytest.raises(ValueError):
        FailoverChat(Broken(), fallback).generate(MSGS, [])
    assert fallback.calls == 0


def test_run_that_moved_to_fallback_stays_there_after_cooldown():
    # Replaying fallback turns to the primary can be rejected (e.g. Gemini 3 wants thought
    # signatures on earlier function calls), so a run never switches back mid-way.
    clock = _Clock()
    primary, fallback = _Stub("primary", fail=True), _Stub("fallback")
    chat = FailoverChat(primary, fallback, cooldown_s=300, clock=clock)
    first = chat.generate(MSGS, [])
    primary.fail = False
    clock.now += 600
    history = MSGS + [Message("assistant", "", model=first.model), Message("tool", "{}")]
    assert chat.generate(history, []).text == "fallback"
    assert chat.generate(MSGS, []).text == "primary"  # a new run uses the primary again


def test_agent_carries_model_onto_assistant_messages(store):
    from cra.agent.agent import Agent
    from cra.llm.base import ToolCall
    from cra.llm.fakes import FakeLLM
    from cra.retrieval.hybrid import HybridRetriever

    llm = FakeLLM(
        [
            LLMResponse(None, [ToolCall("search_controls", {"query": "x"})], model="m1"),
            LLMResponse("I don't know based on the indexed sources."),
        ]
    )
    Agent(llm, HybridRetriever(store), retrieval_mode="hybrid").run("q")
    assistant = [m for m in llm.calls[-1] if m.role == "assistant"]
    assert assistant[0].model == "m1"
