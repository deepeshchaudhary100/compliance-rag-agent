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


# --- ordered chain of more than two models ---------------------------------------------

from cra.llm.failover import FallbackChain  # noqa: E402


def test_chain_walks_down_until_a_model_answers():
    a, b, c = _Stub("a", fail=True), _Stub("b", fail=True), _Stub("c")
    assert FallbackChain([a, b, c]).generate(MSGS, []).text == "c"
    assert (a.calls, b.calls, c.calls) == (1, 1, 1)


def test_chain_skips_members_in_cooldown_and_retries_them_later():
    clock = _Clock()
    a, b, c = _Stub("a", fail=True), _Stub("b", fail=True), _Stub("c")
    chain = FallbackChain([a, b, c], cooldown_s=300, clock=clock)
    chain.generate(MSGS, [])
    chain.generate(MSGS, [])
    assert (a.calls, b.calls, c.calls) == (1, 1, 2)
    a.fail = False
    clock.now += 301
    assert chain.generate(MSGS, []).text == "a"


def test_chain_run_never_moves_back_up():
    clock = _Clock()
    a, b, c = _Stub("a", fail=True), _Stub("b"), _Stub("c")
    chain = FallbackChain([a, b, c], cooldown_s=300, clock=clock)
    first = chain.generate(MSGS, [])
    a.fail = False
    clock.now += 600
    history = MSGS + [Message("assistant", "", model=first.model), Message("tool", "{}")]
    assert chain.generate(history, []).text == "b"


def test_chain_run_can_move_further_down():
    a, b, c = _Stub("a", fail=True), _Stub("b"), _Stub("c")
    chain = FallbackChain([a, b, c])
    first = chain.generate(MSGS, [])
    b.fail = True
    history = MSGS + [Message("assistant", "", model=first.model), Message("tool", "{}")]
    assert chain.generate(history, []).text == "c"


def test_chain_all_down_raises_last_error():
    chain = FallbackChain([_Stub("a", fail=True), _Stub("b", fail=True)])
    with pytest.raises(LLMUnavailable, match="b down"):
        chain.generate(MSGS, [])


def test_chain_needs_a_member():
    with pytest.raises(ValueError):
        FallbackChain([])
