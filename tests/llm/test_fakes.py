import math

from cra.llm.base import LLMResponse, Message, ToolCall
from cra.llm.fakes import FakeEmbedder, FakeLLM


def _cos(a, b):
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    return dot / (math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(y * y for y in b)))


def test_fake_embedder_deterministic_and_similar():
    emb = FakeEmbedder(dim=64)
    v1, v2, v3, v4 = emb.embed(
        ["open ssh firewall", "open ssh firewall", "firewall ssh port", "password rotation"],
        task="document",
    )
    assert v1 == v2
    assert len(v1) == 64
    assert _cos(v1, v3) > _cos(v1, v4)


def test_fake_llm_scripted():
    first = LLMResponse(
        text=None, tool_calls=[ToolCall(name="search_controls", args={"query": "x"})]
    )
    second = LLMResponse(text="done", tool_calls=[])
    llm = FakeLLM([first, second])
    msgs = [Message(role="user", content="hi")]
    assert llm.generate(msgs, tools=[]) == first
    assert llm.generate(msgs, tools=[]) == second
    assert len(llm.calls) == 2
