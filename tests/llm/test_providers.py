"""Provider selection, failover wiring, and behaviour across a provider switch."""

import pytest

from cra.agent.agent import Agent
from cra.config import Settings
from cra.llm.base import LLMResponse, LLMUnavailable, Message, ToolCall
from cra.llm.failover import FailoverChat
from cra.llm.fakes import FakeLLM
from cra.llm.gemini import GeminiChat, to_contents
from cra.llm.openai_compat import OpenAICompatChat
from cra.llm.providers import build_chat
from cra.retrieval.hybrid import HybridRetriever


def _s(**kw) -> Settings:
    return Settings(_env_file=None, **kw)


def test_defaults_are_gemini_primary_with_openai_compat_fallback(monkeypatch):
    for var in ("CHAT_PROVIDER", "FALLBACK_PROVIDER", "OPENAI_COMPAT_BASE_URL", "CHAT_MODEL"):
        monkeypatch.delenv(var, raising=False)
    s = _s()
    assert s.chat_provider == "gemini"
    assert s.fallback_provider == "openai_compat"
    assert s.openai_compat_base_url == "https://api.groq.com/openai/v1"
    assert s.openai_compat_model == "llama-3.3-70b-versatile"
    assert s.chat_model == "gemini-3.8-flash"


def test_fallback_skipped_when_its_key_is_missing():
    chat = build_chat(_s(gemini_api_key="g", openai_compat_api_key=None))
    assert isinstance(chat, GeminiChat)


def test_failover_built_when_both_keys_present():
    chat = build_chat(_s(gemini_api_key="g", openai_compat_api_key="k"))
    assert isinstance(chat, FailoverChat)
    assert isinstance(chat.primary, GeminiChat)
    assert isinstance(chat.fallback, OpenAICompatChat)


def test_openai_compat_primary_with_gemini_fallback():
    chat = build_chat(
        _s(
            chat_provider="openai_compat",
            fallback_provider="gemini",
            gemini_api_key="g",
            openai_compat_api_key="k",
        )
    )
    assert isinstance(chat.primary, OpenAICompatChat)
    assert isinstance(chat.fallback, GeminiChat)


def test_fallback_none_or_same_as_primary_gives_single_provider():
    assert isinstance(
        build_chat(_s(fallback_provider="none", gemini_api_key="g", openai_compat_api_key="k")),
        GeminiChat,
    )
    assert isinstance(
        build_chat(_s(fallback_provider="gemini", gemini_api_key="g", openai_compat_api_key="k")),
        GeminiChat,
    )


def test_explicit_provider_argument_overrides_settings():
    chat = build_chat(_s(gemini_api_key="g", openai_compat_api_key="k"), "openai_compat", None)
    assert isinstance(chat, OpenAICompatChat)


def test_gemini_ignores_raw_from_another_provider():
    openai_raw = {"role": "assistant", "content": None, "tool_calls": []}
    _, contents = to_contents(
        [
            Message("user", "q"),
            Message("assistant", "", tool_calls=[ToolCall("search_controls", {})], raw=openai_raw),
        ]
    )
    assert contents[1].role == "model"
    assert contents[1].parts[0].function_call.name == "search_controls"


def test_trace_records_which_model_answered(store):
    llm = FakeLLM([LLMResponse("I don't know based on the indexed sources.", model="groq:x")])
    answer = Agent(llm, HybridRetriever(store), retrieval_mode="hybrid").run("q")
    assert answer.trace[0]["model"] == "groq:x"


def test_web_search_outage_degrades_to_tool_error(store):
    class DownWeb:
        def search(self, query):
            raise LLMUnavailable("gemini quota exhausted")

    llm = FakeLLM(
        [
            LLMResponse(None, [ToolCall("web_search", {"query": "x"})]),
            LLMResponse("I don't know based on the indexed sources."),
        ]
    )
    agent = Agent(llm, HybridRetriever(store), retrieval_mode="hybrid", web_searcher=DownWeb())
    agent.run("q")  # must not raise: web search is optional, chat may be on another provider
    assert "temporarily unavailable" in llm.calls[-1][-1].content


def test_retrieval_outage_still_raises(store):
    class DownRetriever:
        def search(self, *a, **kw):
            raise LLMUnavailable("embeddings down")

    llm = FakeLLM([LLMResponse(None, [ToolCall("search_controls", {"query": "x"})])])
    with pytest.raises(LLMUnavailable):
        Agent(llm, DownRetriever(), retrieval_mode="hybrid").run("q")


def test_eval_benchmarks_one_provider_with_a_fixed_judge():
    from cra.eval.run import eval_llms

    s = _s(gemini_api_key="g", openai_compat_api_key="k")
    llm, judge = eval_llms(s, "openai_compat", "gemini")
    assert isinstance(llm, OpenAICompatChat)  # no failover hiding which model answered
    assert isinstance(judge, GeminiChat)
    llm, _ = eval_llms(s, None, "gemini")
    assert isinstance(llm, FailoverChat)  # default run uses the production setup


def test_gemini_fallback_models_build_a_chain_before_groq():
    from cra.llm.failover import FallbackChain

    chat = build_chat(
        _s(
            gemini_api_key="g",
            openai_compat_api_key="k",
            chat_model="gemini-4-hydrogen",
            gemini_fallback_models="gemini-3.8-flash, gemini-3.5-flash-lite",
        )
    )
    assert isinstance(chat, FallbackChain)
    names = [getattr(m, "model", None) for m in chat.members]
    assert names == [
        "gemini-4-hydrogen",
        "gemini-3.8-flash",
        "gemini-3.5-flash-lite",
        "llama-3.3-70b-versatile",
    ]


def test_fallback_models_skip_duplicates_of_primary():
    chat = build_chat(
        _s(
            gemini_api_key="g",
            chat_model="m1",
            gemini_fallback_models="m1,m2",
            fallback_provider="none",
        )
    )
    assert [m.model for m in chat.members] == ["m1", "m2"]


def test_last_resort_models_come_after_the_fallback_provider():
    chat = build_chat(
        _s(
            gemini_api_key="g",
            openai_compat_api_key="k",
            chat_model="gemini-4-hydrogen",
            gemini_fallback_models="gemini-3.8-flash",
            gemini_last_resort_models="gemini-3.5-flash-lite,gemma-4-31b-it",
        )
    )
    assert [m.model for m in chat.members] == [
        "gemini-4-hydrogen",
        "gemini-3.8-flash",
        "llama-3.3-70b-versatile",
        "gemini-3.5-flash-lite",
        "gemma-4-31b-it",
    ]


def test_benchmark_mode_uses_exactly_one_model():
    s = _s(
        gemini_api_key="g",
        openai_compat_api_key="k",
        gemini_fallback_models="gemini-3.8-flash",
        gemini_last_resort_models="gemma-4-31b-it",
    )
    assert isinstance(build_chat(s, "gemini", None), GeminiChat)
