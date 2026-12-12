"""Cooldowns from the provider's own reset time, shared across processes; ordered chain."""

from datetime import UTC, datetime

import httpx
import pytest

from cra.config import Settings
from cra.llm.base import LLMResponse, LLMUnavailable, Message
from cra.llm.failover import FallbackChain
from cra.llm.gemini import GeminiChat, gemini_retry_after, seconds_until_pacific_midnight
from cra.llm.openai_compat import OpenAICompatChat, groq_retry_after
from cra.llm.providers import build_chat
from cra.ops.store import CooldownStore

MSGS = [Message("user", "q")]


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


class Stub:
    def __init__(self, name, fail=None):
        self.name, self.fail, self.calls = name, fail, 0

    def generate(self, messages, tools):
        self.calls += 1
        if self.fail is not None:
            raise self.fail
        return LLMResponse(text=self.name, model=self.name)


def test_cooldown_uses_retry_after_from_the_provider():
    clock = Clock()
    a = Stub("a", LLMUnavailable("per-minute quota", retry_after=40))
    b = Stub("b")
    chain = FallbackChain([a, b], cooldown_s=300, clock=clock, now=clock)
    assert chain.generate(MSGS, []).text == "b"
    clock.t += 30
    chain.generate(MSGS, [])
    assert a.calls == 1  # still cooling down
    clock.t += 15  # 45 s after the failure: past the 40 s the provider asked for
    a.fail = None
    assert chain.generate(MSGS, []).text == "a"  # switched back by itself


def test_cooldown_is_shared_between_processes(tmp_path):
    clock = Clock()
    store = CooldownStore(tmp_path / "ops.db", now=clock)
    a1 = Stub("a", LLMUnavailable("daily quota", retry_after=3600))
    chain1 = FallbackChain(
        [a1, Stub("b")], labels=["gemini:a", "gemini:b"], store=store, clock=clock, now=clock
    )
    chain1.generate(MSGS, [])
    # A second process (examples build, eval) with its own chain: skips "a" without a call.
    a2 = Stub("a")
    chain2 = FallbackChain(
        [a2, Stub("b")], labels=["gemini:a", "gemini:b"], store=store, clock=clock, now=clock
    )
    assert chain2.generate(MSGS, []).text == "b"
    assert a2.calls == 0
    status = {r["model"]: r for r in store.status()}
    assert status["gemini:a"]["reason"] == "daily quota"
    clock.t += 3601
    assert chain2.generate(MSGS, []).text == "a"


def test_gemini_retry_delay_and_daily_quota():
    class E(Exception):
        code = 429

        def __init__(self, details):
            self.details = details

    minute = E(
        {
            "error": {
                "details": [
                    {"@type": "type.googleapis.com/google.rpc.RetryInfo", "retryDelay": "37s"}
                ]
            }
        }
    )
    assert gemini_retry_after(minute) == 37
    daily = E(
        {
            "error": {
                "message": "Quota exceeded for GenerateRequestsPerDayPerProjectPerModel",
                "details": [],
            }
        }
    )
    assert gemini_retry_after(daily) == pytest.approx(seconds_until_pacific_midnight(), abs=5)


def test_pacific_midnight():
    # 2026-12-12 15:00 UTC is 07:00 PST, so 17 h to midnight Pacific.
    at = datetime(2026, 12, 12, 15, 0, tzinfo=UTC)
    assert seconds_until_pacific_midnight(at) == 17 * 3600


def test_groq_retry_after_headers():
    def resp(headers, status=429):
        req = httpx.Request("POST", "https://x/chat/completions")
        return httpx.HTTPStatusError(
            "x", request=req, response=httpx.Response(status, headers=headers, request=req)
        )

    assert groq_retry_after(resp({"retry-after": "12"})) == 12
    assert groq_retry_after(resp({"x-ratelimit-reset-requests": "2m59.5s"})) == pytest.approx(179.5)
    assert groq_retry_after(resp({"x-ratelimit-reset-tokens": "7.66s"})) == pytest.approx(7.66)
    assert groq_retry_after(resp({})) is None


def test_model_chain_setting_builds_the_order_and_skips_missing_keys():
    s = Settings(
        _env_file=None,
        gemini_api_key="g",
        openai_compat_api_key="k",
        model_chain=(
            "gemini:gemini-4-hydrogen, gemini:gemini-3.8-flash, groq:openai/gpt-oss-120b,"
            " groq:qwen/qwen3.8-27b, gemini:gemini-3.5-flash-lite, groq:openai/gpt-oss-20b,"
            " gemini:gemma-4-31b-it"
        ),
    )
    chain = build_chat(s)
    assert isinstance(chain, FallbackChain)
    assert chain.labels == [
        "gemini:gemini-4-hydrogen",
        "gemini:gemini-3.8-flash",
        "openai_compat:openai/gpt-oss-120b",
        "openai_compat:qwen/qwen3.8-27b",
        "gemini:gemini-3.5-flash-lite",
        "openai_compat:openai/gpt-oss-20b",
        "gemini:gemma-4-31b-it",
    ]
    assert isinstance(chain.members[2], OpenAICompatChat)
    assert chain.members[3].model == "qwen/qwen3.8-27b"
    assert isinstance(chain.members[6], GeminiChat)
    no_groq = build_chat(s.model_copy(update={"openai_compat_api_key": None}))
    assert all(lbl.startswith("gemini:") for lbl in no_groq.labels)
