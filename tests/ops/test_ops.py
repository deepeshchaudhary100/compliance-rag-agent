"""Answer cache and the token/cost ledger."""

from datetime import date

from cra.ops.store import AnswerCache, UsageLedger, cache_key

TRACE = [
    {
        "type": "llm",
        "model": "gemini-4-hydrogen",
        "usage": {"input_tokens": 1000, "output_tokens": 200},
    },
    {"type": "tool", "name": "search_controls"},
    {
        "type": "llm",
        "model": "gemini-4-hydrogen",
        "usage": {"input_tokens": 1500, "output_tokens": 100},
    },
    {"type": "llm", "model": "llama-3.3-70b-versatile", "usage": {}},
]


def test_cache_key_normalises_question_and_includes_index_version():
    a = cache_key("  What is SC-7? ", "v1", "open")
    assert a == cache_key("what is   sc-7", "v1", "open")
    assert a != cache_key("what is sc-7", "v2", "open")  # a rebuilt index invalidates
    assert a != cache_key("what is sc-7", "v1", "grounded")
    assert a != cache_key("what is sc-8", "v1", "open")


def test_cache_round_trip_and_expiry(tmp_path):
    now = [1000.0]
    cache = AnswerCache(tmp_path / "ops.db", ttl_s=60, clock=lambda: now[0])
    cache.put("k", {"text": "hi"})
    assert cache.get("k") == {"text": "hi"}
    now[0] += 61
    assert cache.get("k") is None
    assert cache.get("missing") is None


def test_ledger_sums_tokens_per_model_and_day(tmp_path):
    ledger = UsageLedger(tmp_path / "ops.db")
    day = date(2026, 12, 12)
    ledger.record_trace(TRACE, day)
    ledger.record_trace(TRACE[:1], day)
    rows = {r["model"]: r for r in ledger.usage(day, days=1)}
    assert rows["gemini-4-hydrogen"]["calls"] == 3
    assert rows["gemini-4-hydrogen"]["input_tokens"] == 3500
    assert rows["gemini-4-hydrogen"]["output_tokens"] == 500
    assert rows["llama-3.3-70b-versatile"]["calls"] == 1


def test_cost_only_for_models_with_a_configured_price(tmp_path):
    ledger = UsageLedger(tmp_path / "ops.db", prices={"gemini-4-hydrogen": (1.0, 4.0)})
    day = date(2026, 12, 12)
    ledger.record_trace(TRACE, day)
    rows = {r["model"]: r for r in ledger.usage(day, days=1)}
    # 2500 in at $1/M + 300 out at $4/M
    assert abs(rows["gemini-4-hydrogen"]["cost_usd"] - (2500 * 1 + 300 * 4) / 1e6) < 1e-12
    assert rows["llama-3.3-70b-versatile"]["cost_usd"] is None


def test_outcomes_and_prometheus_text(tmp_path):
    ledger = UsageLedger(tmp_path / "ops.db")
    day = date(2026, 12, 12)
    ledger.outcome("answered", day)
    ledger.outcome("answered", day)
    ledger.outcome("cached", day)
    ledger.record_trace(TRACE, day)
    text = ledger.prometheus()
    assert 'cra_chat_requests_total{outcome="answered"} 2' in text
    assert 'cra_chat_requests_total{outcome="cached"} 1' in text
    assert 'cra_llm_tokens_total{model="gemini-4-hydrogen",direction="input"} 2500' in text
    assert "# TYPE cra_llm_calls_total counter" in text


def test_prometheus_label_values_are_escaped(tmp_path):
    ledger = UsageLedger(tmp_path / "ops.db")
    ledger.record_trace([{"type": "llm", "model": 'x"\\y\n', "usage": {}}], date(2026, 12, 12))
    assert 'model="x\\"\\\\y\\n"' in ledger.prometheus()


def test_metered_llm_records_every_call_including_free_models(tmp_path):
    from cra.llm.base import LLMResponse, Message
    from cra.ops.store import MeteredLLM

    class Judge:
        supports_tools = False

        def generate(self, messages, tools):
            return LLMResponse(
                text="{}", usage={"input_tokens": 7, "output_tokens": 3}, model="groq:llama"
            )

    ledger = UsageLedger(tmp_path / "ops.db")
    day = date(2026, 12, 12)
    judge = MeteredLLM(Judge(), ledger, today=lambda: day)
    judge.generate([Message("user", "x")], tools=[])
    judge.generate([Message("user", "y")], tools=[])
    assert judge.supports_tools is False  # attributes pass through
    row = ledger.usage(day, days=1)[0]
    assert (row["model"], row["calls"], row["input_tokens"], row["cost_usd"]) == (
        "groq:llama",
        2,
        14,
        None,
    )
