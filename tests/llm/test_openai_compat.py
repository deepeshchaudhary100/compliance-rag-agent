import json

import httpx
import pytest

from cra.config import Settings
from cra.llm.base import LLMUnavailable, Message, ToolCall
from cra.llm.openai_compat import OpenAICompatChat, to_openai_messages

TOOLS = [
    {
        "name": "search_controls",
        "description": "Search the indexed standards.",
        "parameters": {
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
        },
    }
]


def _settings(**kw) -> Settings:
    base = dict(
        _env_file=None,
        openai_compat_api_key="test-key",
        openai_compat_base_url="https://llm.example/v1",
        openai_compat_model="llama-test",
    )
    return Settings(**{**base, **kw})


def _chat(handler, **kw) -> OpenAICompatChat:
    client = httpx.Client(transport=httpx.MockTransport(handler))
    return OpenAICompatChat(_settings(**kw), http=client, sleep=lambda s: None)


def _reply(message: dict, usage: dict | None = None) -> httpx.Response:
    body = {"choices": [{"message": message}], "usage": usage or {}}
    return httpx.Response(200, json=body)


def test_to_openai_messages_assigns_matching_tool_call_ids():
    msgs = to_openai_messages(
        [
            Message("system", "be careful"),
            Message("user", "hi"),
            Message(
                "assistant",
                "",
                tool_calls=[
                    ToolCall("search_controls", {"query": "a"}),
                    ToolCall("web_search", {"query": "b"}),
                ],
            ),
            Message("tool", '{"results": []}', tool_name="search_controls"),
            Message("tool", '{"results": [1]}', tool_name="web_search"),
        ]
    )
    assert [m["role"] for m in msgs] == ["system", "user", "assistant", "tool", "tool"]
    calls = msgs[2]["tool_calls"]
    assert [c["function"]["name"] for c in calls] == ["search_controls", "web_search"]
    assert json.loads(calls[0]["function"]["arguments"]) == {"query": "a"}
    assert msgs[3]["tool_call_id"] == calls[0]["id"]
    assert msgs[4]["tool_call_id"] == calls[1]["id"]
    assert calls[0]["id"] != calls[1]["id"]


def test_to_openai_messages_ignores_raw_from_another_provider():
    foreign_raw = object()  # e.g. a Gemini Content left from a turn before failover
    msgs = to_openai_messages([Message("assistant", "hello", raw=foreign_raw)])
    assert msgs == [{"role": "assistant", "content": "hello"}]


def test_to_openai_messages_replays_own_raw_with_its_ids():
    raw = {
        "role": "assistant",
        "content": None,
        "tool_calls": [
            {
                "id": "call_xyz",
                "type": "function",
                "function": {"name": "search_controls", "arguments": "{}"},
            }
        ],
    }
    msgs = to_openai_messages(
        [
            Message("assistant", "", tool_calls=[ToolCall("search_controls", {})], raw=raw),
            Message("tool", "{}", tool_name="search_controls"),
        ]
    )
    assert msgs[0] is raw
    assert msgs[1]["tool_call_id"] == "call_xyz"


def test_generate_parses_text_tool_calls_usage_and_model():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["auth"] = request.headers["authorization"]
        seen["body"] = json.loads(request.content)
        return _reply(
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": "c1",
                        "type": "function",
                        "function": {
                            "name": "search_controls",
                            "arguments": '{"query": "least privilege"}',
                        },
                    }
                ],
            },
            usage={"prompt_tokens": 12, "completion_tokens": 3},
        )

    resp = _chat(handler).generate([Message("user", "q")], TOOLS)
    assert seen["url"] == "https://llm.example/v1/chat/completions"
    assert seen["auth"] == "Bearer test-key"
    assert seen["body"]["model"] == "llama-test"
    assert seen["body"]["tools"][0] == {"type": "function", "function": TOOLS[0]}
    assert resp.text is None
    assert resp.tool_calls == [ToolCall("search_controls", {"query": "least privilege"})]
    assert resp.usage == {"input_tokens": 12, "output_tokens": 3}
    assert resp.model == "openai_compat:llama-test"
    assert resp.raw["tool_calls"][0]["id"] == "c1"
    assert set(resp.raw) <= {"role", "content", "tool_calls"}


def test_generate_without_tools_sends_no_tools_key():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return _reply({"role": "assistant", "content": "plain answer"})

    resp = _chat(handler).generate([Message("user", "q")], [])
    assert "tools" not in seen["body"]
    assert resp.text == "plain answer"


def test_malformed_tool_arguments_become_empty_args():
    def handler(request):
        return _reply(
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": "c1",
                        "type": "function",
                        "function": {"name": "search_controls", "arguments": "{not json"},
                    }
                ],
            }
        )

    resp = _chat(handler).generate([Message("user", "q")], TOOLS)
    assert resp.tool_calls == [ToolCall("search_controls", {})]


@pytest.mark.parametrize(("status", "tries"), [(429, 3), (500, 1), (503, 1)])
def test_retryable_status_raises_llm_unavailable(status, tries):
    # A rate limit is retried; an outage (5xx) hands over to the next model at once.
    calls = []

    def handler(request):
        calls.append(1)
        return httpx.Response(status, json={"error": {"message": "slow down"}})

    with pytest.raises(LLMUnavailable):
        _chat(handler).generate([Message("user", "q")], TOOLS)
    assert len(calls) == tries


def test_retry_then_success():
    responses = [
        httpx.Response(429, json={}),
        _reply({"role": "assistant", "content": "ok"}),
    ]

    def handler(request):
        return responses.pop(0)

    assert _chat(handler).generate([Message("user", "q")], TOOLS).text == "ok"


def test_failed_tool_generation_400_is_retried():
    # Groq answers 400 tool_use_failed when the model writes a malformed tool call;
    # generation is stochastic, so another attempt usually succeeds.
    responses = [
        httpx.Response(400, json={"error": {"code": "tool_use_failed", "message": "bad"}}),
        _reply({"role": "assistant", "content": "ok"}),
    ]

    def handler(request):
        return responses.pop(0)

    assert _chat(handler).generate([Message("user", "q")], TOOLS).text == "ok"


def test_auth_error_is_not_retried_and_not_hidden():
    calls = []

    def handler(request):
        calls.append(1)
        return httpx.Response(401, json={"error": {"message": "invalid key"}})

    with pytest.raises(httpx.HTTPStatusError):
        _chat(handler).generate([Message("user", "q")], TOOLS)
    assert len(calls) == 1


def test_timeout_is_retryable():
    def handler(request):
        raise httpx.ReadTimeout("slow", request=request)

    with pytest.raises(LLMUnavailable):
        _chat(handler).generate([Message("user", "q")], TOOLS)


def test_missing_key_fails_on_use_not_on_construction():
    chat = OpenAICompatChat(_settings(openai_compat_api_key=None))
    with pytest.raises(RuntimeError, match="OPENAI_COMPAT_API_KEY"):
        chat.generate([Message("user", "q")], TOOLS)


def test_retired_model_404_is_unavailable_so_the_chain_moves_on():
    """Groq answers 404 for a shut-down model; that must fail over, not crash the run."""
    calls = []

    def handler(request):
        calls.append(1)
        return httpx.Response(
            404, json={"error": {"code": "model_decommissioned", "message": "gone"}}
        )

    with pytest.raises(LLMUnavailable, match="not available"):
        _chat(handler).generate([Message("user", "hi")], tools=[])
    assert len(calls) == 1  # no retries: a retired model does not come back


def test_default_fallback_model_is_a_current_groq_model():
    s = Settings(_env_file=None)
    assert s.openai_compat_model == "openai/gpt-oss-120b"


@pytest.mark.parametrize(
    "status,code",
    [(400, "context_length_exceeded"), (400, "json_validate_failed"), (413, "rate_limit_exceeded")],
)
def test_request_this_model_cannot_take_moves_the_chain_on(status, code):
    """A 400 (context too long, bad JSON) or 413 (request bigger than the per-minute token
    limit) is about this request on this model: the next model answers, none is benched."""

    def handler(req):
        return httpx.Response(status, json={"error": {"code": code, "message": "no"}})

    with pytest.raises(LLMUnavailable) as info:
        _chat(handler).generate([Message("user", "hi")], [])
    assert info.value.retry_after == 0


def test_malformed_tool_call_is_retried_not_benched_by_rate_limit_headers():
    # Groq sends x-ratelimit-reset-requests (e.g. "21m36s", the daily request window) on
    # every response. On a 400 tool_use_failed that is not a wait: the model was benched
    # for 21 minutes (seen 2026-12-14) instead of being sampled again.
    headers = {"x-ratelimit-reset-requests": "21m36s", "x-ratelimit-reset-tokens": "7.2s"}
    responses = [
        httpx.Response(
            400, headers=headers, json={"error": {"code": "tool_use_failed", "message": "bad"}}
        ),
        _reply({"role": "assistant", "content": "ok"}),
    ]

    def handler(request):
        return responses.pop(0)

    assert _chat(handler).generate([Message("user", "q")], TOOLS).text == "ok"


def test_repeated_malformed_tool_calls_move_on_without_a_bench_and_say_why():
    headers = {"x-ratelimit-reset-requests": "21m36s"}

    def handler(request):
        return httpx.Response(
            400,
            headers=headers,
            json={"error": {"code": "tool_use_failed", "message": "Failed to call a function"}},
        )

    with pytest.raises(LLMUnavailable) as err:
        _chat(handler).generate([Message("user", "q")], TOOLS)
    assert err.value.retry_after == 0  # the next model answers; this one is not benched
    assert "tool_use_failed" in str(err.value)  # the reason shows on /admin/usage


def _passages(n: int, chars: int) -> str:
    return json.dumps(
        {
            "passages": [
                {"chunk_id": f"nist-800-53r5:AC-{i}:0", "text": "x" * chars} for i in range(n)
            ]
        }
    )


def _long_conversation(tool_chars: int) -> list[Message]:
    call = ToolCall("search_controls", {"query": "least privilege"})
    return [
        Message("system", "You answer compliance questions with citations."),
        Message("user", "What does AC-6 require?"),
        Message("assistant", "", tool_calls=[call]),
        Message("tool", _passages(5, tool_chars), tool_name="search_controls"),
        Message("assistant", "", tool_calls=[call]),
        Message("tool", _passages(5, tool_chars // 2), tool_name="search_controls"),
    ]


def test_long_retrieved_passages_are_shortened_under_the_groq_limit():
    from cra.llm.openai_compat import estimate_tokens

    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["body"] = json.loads(request.content)
        return _reply({"role": "assistant", "content": "ok"})

    # About 9,500 estimated tokens: Groq answers 413 above the model's 8,000 TPM limit.
    msgs = _long_conversation(4000)
    _chat(handler).generate(msgs, TOOLS)
    body = seen["body"]
    assert estimate_tokens(body["messages"], body["tools"]) <= 6000
    # The question and the system prompt are untouched; chunk IDs survive for citations.
    assert body["messages"][0]["content"] == msgs[0].content
    assert body["messages"][1]["content"] == "What does AC-6 require?"
    first = json.loads(body["messages"][3]["content"])
    assert [p["chunk_id"] for p in first["passages"]] == [
        f"nist-800-53r5:AC-{i}:0" for i in range(5)
    ]
    assert first["passages"][0]["text"].endswith("shortened to fit the model's input limit]")


def test_short_requests_are_sent_unchanged_and_zero_turns_the_cap_off():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return _reply({"role": "assistant", "content": "ok"})

    small = _long_conversation(300)
    _chat(handler).generate(small, TOOLS)
    assert seen[0]["messages"] == to_openai_messages(small)
    big = _long_conversation(4000)
    _chat(handler, openai_compat_max_input_tokens=0).generate(big, TOOLS)
    assert seen[1]["messages"] == to_openai_messages(big)


def test_non_json_tool_result_is_cut_with_a_marker():
    from cra.llm.openai_compat import fit_to_budget

    msgs = [
        {"role": "user", "content": "q"},
        {"role": "tool", "tool_call_id": "c1", "content": "y" * 40000},
    ]
    out = fit_to_budget(msgs, None, 2000)
    assert len(out[1]["content"]) < 7000 and out[1]["content"].endswith("input limit]")
    assert msgs[1]["content"] == "y" * 40000  # the caller's list is not changed
