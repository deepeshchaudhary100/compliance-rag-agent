"""Chat over any OpenAI-compatible Chat Completions API: Groq, OpenRouter, Cerebras, OpenAI.

Uses plain httpx rather than a vendor SDK, so one adapter covers every such provider and
the dependency list stays short. Only the base URL, key and model change between them.
"""

import json
import re
import time
from collections.abc import Callable
from typing import Any

import httpx

from cra.config import Settings
from cra.llm.base import LLMResponse, LLMUnavailable, Message, ToolCall
from cra.llm.retry import call_with_retry

_RETRY_STATUS = {408, 409, 429, 500, 502, 503, 504}


RETIRED_MODEL_COOLDOWN_S = 6 * 3600
_DURATION = re.compile(r"(?:(\d+(?:\.\d+)?)h)?(?:(\d+(?:\.\d+)?)m(?!s))?(?:(\d+(?:\.\d+)?)s)?$")


def _duration_s(value: str) -> float | None:
    """'2m59.5s', '7.66s', '1h2m' or plain seconds -> seconds."""
    value = value.strip()
    try:
        return float(value)
    except ValueError:
        pass
    m = _DURATION.match(value)
    if not m or not any(m.groups()):
        return None
    h, mi, sec = (float(g) if g else 0.0 for g in m.groups())
    return h * 3600 + mi * 60 + sec


def groq_retry_after(exc: Exception) -> float | None:
    """When an OpenAI-compatible provider (Groq) will answer again, from its headers."""
    if not isinstance(exc, httpx.HTTPStatusError):
        return None
    # Groq sends its rate-limit reset headers on every response; they are a wait only on
    # a rate limit (429) or overload (503). On a 400 tool_use_failed the daily request
    # window ("21m36s") would bench a model that only needs another sample.
    if exc.response.status_code not in (429, 503):
        return None
    h = exc.response.headers
    for name in ("retry-after", "x-ratelimit-reset-requests", "x-ratelimit-reset-tokens"):
        if name in h:
            secs = _duration_s(h[name])
            if secs is not None:
                return secs
    return None


def is_retryable(exc: Exception) -> bool:
    if isinstance(exc, httpx.HTTPStatusError):
        status = exc.response.status_code
        if status in _RETRY_STATUS:
            return True
        # Groq: the model wrote a malformed tool call. Sampling again usually works.
        return status == 400 and "tool_use_failed" in exc.response.text
    return isinstance(exc, httpx.TimeoutException | httpx.TransportError)


def to_openai_messages(messages: list[Message]) -> list[dict[str, Any]]:
    """Convert provider-neutral messages, pairing each tool result with its call's ID."""
    out: list[dict[str, Any]] = []
    pending: list[tuple[str, str]] = []  # (call id, tool name) awaiting a result
    counter = 0
    for m in messages:
        if m.role in {"system", "user"}:
            out.append({"role": m.role, "content": m.content})
        elif m.role == "assistant":
            if isinstance(m.raw, dict):  # our own earlier reply: keep its call IDs
                msg = m.raw
            else:  # text-only, or written by another provider before a failover
                msg = {"role": "assistant", "content": m.content or None}
                if m.tool_calls:
                    calls = []
                    for c in m.tool_calls:
                        counter += 1
                        calls.append(
                            {
                                "id": f"call_{counter}",
                                "type": "function",
                                "function": {"name": c.name, "arguments": json.dumps(c.args)},
                            }
                        )
                    msg["tool_calls"] = calls
                elif msg["content"] is None:
                    msg["content"] = ""
            pending = [(c["id"], c["function"]["name"]) for c in msg.get("tool_calls") or []]
            out.append(msg)
        elif m.role == "tool":
            idx = next((i for i, (_, n) in enumerate(pending) if n == m.tool_name), 0)
            call_id = pending.pop(idx)[0] if pending else f"call_orphan_{len(out)}"
            out.append({"role": "tool", "tool_call_id": call_id, "content": m.content})
    return out


def _parse_args(raw: str | None) -> dict[str, Any]:
    try:
        args = json.loads(raw or "{}")
    except json.JSONDecodeError:
        return {}
    return args if isinstance(args, dict) else {}


class OpenAICompatChat:
    def __init__(
        self,
        settings: Settings,
        http: httpx.Client | None = None,
        sleep: Callable[[float], None] = time.sleep,
        model: str | None = None,
    ):
        self.base_url = settings.openai_compat_base_url.rstrip("/")
        self.api_key = settings.openai_compat_api_key
        self.model = model or settings.openai_compat_model
        self._http = http
        self._sleep = sleep

    @property
    def http(self) -> httpx.Client:
        if self._http is None:
            self._http = httpx.Client(timeout=30.0)
        return self._http

    def _post(self, body: dict) -> dict:
        resp = self.http.post(
            f"{self.base_url}/chat/completions",
            json=body,
            headers={"Authorization": f"Bearer {self.api_key}"},
        )
        resp.raise_for_status()
        return resp.json()

    def generate(self, messages: list[Message], tools: list[dict]) -> LLMResponse:
        if not self.api_key:
            raise RuntimeError("OPENAI_COMPAT_API_KEY is not set")
        body: dict[str, Any] = {
            "model": self.model,
            "messages": to_openai_messages(messages),
            "temperature": 0.1,
        }
        if tools:
            body["tools"] = [{"type": "function", "function": t} for t in tools]
        try:
            data = call_with_retry(
                lambda: self._post(body),
                is_retryable,
                sleep=self._sleep,
                retry_after_of=groq_retry_after,
            )
        except LLMUnavailable as exc:
            cause = exc.__cause__
            if isinstance(cause, httpx.HTTPStatusError) and cause.response.status_code == 400:
                # Malformed tool calls on every attempt: the next model answers; this one
                # is not benched (it is fine for the next question). Keep Groq's reason.
                raise LLMUnavailable(
                    f"{self.model} refused the request (400): {cause.response.text[:300]}",
                    retry_after=0,
                ) from cause
            raise
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                # Retired or unknown model (Groq shuts models down): unavailable, so a
                # fallback chain moves on instead of the run failing.
                raise LLMUnavailable(
                    f"model {self.model} is not available: {exc.response.text[:300]}",
                    retry_after=RETIRED_MODEL_COOLDOWN_S,
                ) from exc
            if exc.response.status_code in (400, 413):
                # This request on this model (context too long, bad JSON, bigger than the
                # per-minute token limit): the next model answers; retry_after 0 benches none.
                raise LLMUnavailable(
                    f"{self.model} refused the request ({exc.response.status_code}): "
                    f"{exc.response.text[:300]}",
                    retry_after=0,
                ) from exc
            raise

        msg = data["choices"][0]["message"]
        calls = [
            ToolCall(name=c["function"]["name"], args=_parse_args(c["function"].get("arguments")))
            for c in msg.get("tool_calls") or []
        ]
        usage = data.get("usage") or {}
        return LLMResponse(
            text=msg.get("content") or None,
            tool_calls=calls,
            usage={
                "input_tokens": usage.get("prompt_tokens", 0),
                "output_tokens": usage.get("completion_tokens", 0),
            }
            if usage
            else {},
            model=f"openai_compat:{self.model}",
            # Only the fields every provider accepts back (drops e.g. "reasoning").
            raw={k: msg[k] for k in ("role", "content", "tool_calls") if k in msg},
        )
