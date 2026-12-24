"""Gemini (Google AI Studio) implementations of the model interfaces."""

import json
import re
import time
from datetime import UTC, datetime, timedelta
from typing import Literal
from zoneinfo import ZoneInfo

import httpx
from google import genai
from google.genai import errors, types

from cra.config import Settings
from cra.llm.base import LLMResponse, LLMUnavailable, Message, ToolCall
from cra.llm.retry import call_with_retry
from cra.web.search import WebHit

EMBED_DIM = 768
_BATCH = 100


def _is_http_transport_error(exc: Exception) -> bool:
    """Timeouts and connection errors from httpx or httpx2 (newer google-genai uses httpx2)."""
    return any(
        cls.__module__.split(".")[0] in {"httpx", "httpx2"}
        and cls.__name__ in {"TransportError", "TimeoutException"}
        for cls in type(exc).__mro__
    )


def is_retryable(exc: Exception) -> bool:
    if isinstance(exc, errors.APIError):
        return exc.code in {429, 500, 502, 503, 504}
    return isinstance(
        exc, TimeoutError | ConnectionError | httpx.TimeoutException | httpx.TransportError
    ) or _is_http_transport_error(exc)


def is_outage(exc: Exception) -> bool:
    """A server error or timeout: the next model answers instead of a retry of this one."""
    if isinstance(exc, errors.APIError):
        return exc.code in {500, 502, 503, 504}
    return is_retryable(exc)  # timeouts and transport errors


def make_client(settings: Settings, api_version: str | None = None) -> genai.Client:
    if not settings.gemini_api_key:
        raise RuntimeError("GEMINI_API_KEY is not set")
    # Timeout in milliseconds; the SDK default is no timeout at all.
    return genai.Client(
        api_key=settings.gemini_api_key,
        http_options=types.HttpOptions(timeout=30_000, api_version=api_version),
    )


class _LazyClient:
    def __init__(self, settings: Settings, client: genai.Client | None):
        self._settings = settings
        self._client = client

    api_version: str | None = None

    @property
    def client(self) -> genai.Client:
        if self._client is None:
            if self.api_version:
                self._client = make_client(self._settings, self.api_version)
            else:
                self._client = make_client(self._settings)
        return self._client


class GeminiEmbedder(_LazyClient):
    def __init__(self, settings: Settings, client: genai.Client | None = None):
        super().__init__(settings, client)
        self.model = settings.embed_model
        self._sleep = time.sleep

    def embed(self, texts: list[str], task: Literal["document", "query"]) -> list[list[float]]:
        task_type = "RETRIEVAL_DOCUMENT" if task == "document" else "RETRIEVAL_QUERY"
        config = types.EmbedContentConfig(task_type=task_type, output_dimensionality=EMBED_DIM)
        out: list[list[float]] = []
        for i in range(0, len(texts), _BATCH):
            batch = texts[i : i + _BATCH]
            result = call_with_retry(
                lambda b=batch: self.client.models.embed_content(
                    model=self.model, contents=b, config=config
                ),
                is_retryable,
                # Indexing rides out per-minute quotas (5, 10, 20, 40, 80 s); a chat query
                # retries once, then search falls back to keywords instead of hanging.
                attempts=6 if task == "document" else 2,
                base_delay=5.0,
                sleep=self._sleep,
            )
            out.extend(list(e.values) for e in result.embeddings)
        return out


def to_text_contents(messages: list[Message]) -> list[types.Content]:
    """Plain-text contents for models without tools or system instructions (Gemma).

    The system prompt goes at the top of the first user turn; tool calls and tool results
    become text, so a run can continue on such a model. Same-role turns are merged.
    """
    system = "\n\n".join(m.content for m in messages if m.role == "system" and m.content)
    turns: list[tuple[str, str]] = []
    for m in messages:
        if m.role == "system":
            continue
        if m.role == "assistant":
            text = m.content or ""
            for c in m.tool_calls:
                text += f"\n[called {c.name} with {json.dumps(c.args)}]"
            role, text = "model", text.strip() or "(no text)"
        elif m.role == "tool":
            role, text = "user", f"Result of {m.tool_name or 'tool'}: {m.content}"
        else:
            role, text = "user", m.content
        if turns and turns[-1][0] == role:
            turns[-1] = (role, f"{turns[-1][1]}\n\n{text}")
        else:
            turns.append((role, text))
    if system:
        if turns and turns[0][0] == "user":
            turns[0] = ("user", f"{system}\n\n{turns[0][1]}")
        else:
            turns.insert(0, ("user", system))
    return [types.Content(role=r, parts=[types.Part.from_text(text=t)]) for r, t in turns]


# Google's documented placeholder for a function call Gemini did not write (another
# provider, or another Gemini model, started the turn). Gemini 3+ rejects a function call
# in the history without a thought signature, and a signature only works with its model.
SKIP_SIGNATURE = b"skip_thought_signature_validator"


def to_contents(
    messages: list[Message], model: str | None = None
) -> tuple[str | None, list[types.Content]]:
    """Convert provider-neutral messages into Gemini contents plus the system instruction.

    model: the Gemini model the request goes to; an assistant turn written by that model
    is sent back exactly as returned (real thought signatures), any other is rebuilt.
    """
    system: str | None = None
    contents: list[types.Content] = []
    for m in messages:
        if m.role == "system":
            system = m.content
        elif m.role == "user":
            contents.append(
                types.Content(role="user", parts=[types.Part.from_text(text=m.content)])
            )
        elif m.role == "assistant":
            own = m.model is None or model is None or m.model == f"gemini:{model}"
            if isinstance(m.raw, types.Content) and own:  # keeps thought signatures intact
                contents.append(m.raw)
                continue
            parts = [types.Part.from_text(text=m.content)] if m.content else []
            calls = [types.Part.from_function_call(name=c.name, args=c.args) for c in m.tool_calls]
            if calls:
                calls[0].thought_signature = SKIP_SIGNATURE
            parts += calls
            contents.append(types.Content(role="model", parts=parts))
        elif m.role == "tool":
            try:
                payload = json.loads(m.content)
            except json.JSONDecodeError:
                payload = {"result": m.content}
            part = types.Part.from_function_response(name=m.tool_name or "tool", response=payload)
            if contents and contents[-1].role == "user" and contents[-1].parts[0].function_response:
                contents[-1].parts.append(part)  # several tool results from one turn
            else:
                contents.append(types.Content(role="user", parts=[part]))
    return system, contents


RETIRED_MODEL_COOLDOWN_S = 6 * 3600


def seconds_until_pacific_midnight(at: datetime | None = None) -> float:
    """Gemini free-tier daily quotas reset at midnight US Pacific time."""
    pacific = ZoneInfo("America/Los_Angeles")
    local = (at or datetime.now(UTC)).astimezone(pacific)
    midnight = (local + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
    return (midnight - local).total_seconds()


def gemini_retry_after(exc: Exception) -> float | None:
    """When Gemini says it will answer again: its RetryInfo delay, or the daily reset."""
    if getattr(exc, "code", None) != 429:
        return None
    details = getattr(exc, "details", None) or {}
    err = details.get("error", details) if isinstance(details, dict) else {}
    text = f"{err.get('message', '')} {exc}".lower().replace(" ", "")
    if "perday" in text:
        return seconds_until_pacific_midnight()
    for d in err.get("details", []) or []:
        if isinstance(d, dict) and str(d.get("@type", "")).endswith("RetryInfo"):
            m = re.fullmatch(r"([\d.]+)s", str(d.get("retryDelay", "")))
            if m:
                return float(m.group(1))
    return None


def is_daily_quota(exc: Exception) -> bool:
    """A per-day quota will not recover within the retry window, so retrying only wastes time."""
    return (
        isinstance(exc, errors.APIError)
        and exc.code == 429
        and "perday" in str(exc).lower().replace(" ", "")
    )


class GeminiChat(_LazyClient):
    def __init__(
        self, settings: Settings, client: genai.Client | None = None, model: str | None = None
    ):
        super().__init__(settings, client)
        self.model = model or settings.chat_model
        # Preview models are served on v1beta only (on v1 they answer 404).
        self.api_version = "v1beta" if "preview" in self.model else None
        # Gemma models on the Gemini API take neither function declarations nor a system
        # instruction; they still help as a last resort, answering from general knowledge.
        self.supports_tools = not self.model.startswith("gemma")

    def generate(self, messages: list[Message], tools: list[dict]) -> LLMResponse:
        if self.supports_tools:
            system, contents = to_contents(messages, self.model)
        else:
            system, contents, tools = None, to_text_contents(messages), []
        config = types.GenerateContentConfig(
            system_instruction=system,
            temperature=0.1,
            tools=[
                types.Tool(function_declarations=[types.FunctionDeclaration(**t) for t in tools])
            ]
            if tools
            else None,
            automatic_function_calling=types.AutomaticFunctionCallingConfig(disable=True),
        )
        try:
            resp = call_with_retry(
                lambda: self.client.models.generate_content(
                    model=self.model, contents=contents, config=config
                ),
                is_retryable,
                give_up=is_daily_quota,
                retry_after_of=gemini_retry_after,
                fail_fast=is_outage,
            )
        except errors.APIError as exc:
            if exc.code == 404:
                # Retired or unknown model: unavailable, so a fallback chain moves on.
                raise LLMUnavailable(
                    f"model {self.model} is not available: {exc}",
                    retry_after=RETIRED_MODEL_COOLDOWN_S,
                ) from exc
            if exc.code == 400 and "thought_signature" in str(exc):
                # This conversation's history, not the model, is the problem: let the next
                # model answer, but do not bench this one (retry_after 0).
                raise LLMUnavailable(f"{self.model} rejected the history: {exc}", 0) from exc
            raise
        candidate = resp.candidates[0] if resp.candidates else None
        parts = (candidate.content.parts or []) if candidate and candidate.content else []
        text = "".join(p.text for p in parts if p.text and not p.thought) or None
        calls = [
            ToolCall(name=p.function_call.name, args=dict(p.function_call.args or {}))
            for p in parts
            if p.function_call
        ]
        meta = resp.usage_metadata
        usage = (
            {
                "input_tokens": meta.prompt_token_count or 0,
                "output_tokens": meta.candidates_token_count or 0,
            }
            if meta
            else {}
        )
        return LLMResponse(
            text=text,
            tool_calls=calls,
            usage=usage,
            model=f"gemini:{self.model}",
            raw=candidate.content if candidate else None,
        )


def parse_grounded(resp: types.GenerateContentResponse) -> list[WebHit]:
    """One hit per web source, with the answer sentences that source supports."""
    if not resp.candidates:
        return []
    meta = resp.candidates[0].grounding_metadata
    if meta is None or not meta.grounding_chunks:
        return []
    texts: dict[int, list[str]] = {}
    for support in meta.grounding_supports or []:
        segment = (support.segment.text or "").strip() if support.segment else ""
        for i in support.grounding_chunk_indices or []:
            if segment and segment not in texts.setdefault(i, []):
                texts[i].append(segment)
    hits = []
    for i, chunk in enumerate(meta.grounding_chunks):
        if chunk.web is None or not chunk.web.uri:
            continue
        hits.append(
            WebHit(
                title=chunk.web.title or chunk.web.uri,
                url=chunk.web.uri,
                text=" ".join(texts.get(i, [])),
            )
        )
    return [h for h in hits if h.text]


class GeminiWebSearch(_LazyClient):
    """Web search through a separate grounded call: Gemini does not allow the Google Search
    tool and function calling in the same request."""

    def __init__(self, settings: Settings, client: genai.Client | None = None):
        super().__init__(settings, client)
        self.model = settings.chat_model

    def search(self, query: str) -> list[WebHit]:
        config = types.GenerateContentConfig(
            tools=[types.Tool(google_search=types.GoogleSearch())], temperature=1.0
        )
        prompt = (
            "Search the web and report the facts relevant to this query, with dates where "
            f"known. Query: {query}"
        )
        resp = call_with_retry(
            lambda: self.client.models.generate_content(
                model=self.model, contents=prompt, config=config
            ),
            is_retryable,
        )
        return parse_grounded(resp)
