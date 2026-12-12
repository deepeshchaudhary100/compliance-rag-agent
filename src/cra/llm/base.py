"""Model-agnostic interfaces for chat models and embedders."""

from dataclasses import dataclass, field
from typing import Any, Literal, Protocol


class LLMUnavailable(Exception):
    """The model provider is rate-limiting, timing out or unreachable.

    retry_after: seconds until the provider says it will answer again (its retry delay,
    rate-limit reset or daily quota reset), when it says so; None means unknown.
    """

    def __init__(self, message: str = "", retry_after: float | None = None):
        super().__init__(message)
        self.retry_after = retry_after


@dataclass(frozen=True)
class ToolCall:
    name: str
    args: dict[str, Any]


@dataclass(frozen=True)
class LLMResponse:
    text: str | None
    tool_calls: list[ToolCall] = field(default_factory=list)
    usage: dict[str, int] = field(default_factory=dict)
    # "provider:model" that produced this response; shows up in traces and evals.
    model: str | None = None
    # Provider-native message (e.g. Gemini Content) to replay as-is on the next turn.
    raw: Any = field(default=None, compare=False, repr=False)


@dataclass(frozen=True)
class Message:
    role: Literal["system", "user", "assistant", "tool"]
    content: str
    tool_name: str | None = None
    tool_calls: list[ToolCall] = field(default_factory=list)
    raw: Any = field(default=None, compare=False, repr=False)
    # For assistant turns: the "provider:model" that wrote it (see LLMResponse.model).
    model: str | None = None


class LLMClient(Protocol):
    def generate(self, messages: list[Message], tools: list[dict]) -> LLMResponse: ...


class Embedder(Protocol):
    def embed(self, texts: list[str], task: Literal["document", "query"]) -> list[list[float]]: ...
