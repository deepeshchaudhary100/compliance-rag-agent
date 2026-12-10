"""Model-agnostic interfaces for chat models and embedders."""

from dataclasses import dataclass, field
from typing import Any, Literal, Protocol


class LLMUnavailable(Exception):
    """The model provider is rate-limiting, timing out or unreachable."""


@dataclass(frozen=True)
class ToolCall:
    name: str
    args: dict[str, Any]


@dataclass(frozen=True)
class LLMResponse:
    text: str | None
    tool_calls: list[ToolCall] = field(default_factory=list)
    usage: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class Message:
    role: Literal["system", "user", "assistant", "tool"]
    content: str
    tool_name: str | None = None
    tool_calls: list[ToolCall] = field(default_factory=list)


class LLMClient(Protocol):
    def generate(self, messages: list[Message], tools: list[dict]) -> LLMResponse: ...


class Embedder(Protocol):
    def embed(self, texts: list[str], task: Literal["document", "query"]) -> list[list[float]]: ...
