"""Deterministic stand-ins for the model, used by tests and the offline eval."""

import hashlib
import math
import re
from typing import Literal

from cra.llm.base import LLMResponse, Message

_TOKEN = re.compile(r"[a-z0-9]+(?:[.\-][a-z0-9]+)*")


class FakeEmbedder:
    """Hashed bag-of-words vectors: same text gives the same vector; shared words raise cosine."""

    def __init__(self, dim: int = 64):
        self.dim = dim

    def embed(self, texts: list[str], task: Literal["document", "query"]) -> list[list[float]]:
        return [self._vector(t) for t in texts]

    def _vector(self, text: str) -> list[float]:
        vec = [0.0] * self.dim
        for token in _TOKEN.findall(text.lower()):
            h = int(hashlib.sha256(token.encode()).hexdigest(), 16)
            vec[h % self.dim] += 1.0
        norm = math.sqrt(sum(v * v for v in vec)) or 1.0
        return [v / norm for v in vec]


class FakeLLM:
    """Returns scripted responses in order and records what it was sent."""

    def __init__(self, script: list[LLMResponse]):
        self._script = list(script)
        self.calls: list[list[Message]] = []
        self.tools: list[list[dict]] = []  # the tool schemas offered on each call

    def generate(self, messages: list[Message], tools: list[dict]) -> LLMResponse:
        self.calls.append(list(messages))
        self.tools.append(list(tools))
        if not self._script:
            raise RuntimeError("FakeLLM script exhausted")
        return self._script.pop(0)
