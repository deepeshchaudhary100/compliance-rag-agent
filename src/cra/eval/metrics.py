"""Retrieval, generation and audit metrics."""

import json
import re
from collections.abc import Callable

from cra.agent.agent import AgentAnswer
from cra.llm.base import LLMClient, Message

_MARKER = re.compile(r"\s?\[[^\[\]\s]+:[^\[\]\s]+:\d+\]")
_SENTENCE = re.compile(r"(?<=[.!?])\s+")
_JSON = re.compile(r"\{.*\}", re.DOTALL)  # the judge's JSON, with or without prose/fences


def recall_at_k(retrieved: list[str], expected: set[str], k: int) -> float:
    if not expected:
        return 0.0
    return len(set(retrieved[:k]) & expected) / len(expected)


def mrr(retrieved: list[str], expected: set[str]) -> float:
    for rank, key in enumerate(retrieved, start=1):
        if key in expected:
            return 1.0 / rank
    return 0.0


def detection_pr(found: set[str], expected: set[str]) -> tuple[float, float]:
    hits = len(found & expected)
    precision = hits / len(found) if found else 0.0
    recall = hits / len(expected) if expected else 0.0
    return precision, recall


JUDGE_PROMPT = """You check whether each claim is supported by the quoted passages.
Passages:
{passages}

Claims (numbered):
{claims}

Reply with JSON only: {{"supported": [true or false for each claim, in order]}}"""


def _claims(text: str) -> list[str]:
    plain = _MARKER.sub("", text).split("\n\nAll findings:")[0]
    return [s.strip() for s in _SENTENCE.split(plain) if len(s.strip()) > 3]


def faithfulness(
    answer: AgentAnswer, judge: LLMClient, chunk_text: Callable[[str], str] | None = None
) -> float:
    """Share of answer sentences the judge marks as supported by the cited passages.

    chunk_text: full text of a cited chunk by id. The answer was written from whole
    chunks, so the judge must see them too; without it, the citation's short quote."""
    claims = _claims(answer.text)
    if not claims or not answer.citations:
        return 0.0

    def passage(c) -> str:
        if chunk_text is not None:
            try:
                return chunk_text(c.chunk_id)
            except (KeyError, OSError):
                pass
        return c.quote

    prompt = JUDGE_PROMPT.format(
        passages="\n".join(f"- {passage(c)}" for c in answer.citations),
        claims="\n".join(f"{i}. {c}" for i, c in enumerate(claims, start=1)),
    )
    resp = judge.generate([Message("user", prompt)], tools=[])
    found = _JSON.search(resp.text or "")
    try:
        verdicts = json.loads(found.group(0))["supported"] if found else None
    except (json.JSONDecodeError, KeyError, TypeError):
        verdicts = None
    if not isinstance(verdicts, list):
        return 0.0
    verdicts = [bool(v) for v in verdicts[: len(claims)]]
    return sum(verdicts) / len(claims)
