"""Find the sentence of a cited chunk that supports the answer, so the citation card can
show and mark it (a chunk's first 300 characters often do not contain it)."""

import re

_SENTENCE = re.compile(r"(?<=[.;!?])\s+|\n+")
_MARKER = re.compile(r"\s*\[[a-z0-9][a-z0-9-]*:[^\[\]\s]+:\d+\]")
_WORD = re.compile(r"[a-z0-9][a-z0-9-]{3,}")
_STOP = frozenset(
    "that this with from have been into only such their there these those which while "
    "where when what should must shall will would could also each other than then them "
    "they your about more most some used using uses does".split()
)
MIN_SHARED = 2  # fewer shared words is a coincidence, not support


def _words(text: str) -> set[str]:
    return {w.rstrip("-") for w in _WORD.findall(text.lower())} - _STOP


def claims_for(answer: str, chunk_id: str) -> list[str]:
    """The answer sentences that cite chunk_id, with citation markers removed."""
    marker = f"[{chunk_id}]"
    return [
        _MARKER.sub("", s).strip()
        for s in _SENTENCE.split(answer)
        if marker in s and _MARKER.sub("", s).strip()
    ]


def supporting_sentence(chunk: str, claims: list[str]) -> str | None:
    """The chunk sentence sharing the most content words with the claims, or None."""
    wanted = set().union(*(_words(c) for c in claims)) if claims else set()
    best, best_score = None, MIN_SHARED - 1
    for sentence in _SENTENCE.split(chunk):
        score = len(_words(sentence) & wanted)
        if score > best_score:
            best, best_score = sentence.strip(), score
    return best


def quote_with(chunk: str, sentence: str | None, size: int = 300) -> str:
    """About size characters of the chunk, moved forward when needed to include sentence."""
    head = chunk[:size]
    if not sentence or sentence in head:
        return head
    at = chunk.find(sentence)
    if at < 0:
        return head
    start = chunk.rfind(" ", 0, max(0, at - 40)) + 1
    end = max(at + len(sentence), start + size)
    return ("…" if start > 0 else "") + chunk[start:end]
