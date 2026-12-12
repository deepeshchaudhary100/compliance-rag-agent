"""Pacing for batch jobs (eval, examples) on free-tier rate limits.

A user's chat should fail over fast; a batch job should instead wait out a short rate
limit (Groq's per-minute token window, Gemini's per-minute requests) and carry on.
"""

import time
from collections.abc import Callable

from cra.llm.base import LLMUnavailable


class PatientLLM:
    """Wraps a chat model: on a short rate limit, sleep until the reset and try again.

    A wait longer than max_wait (a daily quota) is raised at once: no point sleeping hours.
    """

    def __init__(
        self,
        inner,
        tries: int = 5,
        max_wait: float = 120.0,
        default_wait: float = 30.0,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self._inner, self._tries, self._max_wait = inner, tries, max_wait
        self._default_wait, self._sleep = default_wait, sleep

    def generate(self, messages, tools):
        for attempt in range(self._tries):
            try:
                return self._inner.generate(messages, tools)
            except LLMUnavailable as exc:
                wait = self._default_wait if exc.retry_after is None else exc.retry_after + 1
                if attempt == self._tries - 1 or wait > self._max_wait:
                    raise
                self._sleep(wait)
        raise AssertionError("unreachable")

    def __getattr__(self, name):
        return getattr(self._inner, name)
