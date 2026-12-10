"""Retry helper for rate-limited model calls."""

import time
from collections.abc import Callable
from typing import TypeVar

from cra.llm.base import LLMUnavailable

T = TypeVar("T")


def call_with_retry[T](
    fn: Callable[[], T],
    is_retryable: Callable[[Exception], bool],
    attempts: int = 3,
    base_delay: float = 2.0,
    sleep: Callable[[float], None] = time.sleep,
) -> T:
    """Run fn; on a retryable error wait 2s, 4s, ... and retry. Raise LLMUnavailable at the end."""
    for attempt in range(attempts):
        try:
            return fn()
        except Exception as exc:
            if not is_retryable(exc):
                raise
            if attempt == attempts - 1:
                raise LLMUnavailable(str(exc)) from exc
            sleep(base_delay * 2**attempt)
    raise AssertionError("unreachable")
