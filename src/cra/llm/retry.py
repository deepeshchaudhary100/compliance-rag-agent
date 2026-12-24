"""Retry helper for rate-limited model calls."""

import time
from collections.abc import Callable
from typing import TypeVar

from cra.llm.base import LLMUnavailable

T = TypeVar("T")
MAX_WAIT_S = 5.0


def call_with_retry[T](
    fn: Callable[[], T],
    is_retryable: Callable[[Exception], bool],
    attempts: int = 3,
    base_delay: float = 2.0,
    sleep: Callable[[float], None] = time.sleep,
    give_up: Callable[[Exception], bool] = lambda exc: False,
    retry_after_of: Callable[[Exception], float | None] = lambda exc: None,
    fail_fast: Callable[[Exception], bool] = lambda exc: False,
) -> T:
    """Run fn; on a retryable error wait 2s, 4s, ... and retry. Raise LLMUnavailable at the end.

    give_up(exc) marks a retryable error that will not clear soon (a daily quota): it becomes
    LLMUnavailable at once, so a fallback can answer without waiting through the retries.
    fail_fast(exc) marks an error that a retry of the same model rarely fixes within seconds
    (a timeout, a 5xx outage): it hands over to the next model at once, with no retry.
    Retrying those three times behind a 30 s timeout was most of the eval's 118 s p95.
    """
    for attempt in range(attempts):
        try:
            return fn()
        except Exception as exc:
            if not is_retryable(exc):
                raise
            wait = retry_after_of(exc)
            # A user is waiting: a provider that says "come back in more than a few seconds"
            # hands over to the next model at once (batch jobs wait in PatientLLM instead).
            if (
                attempt == attempts - 1
                or give_up(exc)
                or fail_fast(exc)
                or (wait is not None and wait > MAX_WAIT_S)
            ):
                raise LLMUnavailable(str(exc), retry_after=wait) from exc
            # Wait as long as the provider asked (its reset time), else back off 2 s, 4 s, ...
            sleep(wait if wait is not None else base_delay * 2**attempt)
    raise AssertionError("unreachable")
