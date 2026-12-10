import pytest

from cra.llm.base import LLMUnavailable
from cra.llm.retry import call_with_retry


class Busy(Exception):
    pass


def test_retries_then_succeeds():
    calls = []

    def fn():
        calls.append(1)
        if len(calls) < 3:
            raise Busy()
        return "ok"

    assert call_with_retry(fn, lambda e: isinstance(e, Busy), sleep=lambda s: None) == "ok"
    assert len(calls) == 3


def test_gives_up_with_llm_unavailable():
    def fn():
        raise Busy()

    with pytest.raises(LLMUnavailable):
        call_with_retry(fn, lambda e: isinstance(e, Busy), attempts=3, sleep=lambda s: None)


def test_non_retryable_propagates():
    def fn():
        raise ValueError("bad request")

    with pytest.raises(ValueError):
        call_with_retry(fn, lambda e: isinstance(e, Busy), sleep=lambda s: None)
