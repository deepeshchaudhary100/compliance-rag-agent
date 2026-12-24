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


def test_waits_as_long_as_the_provider_asks():
    class Limited(Exception):
        pass

    calls, slept = [], []

    def fn():
        calls.append(1)
        if len(calls) < 2:
            raise Limited()
        return "ok"

    out = call_with_retry(
        fn,
        lambda e: isinstance(e, Limited),
        sleep=slept.append,
        retry_after_of=lambda e: 3.0,
    )
    assert out == "ok"
    assert slept == [3.0]  # the provider's reset time, not the 2 s backoff


def test_a_wait_longer_than_a_few_seconds_hands_over_at_once():
    """A user is waiting: rather than sleep 12 s, let the next model in the chain answer."""

    class Limited(Exception):
        pass

    slept = []

    def fn():
        raise Limited()

    with pytest.raises(LLMUnavailable) as info:
        call_with_retry(fn, lambda e: True, sleep=slept.append, retry_after_of=lambda e: 12.0)
    assert slept == []
    assert info.value.retry_after == 12.0


def test_an_outage_hands_over_at_once_without_retrying():
    """A timeout or 5xx: the next model answers now instead of 3 tries behind a 30 s timeout."""

    class Outage(Exception):
        pass

    calls, slept = [], []

    def fn():
        calls.append(1)
        raise Outage()

    with pytest.raises(LLMUnavailable) as info:
        call_with_retry(
            fn,
            lambda e: True,
            sleep=slept.append,
            fail_fast=lambda e: isinstance(e, Outage),
        )
    assert calls == [1] and slept == []
    assert info.value.retry_after is None  # the chain's own cooldown benches it briefly


def test_rate_limits_still_retry_when_outages_fail_fast():
    class Limited(Exception):
        pass

    calls = []

    def fn():
        calls.append(1)
        if len(calls) < 2:
            raise Limited()
        return "ok"

    out = call_with_retry(
        fn, lambda e: True, sleep=lambda s: None, fail_fast=lambda e: not isinstance(e, Limited)
    )
    assert out == "ok" and len(calls) == 2
