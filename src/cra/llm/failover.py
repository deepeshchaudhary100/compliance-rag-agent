"""Ordered model fallback with a per-member circuit breaker."""

import time
from collections.abc import Callable, Sequence

from cra.llm.base import LLMClient, LLMResponse, LLMUnavailable, Message
from cra.logging import get_logger

log = get_logger(__name__)


class FallbackChain:
    """Try each chat client in order; the first that is available answers.

    A member that raises LLMUnavailable (rate limit, daily quota, timeout, outage, retired
    model) is skipped until the provider says it will answer again (its retry delay or quota
    reset, else cooldown_s), then tried again by itself, so an exhausted quota costs one quick
    failure, not a round of retries on every request. With a store, that knowledge is shared
    by every process (app, example build, eval) and survives restarts. Other errors (bad
    key, bug) are raised, not hidden by the next member.

    A run never moves back up the chain: once a run has an answer from member i, later steps
    start at i. Replaying one model's turns to another can be rejected (Gemini 3 expects
    thought signatures on its own earlier function calls), and one run should read as one
    model's work.
    """

    def __init__(
        self,
        members: Sequence[LLMClient],
        cooldown_s: float = 300.0,
        clock: Callable[[], float] = time.monotonic,
        labels: Sequence[str] | None = None,
        store=None,
        now: Callable[[], float] = time.time,
    ):
        if not members:
            raise ValueError("FallbackChain needs at least one member")
        self.members = list(members)
        self.cooldown_s = cooldown_s
        self._clock = clock
        self._now = now  # wall clock, for the shared store
        self.labels = list(labels) if labels else [f"member{i}" for i in range(len(members))]
        self.store = store
        self._down_until = [0.0] * len(self.members)
        self._models: list[set[str]] = [set() for _ in self.members]

    def _start_index(self, messages: list[Message]) -> int:
        used = {m.model for m in messages if m.role == "assistant" and m.model}
        hits = [i for i, models in enumerate(self._models) if models & used]
        return max(hits, default=0)

    def generate(self, messages: list[Message], tools: list[dict]) -> LLMResponse:
        start = self._start_index(messages)
        if self.store is not None:
            # Cooldowns other processes recorded (wall clock) -> this chain's clock.
            try:
                shared = self.store.active()
            except Exception as exc:  # the store is a help, never a reason to fail
                log.warning("cooldown_store_unreadable", error=str(exc)[:200])
                shared = {}
            for i, label in enumerate(self.labels):
                if label in shared:
                    until = self._clock() + max(0.0, shared[label] - self._now())
                    self._down_until[i] = max(self._down_until[i], until)
        last_error: LLMUnavailable | None = None
        order = range(start, len(self.members))
        # If every member is cooling down, still try them rather than fail without a call.
        candidates = [i for i in order if self._clock() >= self._down_until[i]] or list(order)
        for i in candidates:
            try:
                resp = self.members[i].generate(messages, tools)
            except LLMUnavailable as exc:
                last_error = exc
                wait = exc.retry_after if exc.retry_after is not None else self.cooldown_s
                wait = max(1.0, float(wait))
                self._down_until[i] = self._clock() + wait
                log.warning(
                    "llm_failover",
                    member=self.labels[i],
                    error=str(exc)[:300],
                    cooldown_s=round(wait),
                )
                if self.store is not None:
                    try:
                        self.store.set(self.labels[i], self._now() + wait, str(exc)[:200])
                    except Exception as err:
                        log.warning("cooldown_store_unwritable", error=str(err)[:200])
                continue
            if resp.model:
                self._models[i].add(resp.model)
            return resp
        assert last_error is not None
        raise last_error


class FailoverChat(FallbackChain):
    """A two-member chain: primary, then fallback."""

    def __init__(
        self,
        primary: LLMClient,
        fallback: LLMClient,
        cooldown_s: float = 300.0,
        clock: Callable[[], float] = time.monotonic,
    ):
        super().__init__([primary, fallback], cooldown_s=cooldown_s, clock=clock)

    @property
    def primary(self) -> LLMClient:
        return self.members[0]

    @property
    def fallback(self) -> LLMClient:
        return self.members[1]
