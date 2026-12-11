"""Primary/fallback chat with a simple circuit breaker."""

import time
from collections.abc import Callable

from cra.llm.base import LLMClient, LLMResponse, LLMUnavailable, Message
from cra.logging import get_logger

log = get_logger(__name__)


class FailoverChat:
    """Send chat to the primary; when it is unavailable, use the fallback.

    After a primary failure the primary is skipped for cooldown_s seconds, so a daily quota
    being exhausted does not cost a round of retries on every request. Only LLMUnavailable
    (rate limits, timeouts, outages) triggers failover: bad keys and bugs still surface.

    A run that has moved to the fallback finishes there: replaying the fallback's turns to
    the primary can be rejected (Gemini 3 expects thought signatures on earlier calls).
    """

    def __init__(
        self,
        primary: LLMClient,
        fallback: LLMClient,
        cooldown_s: float = 300.0,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.primary = primary
        self.fallback = fallback
        self.cooldown_s = cooldown_s
        self._clock = clock
        self._primary_down_until = 0.0
        self._fallback_models: set[str] = set()

    def _run_on_fallback(self, messages: list[Message]) -> bool:
        return any(m.role == "assistant" and m.model in self._fallback_models for m in messages)

    def generate(self, messages: list[Message], tools: list[dict]) -> LLMResponse:
        if self._run_on_fallback(messages):
            return self._from_fallback(messages, tools)
        if self._clock() >= self._primary_down_until:
            try:
                return self.primary.generate(messages, tools)
            except LLMUnavailable as exc:
                self._primary_down_until = self._clock() + self.cooldown_s
                log.warning("llm_failover", error=str(exc), cooldown_s=self.cooldown_s)
        return self._from_fallback(messages, tools)

    def _from_fallback(self, messages: list[Message], tools: list[dict]) -> LLMResponse:
        resp = self.fallback.generate(messages, tools)
        if resp.model:
            self._fallback_models.add(resp.model)
        return resp
