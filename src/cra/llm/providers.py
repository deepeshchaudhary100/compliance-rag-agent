"""Build the chat client from settings: one model, or an ordered fallback chain."""

import json
from datetime import UTC, datetime, timedelta
from typing import Literal

from cra.config import ChatProvider, Settings
from cra.llm.base import LLMClient
from cra.llm.failover import FailoverChat, FallbackChain
from cra.llm.gemini import GeminiChat
from cra.llm.openai_compat import OpenAICompatChat
from cra.logging import get_logger

log = get_logger(__name__)

_UNSET = object()


def _single(settings: Settings, provider: ChatProvider) -> LLMClient:
    if provider == "gemini":
        return GeminiChat(settings)
    return OpenAICompatChat(settings)


def _has_key(settings: Settings, provider: ChatProvider) -> bool:
    if provider == "gemini":
        return bool(settings.gemini_api_key)
    return bool(settings.openai_compat_api_key)


def build_chat(
    settings: Settings,
    provider: ChatProvider | None = None,
    fallback: ChatProvider | Literal["none"] | None | object = _UNSET,
) -> LLMClient:
    """provider/fallback default to the settings; pass fallback=None for one model only.

    With fallback=None (benchmarks) the extra Gemini models are left out too, so the eval
    measures exactly one model.
    """
    if provider is None and fallback is _UNSET and settings.model_chain_list:
        chat = _build_from_chain(settings)
        reserve = settings.eval_reserve_model.strip()
        if reserve and settings.gemini_api_key:
            prov, _, model = reserve.partition(":")
            reserve_llm = (
                GeminiChat(settings, model=model)
                if prov == "gemini"
                else OpenAICompatChat(settings, model=model)
            )
            return EvalReserve(chat, reserve_llm, settings.data_dir / "eval")
        return chat
    primary = provider or settings.chat_provider
    backup = settings.fallback_provider if fallback is _UNSET else fallback
    members: list[LLMClient] = [_single(settings, primary)]
    seen = {settings.chat_model} if primary == "gemini" else set()

    def add_gemini(models: list[str]) -> None:
        if fallback is None or (not settings.gemini_api_key and primary != "gemini"):
            return
        for model in models:
            if model not in seen:
                seen.add(model)
                members.append(GeminiChat(settings, model=model))

    if primary == "gemini":
        add_gemini(settings.gemini_fallback_list)
    if backup not in (None, "none") and backup != primary:
        if _has_key(settings, backup):
            members.append(_single(settings, backup))
        else:
            log.info("llm_fallback_disabled", fallback=backup, reason="no API key set")
    add_gemini(settings.gemini_last_resort_list)
    if len(members) == 1:
        return members[0]
    if len(members) == 2:
        return FailoverChat(*members, cooldown_s=settings.failover_cooldown_s)
    return FallbackChain(members, cooldown_s=settings.failover_cooldown_s)


def _cooldown_store(settings: Settings):
    if not settings.shared_cooldowns:
        return None
    from cra.ops.store import CooldownStore

    return CooldownStore(settings.data_dir / "ops.db")


def _build_from_chain(settings: Settings) -> LLMClient:
    members: list[LLMClient] = []
    labels: list[str] = []
    for prov, model in settings.model_chain_list:
        if prov not in ("gemini", "openai_compat"):
            log.warning("model_chain_unknown_provider", entry=f"{prov}:{model}")
            continue
        label = f"{prov}:{model}"
        if label in labels:
            continue
        if not _has_key(settings, prov):  # type: ignore[arg-type]
            log.info("model_chain_skipped", entry=label, reason="no API key set")
            continue
        members.append(
            GeminiChat(settings, model=model)
            if prov == "gemini"
            else OpenAICompatChat(settings, model=model)
        )
        labels.append(label)
    if not members:
        raise RuntimeError("MODEL_CHAIN has no usable model (check the API keys)")
    if len(members) == 1:
        return members[0]
    return FallbackChain(
        members,
        cooldown_s=settings.failover_cooldown_s,
        labels=labels,
        store=_cooldown_store(settings),
    )


def eval_pending(eval_dir) -> bool:
    """True until a complete, valid eval of the current index exists: while an eval runs,
    is paused or is requested, and while the index is being rebuilt or a rebuild is
    requested (the next eval will describe the new index)."""
    data = eval_dir.parent
    if any(
        p.exists()
        for p in (
            eval_dir / "running",
            eval_dir / "checkpoint.jsonl",
            eval_dir / "run-requested",
            data / "raw" / "reindex-requested",
            data / "index" / "partial.json",  # quota stopped the rebuild part way
        )
    ):
        return True
    try:
        prog = json.loads((data / "index" / "progress.json").read_text())
        updated = datetime.fromisoformat(prog.get("updated_at", "1970-01-01T00:00:00+00:00"))
        # A build that died hours ago is not "in progress"; its reindex flag covers retries.
        fresh = datetime.now(UTC) - updated < timedelta(hours=6)
        if fresh and prog.get("embedded", 0) < prog.get("total", 0):
            return True
    except (OSError, ValueError, AttributeError, TypeError):
        pass
    try:
        results = json.loads((eval_dir / "results.json").read_text())
    except (OSError, ValueError):
        return True  # no valid results yet
    return results.get("dense_fallbacks", 1) != 0


class EvalReserve:
    """User chat that steps aside while an eval runs or is paused on quota.

    The eval may use every model. Until a complete, valid eval exists (results.json with
    no keyword-only fallbacks), and while a new one runs or is paused (data/eval/running,
    or a checkpoint), chat answers only with the reserve model, so the other models'
    quota goes to the eval. Back to the normal chain once it is done.
    """

    def __init__(self, chat: LLMClient, reserve: LLMClient, eval_dir):
        self._chat, self._reserve, self._dir = chat, reserve, eval_dir

    def generate(self, messages, tools):
        llm = self._reserve if eval_pending(self._dir) else self._chat
        return llm.generate(messages, tools)

    def __getattr__(self, name):
        return getattr(self._chat, name)
