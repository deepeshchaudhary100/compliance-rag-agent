"""Build the chat client from settings: one model, or an ordered fallback chain."""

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
    """provider/fallback default to the settings; pass fallback=None for no fallback."""
    primary = provider or settings.chat_provider
    backup = settings.fallback_provider if fallback is _UNSET else fallback
    members: list[LLMClient] = [_single(settings, primary)]
    if primary == "gemini":
        seen = {settings.chat_model}
        for model in settings.gemini_fallback_list:
            if model not in seen:
                seen.add(model)
                members.append(GeminiChat(settings, model=model))
    if backup not in (None, "none") and backup != primary:
        if _has_key(settings, backup):
            members.append(_single(settings, backup))
        else:
            log.info("llm_fallback_disabled", fallback=backup, reason="no API key set")
    if len(members) == 1:
        return members[0]
    if len(members) == 2:
        return FailoverChat(*members, cooldown_s=settings.failover_cooldown_s)
    return FallbackChain(members, cooldown_s=settings.failover_cooldown_s)
