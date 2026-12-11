"""Build the chat client from settings: one provider, or a primary with a fallback."""

from typing import Literal

from cra.config import ChatProvider, Settings
from cra.llm.base import LLMClient
from cra.llm.failover import FailoverChat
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
    chat = _single(settings, primary)
    if backup in (None, "none") or backup == primary:
        return chat
    if not _has_key(settings, backup):
        log.info("llm_fallback_disabled", fallback=backup, reason="no API key set")
        return chat
    return FailoverChat(chat, _single(settings, backup), cooldown_s=settings.failover_cooldown_s)
