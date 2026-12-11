# ADR 0006: Multi-provider chat with failover

Status: accepted, 2026-12-11

## Context
Chat ran only on Gemini's free tier. When its quota was used up the whole app returned 503, and the only way to raise limits was a billing account. Several providers offer free, OpenAI-compatible chat APIs (Groq with no card needed, OpenRouter, Cerebras), but none of them offers embeddings or Google Search grounding.

## Decision
- Chat goes through a provider chosen by configuration: `CHAT_PROVIDER` (`gemini` or `openai_compat`) and `FALLBACK_PROVIDER`.
- One adapter, `OpenAICompatChat`, speaks the Chat Completions API over plain `httpx`. Base URL, key and model are settings, so Groq, OpenRouter, Cerebras and OpenAI need no extra code or SDK.
- `FailoverChat` sends a request to the fallback when the primary raises `LLMUnavailable` (rate limit, timeout, outage), then skips the primary for `FAILOVER_COOLDOWN_S` (300 s). Bad keys and bugs are not failed over, so they stay visible.
- Messages stay provider-neutral. Each provider replays only its own native messages and rebuilds any other provider's turn from text and tool calls, so a conversation can switch provider mid-run. OpenAI-style tool call IDs are generated and matched to tool results in order.
- Embeddings and web search stay on Gemini. If web search fails, the tool returns an error to the model, which answers from the indexed sources; if query embeddings fail, the request returns 503.
- The primary is chosen by the eval: the same golden set runs once per provider with a fixed judge (`--chat-provider`, `--judge-provider`).

## Alternatives
- LiteLLM or a gateway service: broader, but a large dependency for two providers and harder to test offline.
- Separate SDKs per vendor: more code and dependencies for the same Chat Completions format.
- Paid Gemini tier only: raises limits but keeps a single point of failure.

## Consequences
Free tiers may log or use prompts, so only public standard text and the user's question are sent; snapshots are summarised as findings. Open models on Groq can produce malformed tool calls; those responses (HTTP 400 `tool_use_failed`) are retried. Answer quality differs by model, which is why the choice is measured rather than assumed.
