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

## Update 2026-12-11: ordered chain
`FailoverChat` became `FallbackChain`, an ordered list with a cooldown per member: `CHAT_MODEL`, then each model in `GEMINI_FALLBACK_MODELS`, then `FALLBACK_PROVIDER`. Each Gemini model has its own free-tier limits, so a chain such as `gemini-4-hydrogen` → `gemini-3.8-flash` → Groq keeps answering when one model's quota is used up. A lower member answers only while every member above it is unavailable, so quality drops only when the alternative would be an error, and every answer's trace names the model that gave it. A daily-quota 429 skips the retry waits, and a 404 (retired model) counts as unavailable so the chain moves on. `GEMINI_LAST_RESORT_MODELS` come after the fallback provider, for when everything else is exhausted: lighter models (`gemini-3.5-flash-lite`) and Gemma. Gemma takes neither tools nor a system instruction on the Gemini API, so it gets the conversation as plain text and answers from general knowledge; in open mode such answers carry the "General answer" label. One API key per provider: the chain spreads load across models, not keys.

## Update (December 2026): ordered chain with provider-timed cooldowns

- `MODEL_CHAIN` lists the models best first (`gemini:` / `groq:` entries); it lives in
  `docker-compose.yml`, so the order changes with a pull request, not on the VM.
- A model that fails sits out until its provider says it is back: Gemini's `RetryInfo`
  delay or the daily reset at midnight US Pacific, Groq's `retry-after` /
  `x-ratelimit-reset-*` headers, six hours for a retired model (404); five minutes when the
  provider gives no time. Waits over 30 seconds skip the retries and hand over at once.
- Cooldowns are kept in `data/ops.db`, so the app, the example build and the eval share
  them and a restart does not forget them. `/admin/usage` shows each model's status.
- Groq retired `llama-3.3-70b-versatile` (404 since 2026-08-16); the chain now uses
  `openai/gpt-oss-120b`, `qwen/qwen3.8-27b` and `openai/gpt-oss-20b`.
