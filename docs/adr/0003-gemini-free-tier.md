# ADR 0003: Gemini API (Google AI Studio free tier) for chat and embeddings

Status: accepted, 2026-12-11; chat provider amended by [ADR 0006](0006-multi-provider-chat.md)

## Context
The project needs a chat model with function calling and an embedding model, at no cost, with no GCP billing account.

## Decision
Use Gemini through Google AI Studio (`google-genai` SDK): `gemini-2.5-flash` for chat (now `gemini-3.8-flash`: Google limits 2.5 models to projects that already used them), `gemini-embedding-001` at 768 dimensions for embeddings. Model names are environment variables. All model access goes through two small interfaces (`LLMClient`, `Embedder`), with fakes for tests and the offline eval.

## Alternatives
- Claude API: stronger tool use, but paid.
- A local open model with Ollama: free, but too large for the VM and weaker.

## Consequences
Free-tier rate limits apply: calls retry with backoff (2 s, 4 s) and the API returns a clear 503 when the model is still rate-limited. The public demo is behind basic auth and a per-IP rate limit so the key is not drained. Only public documents are sent to the model.
