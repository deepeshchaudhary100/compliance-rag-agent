# 0011: Answer cache and a usage ledger

## Context

The free model tiers have small daily quotas, and many visitors ask the same few
questions. Running the agent again for an identical question wastes quota and time. The
owner also needs to see how many model calls and tokens each model used, and what that
would cost on a paid tier, without guessing prices.

## Decision

- **Cache** (`data/ops.db`): the key is SHA-256 of the index version, the answer mode and
  the normalised question (case, spacing and trailing punctuation ignored). Only questions
  with no snapshot and no user documents are cached, so nothing personal is ever reused
  for someone else. Entries live 7 days (`CACHE_TTL_HOURS`); the index version is the
  build time of `chunks.jsonl`, so a rebuild starts fresh. "I don't know" answers are not
  cached. A cache hit is marked `cached: true`, is served even when the daily limit is
  used up, and does not count against it.
- **Ledger**: every agent trace adds calls and input/output tokens per model per day, and
  every chat request records its outcome (answered, cached, quota, llm_unavailable).
  `/admin/usage` shows 14 days; `/metrics` exposes all-time counters in the Prometheus
  text format. Both need the owner's login.
- **Costs** appear only for models with a price in `MODEL_PRICES`. The free tiers cost
  nothing, and a made-up price would be worse than no number.

## Consequences

- Repeated questions are instant and free; the hit rate is visible on `/metrics`.
- The cache trades freshness for quota: an answer can be up to a week old, but never older
  than the index it came from.
