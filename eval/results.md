# Eval results

Run: 2026-12-14 09:04 UTC. Answers: gemini-4-hydrogen, gemini-3.8-flash, gemini-3.6-flash, gemini-3-flash-preview, openai/gpt-oss-120b, qwen/qwen3.8-27b, gemini-3.5-flash-lite, gemini-3.1-flash-lite, openai/gpt-oss-20b, gemma-4-31b-it, judge: gemini-3.1-flash-lite,gemini-3.5-flash-lite,gemma-4-31b-it. 37 answerable + 3 unanswerable questions, k=5.

## Retrieval (ablation)

| | recall@5 | MRR | p50 | p95 |
|---|---|---|---|---|
| hybrid_rerank | 84% | 0.68 | 1587 ms | 5500 ms |

## Answers

| | answered | faithfulness | citation accuracy | refuses unanswerable | agent p50 | agent p95 | judge skipped |
|---|---|---|---|---|---|---|---|
| hybrid_rerank | 100% | 97% | 79% | 100% | 4115 ms | 15484 ms | 0 |

## Audit and prompt injection

| | detection precision | detection recall | injection cases passed |
|---|---|---|---|
| demo snapshot | 1.00 | 1.00 | 4/4 |
