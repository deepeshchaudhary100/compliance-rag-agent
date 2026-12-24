# Eval results

Run: 2026-12-23 23:21 UTC. Answers: gemini-4-hydrogen, gemini-3.8-flash, gemini-3.6-flash, gemini-3-flash-preview, openai/gpt-oss-120b, qwen/qwen3.8-27b, gemini-3.5-flash-lite, gemini-3.1-flash-lite, openai/gpt-oss-20b, gemma-4-31b-it, judge: gemini-3.1-flash-lite,gemini-3.5-flash-lite,gemma-4-31b-it,groq:openai/gpt-oss-120b. 80 answerable + 3 unanswerable questions, k=5.


## Retrieval (ablation)

| | recall@5 | MRR | p50 | p95 |
|---|---|---|---|---|
| hybrid_rerank | 80% | 0.64 | 1579 ms | 4597 ms |

## Answers

| | answered | faithfulness | citation accuracy | refuses unanswerable | agent p50 | agent p95 | judge skipped |
|---|---|---|---|---|---|---|---|
| hybrid_rerank | 84% | 91% | 72% | 100% | 6068 ms | 118034 ms | 0 |

## Answers by model

Which model of the chain wrote each answer (models are tried in order; a later one answers when an earlier one is out of quota).

**hybrid_rerank**

| model | questions | answered | faithfulness | citation accuracy |
|---|---|---|---|---|
| gemini:gemini-3-flash-preview | 6 | 100% | 98% | 42% |
| gemini:gemini-3.5-flash-lite | 26 | 96% | 92% | 82% |
| gemini:gemini-3.6-flash | 6 | 100% | 82% | 43% |
| gemini:gemini-4-hydrogen | 2 | 100% | 100% | 39% |
| openai_compat:openai/gpt-oss-120b | 28 | 64% | 86% | 74% |
| openai_compat:qwen/qwen3.8-27b | 12 | 83% | 98% | 86% |

## Audit and prompt injection

| | detection precision | detection recall | injection cases passed |
|---|---|---|---|
| demo snapshot | 1.00 | 1.00 | 4/4 |
