# ADR 0001: Hybrid retrieval (BM25 + dense, RRF, optional rerank)

Status: accepted, 2026-12-11

## Context
Compliance questions often name an exact identifier ("PCI DSS 8.3.6", "SC-7") or use the standard's own wording. Dense embeddings capture meaning but are weak on exact IDs and numbers; keyword search is the reverse.

## Decision
Run BM25 and dense search in parallel (20 candidates each), fuse them with reciprocal rank fusion (k = 60), then optionally rerank the top 20 with a small ONNX cross-encoder (flashrank, `ms-marco-MiniLM-L-12-v2`). Each stage can be switched off with `RETRIEVAL_MODE` (`dense`, `hybrid`, `hybrid_rerank`) so the eval can compare them.

## Alternatives
- Dense only: simplest, but misses exact control IDs.
- A hosted reranker API: better quality, but a second paid dependency and more latency.
- A torch cross-encoder: too heavy for a 1 GB free-tier VM.

## Consequences
Two indexes to keep in sync (both are rebuilt together by `scripts/ingest.py`). The reranker adds about 80 MB to the image. The ablation table in `eval/results.md` shows whether each stage earns its cost.
