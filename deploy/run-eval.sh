#!/usr/bin/env bash
# Real eval on the server against the live index, light enough for the free tiers:
# one retrieval mode (hybrid_rerank, the production path), answers through the
# configured model chain, and Gemma as the judge: its own quota (14.4K requests/day),
# so scoring does not fight the answer models for Groq's per-minute tokens.
# Scored questions go to a checkpoint: a rerun after a crash resumes, and the
# checkpoint is removed once the results are written.
#   sudo bash /opt/cra/run-eval.sh      (post-index.sh starts it in the background)
# Writes data/eval/results.md and data/eval/results.json.
set -euo pipefail
cd /opt/cra
mkdir -p data/eval
chown 10001:10001 data/eval   # the container runs as uid 10001
# One eval at a time: two would share the free quota and write the same results file.
exec 9>/run/cra-eval.lock
flock -n 9 || { echo "an eval is already running; not starting another" >&2; exit 1; }
docker compose run --rm -T app python -m cra.eval.run --modes hybrid_rerank \
  --judge-provider gemini --judge-model gemma-4-31b-it \
  --checkpoint data/eval/checkpoint.jsonl \
  --out data/eval/results.md --json-out data/eval/results.json </dev/null
rm -f data/eval/checkpoint.jsonl
echo "Done: /opt/cra/data/eval/results.md and results.json"
