#!/usr/bin/env bash
# Run the full eval against the live index and models on the server, once per answer model.
#   cd /opt/cra && bash deploy/run-eval.sh       (or fetch it from GitHub; see deploy/README.md)
# Writes data/eval/<name>.md and .json; copy the chosen one into the repo as eval/results.*.
set -euo pipefail
cd /opt/cra
mkdir -p data/eval
run() {
  local name=$1; shift
  docker compose run --rm -T app python -m cra.eval.run "$@" \
    --out "data/eval/$name.md" --json-out "data/eval/$name.json"
}
run gemini --chat-provider gemini
run groq --chat-provider openai_compat
echo "Done: data/eval/gemini.{md,json} and data/eval/groq.{md,json}"
