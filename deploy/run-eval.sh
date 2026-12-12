#!/usr/bin/env bash
# Real eval on the server against the live index, light enough for the free tiers:
# one retrieval mode (hybrid_rerank, the production path), answers through the
# configured model chain, and Gemma as the judge: its own quota (14.4K requests/day),
# so scoring does not fight the answer models for Groq's per-minute tokens.
# Scored questions go to a checkpoint: a rerun after a crash resumes, and the
# checkpoint is removed once the results are written.
#
# cra-eval.timer runs `run-eval.sh --if-due` every day just after the Gemini quota reset.
# An eval is due when there are no results, the last ones fell back to BM25 (embedding
# quota), they are older than 7 days, or data/eval/run-requested exists. Otherwise it
# does nothing, so the daily quota stays for users.
#   sudo bash /opt/cra/run-eval.sh            run now
#   sudo touch /opt/cra/data/eval/run-requested   ask for one at the next reset
# Writes data/eval/results.md and data/eval/results.json.
set -euo pipefail
EVAL_DIR=/opt/cra/data/eval

# Exit 0 when an eval is due for the results in $1, else print why not and exit 1.
check_due() {
  local dir=$1
  [[ -f $dir/run-requested ]] && { echo "due: requested"; return 0; }
  [[ -f $dir/results.json ]] || { echo "due: no results yet"; return 0; }
  python3 - "$dir/results.json" <<'PY'
import json, os, sys, time
path = sys.argv[1]
data = json.load(open(path))
if data.get("dense_fallbacks"):
    print(f"due: last results fell back to BM25 {data['dense_fallbacks']} times")
    sys.exit(0)
age_days = (time.time() - os.path.getmtime(path)) / 86400
if age_days > 7:
    print(f"due: results are {age_days:.0f} days old")
    sys.exit(0)
print(f"not due: valid results from {age_days:.1f} days ago")
sys.exit(1)
PY
}

# Remove eval containers left behind by a killed run (they keep spending quota).
cleanup() {
  local id
  for id in $(docker ps -aq --filter name=cra-app-run); do
    if docker inspect -f '{{join .Config.Cmd " "}}' "$id" | grep -q 'cra.eval.run'; then
      docker rm -f "$id" >/dev/null && echo "removed stale eval container $id"
    fi
  done
}

case ${1:-} in
  --check-due) check_due "$2"; exit ;;
  --cleanup) cleanup; exit 0 ;;
  --if-due) check_due "$EVAL_DIR" || exit 0 ;;
esac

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
rm -f data/eval/checkpoint.jsonl data/eval/run-requested
echo "Done: /opt/cra/data/eval/results.md and results.json"
