#!/usr/bin/env bash
# Real eval on the server against the live index, light enough for the free tiers:
# one retrieval mode (hybrid_rerank, the production path), answers through the
# configured model chain, and Gemma as the judge: its own quota (14.4K requests/day),
# so scoring does not fight the answer models for Groq's per-minute tokens; flash-lite
# judges while Gemma times out.
# Scored questions go to a checkpoint: a rerun after a crash resumes, and the
# checkpoint is removed once the results are written.
#
# cra-eval.timer runs `run-eval.sh --examples-if-due` then `run-eval.sh --if-due` every
# hour. The eval uses every model (BATCH_MODEL_CHAIN, strong Gemini first); if all are out
# of quota it pauses and the next hour resumes from the checkpoint (examples first: they need the top model).
# An eval is due when there are no results, the last ones fell back to BM25 (embedding
# quota), they are older than 7 days, or data/eval/run-requested exists. Otherwise it
# does nothing, so the daily quota stays for users.
#   sudo bash /opt/cra/run-eval.sh            run now
#   sudo touch /opt/cra/data/eval/run-requested   ask for one at the next reset
# Writes data/eval/results.md and data/eval/results.json.
set -euo pipefail
EVAL_DIR=/opt/cra/data/eval

# The app container runs as uid 10001: a data folder this script (root) creates first
# must be handed to it, or the container's writes fail with "Permission denied" (the
# weekly report created data/discovery as root, and discovery failed from then on).
app_owned() {
  mkdir -p "$@"
  chown -R 10001:10001 "$@" 2>/dev/null || echo "could not hand $* to uid 10001" >&2
}

# Exit 0 when an eval is due for the results in $1, else print why not and exit 1.
check_due() {
  local dir=$1
  [[ -f $dir/../index/partial.json ]] && { echo "not due: index only partly built"; return 1; }
  [[ -f $dir/run-requested ]] && { echo "due: requested"; return 0; }
  [[ -f $dir/results.json ]] || { echo "due: no results yet"; return 0; }
  python3 - "$dir/results.json" <<'PY'
import json, os, sys, time
path = sys.argv[1]
data = json.load(open(path))
if "dense_fallbacks" not in data:
    print("due: results predate fallback tracking, cannot prove a full search")
    sys.exit(0)
if data.get("metric_version", 1) < 2:
    print("due: metric changed: the faithfulness judge now sees whole chunks")
    sys.exit(0)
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

# Exit 0 when the public example answers ($1/examples.json) should be rebuilt (at most
# once a day): missing, fewer than 5, one without citations, one written by a model outside the first four
# (strong) models of MODEL_CHAIN in compose file $2, or older than 30 days.
check_examples_due() {
  python3 - "$1/examples.json" "$2" <<'PY'
import json, os, re, sys, time
path, compose = sys.argv[1], sys.argv[2]
if not os.path.exists(path):
    print("examples due: none yet"); sys.exit(0)
chain = re.search(r"\$\{BATCH_MODEL_CHAIN:-([^}]+)\}", open(compose).read()).group(1).split(",")
top = {e.replace("groq:", "openai_compat:", 1) for e in chain[:4]}
age_h = (time.time() - os.path.getmtime(path)) / 3600
if age_h < 20:
    # The timer checks hourly: rebuild at most once per daily quota, never every hour.
    print(f"examples not due: built today ({age_h:.1f} h ago)"); sys.exit(1)
ex = json.load(open(path))
if len(ex) < 5:
    print(f"examples due: only {len(ex)}"); sys.exit(0)
if any(not e.get("citations") for e in ex):
    print("examples due: one has no citations"); sys.exit(0)
weak = sorted({e.get("model") or "?" for e in ex} - top)
if weak:
    print(f"examples due: written by {', '.join(weak)}"); sys.exit(0)
if (time.time() - os.path.getmtime(path)) / 86400 > 30:
    print("examples due: older than 30 days"); sys.exit(0)
print("examples not due"); sys.exit(1)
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
  --check-examples-due) check_examples_due "$2" "$3"; exit ;;
  --reindex-if-requested)
    # Rebuild the index when its inputs changed: a source URL in sources.yaml, a PDF the
    # owner uploaded on /admin/usage, or data/raw/reindex-requested. Cached embeddings are
    # reused, so only new chunks are embedded. A rebuilt index invalidates the last eval.
    cd /opt/cra
    exec 9>/run/cra-eval.lock
    flock -n 9 || { echo "an eval is running; reindex next time" >&2; exit 0; }
    set +e
    docker compose run --rm -T app python scripts/reindex.py </dev/null
    rc=$?
    set -e
    case $rc in
      0) rm -f data/eval/checkpoint.jsonl; touch data/eval/run-requested ;;
      3) ;;
      4) echo "index partly rebuilt (embedding quota); the rest next hour" ;;
      *) exit "$rc" ;;
    esac
    exit 0 ;;
  --examples-if-due)
    check_examples_due /opt/cra/data /opt/cra/docker-compose.yml || exit 0
    cd /opt/cra
    exec 9>/run/cra-eval.lock
    flock -n 9 || { echo "an eval is running; examples next time" >&2; exit 0; }
    # A failure here must not stop the eval that runs after it.
    docker compose run --rm -T app python scripts/build_examples.py </dev/null || true
    exit 0 ;;
  --crosswalk-if-due)
    # NIST's CSF 2.0 and ISO 27001 mappings for SP 800-53: fetched when missing, then
    # weekly. A failed or odd download keeps the previous file and never stops the eval.
    cd /opt/cra
    if [[ -n $(find data/crosswalk.json -mtime -7 2>/dev/null) ]]; then
      echo "crosswalk not due: refreshed this week"; exit 0
    fi
    if [[ -n $(find data/crosswalk.failed -mmin -1440 2>/dev/null) ]]; then
      echo "crosswalk failed in the last day; retrying tomorrow"; exit 0
    fi
    exec 9>/run/cra-eval.lock
    flock -n 9 || { echo "an eval is running; crosswalk next time" >&2; exit 0; }
    if docker compose run --rm -T app python scripts/crosswalk.py </dev/null; then
      rm -f data/crosswalk.failed
    else
      touch data/crosswalk.failed
    fi
    exit 0 ;;
  --discover)
    # Weekly: new and changed documents from publishers.yaml. Shares the eval lock, so it
    # never writes raw files while a reindex reads them (waits up to an hour).
    cd /opt/cra
    exec 9>/run/cra-eval.lock
    flock -w 3600 9 || { echo "eval/reindex busy for an hour; discovery next week" >&2; exit 0; }
    app_owned data/discovery
    docker compose run --rm -T app python scripts/discover.py </dev/null
    exit 0 ;;
  --selftest)
    # Checked daily, run when the index changed since the last self-test (new or updated
    # documents) or the last one is a week old: an unchanged index would only be re-asked
    # the same kind of questions. Questions from the index itself; retrieval settings
    # adopted only when the golden set does not get worse. Retrieval only.
    cd /opt/cra
    last=data/selftest/report.json
    if [[ -f $last && -z $(find data/index -maxdepth 2 -newer "$last" -print -quit 2>/dev/null) &&
      -n $(find "$last" -mtime -7 2>/dev/null) ]]; then
      echo "self-test not due: index unchanged since the last run ($(date -r "$last" -u +%F))"
      exit 0
    fi
    exec 9>/run/cra-eval.lock
    flock -w 3600 9 || { echo "eval/reindex busy for an hour; self-test next week" >&2; exit 0; }
    app_owned data/selftest
    docker compose run --rm -T app python scripts/selftest.py </dev/null
    exit 0 ;;
  --report)
    # The learning report email goes out at most once a week, however often this runs.
    cd /opt/cra
    sent=data/discovery/report-sent
    if [[ -n $(find "$sent" -mtime -6 2>/dev/null) ]]; then
      echo "report not due: sent $(date -r "$sent" -u +%F)"; exit 0
    fi
    if docker compose run --rm -T app python scripts/weekly_report.py </dev/null; then
      app_owned data/discovery && touch "$sent" && app_owned data/discovery
    fi
    exit 0 ;;
  --cleanup) cleanup; exit 0 ;;
  --if-due)
    reason=$(check_due "$EVAL_DIR") || { echo "$reason"; exit 0; }
    echo "$reason" ;;
esac

cd /opt/cra
mkdir -p data/eval
chown 10001:10001 data/eval   # the container runs as uid 10001
# One eval at a time: two would share the free quota and write the same results file.
exec 9>/run/cra-eval.lock
flock -n 9 || { echo "an eval is already running; not starting another" >&2; exit 1; }
# While this flag exists user chat answers with the reserve model only (EVAL_RESERVE_MODEL),
# leaving every other model's quota to the eval. A paused eval's checkpoint does the same.
touch data/eval/running
trap 'rm -f /opt/cra/data/eval/running' EXIT
set +e
# Only the metric changed (same index, same answers): judge the saved answers again
# instead of asking every answer model again (minutes, not an hour of quota).
rejudge=()
if [[ ${reason:-} == "due: metric changed"* && -s data/eval/answers.jsonl ]]; then
  echo "re-judging the saved answers"
  cp data/eval/answers.jsonl data/eval/answers-prev.jsonl
  rejudge=(--rejudge data/eval/answers-prev.jsonl)
fi
docker compose run --rm -T app python -m cra.eval.run --modes hybrid_rerank \
  --judge-provider gemini --judge-model gemini-3.1-flash-lite,gemini-3.5-flash-lite,gemma-4-31b-it,groq:openai/gpt-oss-120b \
  --checkpoint data/eval/checkpoint.jsonl --answers-out data/eval/answers.jsonl "${rejudge[@]}" \
  --out data/eval/results.md --json-out data/eval/results.json </dev/null
rc=$?
set -e
case $rc in
  0) ;;
  75) echo "eval paused: the strong Gemini models are out of quota; the next hourly run resumes from the checkpoint"; exit 0 ;;
  *) exit "$rc" ;;
esac
rm -f data/eval/checkpoint.jsonl data/eval/run-requested
echo "Done: /opt/cra/data/eval/results.md and results.json"
