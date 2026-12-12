#!/usr/bin/env bash
# One-time steps once the index is complete ("index_ready": true):
#   1. stop scheduled re-ingests (a rebuild would take the index offline again)
#   2. build the example answers shown on the home page
#   3. start the real eval in the background (results in data/eval/)
#   curl -fsSL https://raw.githubusercontent.com/deepeshchaudhary100/compliance-rag-agent/main/deploy/post-index.sh | sudo bash
set -euo pipefail
REPO_RAW=https://raw.githubusercontent.com/deepeshchaudhary100/compliance-rag-agent/main
cd /opt/cra

# The app may be restarting after a deploy: wait up to 3 minutes for it.
domain=$(sed -n 's/^DOMAIN=//p' .env | tail -1)
for i in $(seq 1 18); do
  if curl -fsS --max-time 10 --resolve "$domain:443:127.0.0.1" "https://$domain/healthz" \
      | grep -q '"index_ready":true'; then
    break
  fi
  if [[ $i == 18 ]]; then
    echo "Index is not ready (or the app is down); run this again when /healthz shows index_ready: true." >&2
    exit 1
  fi
  echo "waiting for the app ($i/18)..."; sleep 10
done

# 1. Scheduled ingests: systemd timers (including transient run-*.timer from systemd-run)
#    and cron lines that run scripts/ingest.py.
for t in $(systemctl list-timers --all --no-legend 2>/dev/null | grep -oE '[^ ]+\.timer' | sort -u); do
  svc=$(systemctl show -p Unit --value "$t" 2>/dev/null)
  if [[ $t == *ingest* || $svc == *ingest* ]] || \
     systemctl cat "$svc" 2>/dev/null | grep -q 'ingest.py'; then
    systemctl disable --now "$t" >/dev/null 2>&1 || systemctl stop "$t" || true
    echo "stopped scheduled ingest: $t"
  fi
done
for u in root opc; do
  if crontab -u "$u" -l 2>/dev/null | grep -q 'ingest.py'; then
    crontab -u "$u" -l | grep -v 'ingest.py' | crontab -u "$u" -
    echo "removed ingest from $u's crontab"
  fi
done

# 2. Example answers for the home page.
docker compose run --rm -T app python scripts/build_examples.py </dev/null
echo "built example answers"

# 3. Eval in the background (it takes a while on the free tiers).
curl -fsSLo /opt/cra/run-eval.sh "$REPO_RAW/deploy/run-eval.sh"
mkdir -p data/eval && chown 10001:10001 data/eval
nohup bash /opt/cra/run-eval.sh > /opt/cra/data/eval/run.log 2>&1 < /dev/null &
echo "eval started in the background: tail -f /opt/cra/data/eval/run.log"
