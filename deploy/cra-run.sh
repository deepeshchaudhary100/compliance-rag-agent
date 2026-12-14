#!/usr/bin/env bash
# Fixed checks and actions for OCI Run Command (the Oracle Cloud Agent runs commands as
# the "ocarun" user; /etc/sudoers.d/cra-run lets it run exactly these as root). No
# argument but the subcommand name is accepted, so nothing free-form reaches root.
#   sudo /usr/local/bin/cra-run status | logs | app-logs | start-eval | start-reindex
set -uo pipefail
APP_DIR=/opt/cra
case ${1:-} in
  status)
    for u in cra-eval.service cra-eval.timer cra-reindex.path cra-update.timer cra-a1-retry.timer; do
      printf '%-22s %s\n' "$u" "$(systemctl is-active "$u" 2>/dev/null)"
    done
    docker ps --format '{{.Names}} {{.Status}}'
    curl -fsS --max-time 5 http://127.0.0.1:8000/healthz 2>/dev/null || echo "healthz: no answer"
    echo
    ls -la "$APP_DIR/data/eval" "$APP_DIR/data/index" 2>/dev/null | grep -v embed_cache
    head -c 2000 "$APP_DIR/data/eval/results.md" 2>/dev/null ;;
  logs)
    journalctl -u cra-eval -n 200 --no-pager ;;
  app-logs)
    docker logs --tail 200 cra-app-1 2>&1 ;;
  start-eval)
    mkdir -p "$APP_DIR/data/eval"
    touch "$APP_DIR/data/eval/run-requested"
    systemctl start --no-block cra-eval && echo "eval requested" ;;
  start-reindex)
    systemctl start --no-block cra-eval && echo "reindex/eval run started (does work only when due)" ;;
  *)
    echo "usage: cra-run status|logs|app-logs|start-eval|start-reindex" >&2
    exit 2 ;;
esac
