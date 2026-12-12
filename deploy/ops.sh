#!/usr/bin/env bash
# Day-2 operations on the VM, all with the VM's own identity (instance principal, no keys).
#
#   cra-ops health            post health_up=1/0 to OCI Monitoring (namespace cra_app)
#   cra-ops backup            consistent copies of the SQLite databases and the embedding
#                             cache -> one .tar.gz in Object Storage (daily/<UTC time>.tar.gz)
#   cra-ops list-backups      object names in the backup bucket
#   cra-ops restore <object>  download one backup and put its files back in data/
#                             (stop the app first: docker compose stop app)
#
# Configuration: COMPARTMENT_ID from /opt/cra/vault.env (written by vault-setup.sh);
# optional BACKUP_BUCKET (default cra-backups) and OCI_REGION (default ap-hyderabad-1).
# Without vault.env every command is a no-op. The bucket, alarm and IAM policy that these
# commands need are in infra/oci (Terraform).
set -euo pipefail

APP_DIR=${APP_DIR:-/opt/cra}
CONF=${CONF:-$APP_DIR/vault.env}
DATA=$APP_DIR/data
WORK_DIR=${WORK_DIR:-/var/tmp/cra-ops}
OCI=${OCI:-oci}
CURL=${CURL:-curl}
DBS="app.db docs.db ops.db"
EXTRAS="index/embed_cache.jsonl examples.json"

STAGE=""
cleanup() { [[ -n $STAGE ]] && rm -rf "$STAGE" "$STAGE.tar.gz"; return 0; }
trap cleanup EXIT
log() { echo "cra-ops: $*" >&2; }
oci_() { "$OCI" --auth instance_principal "$@"; }

if [[ ! -f $CONF ]]; then
  log "no $CONF: OCI not configured, nothing to do"
  exit 0
fi
# shellcheck source=/dev/null
source "$CONF"
: "${COMPARTMENT_ID:?COMPARTMENT_ID missing in $CONF}"
BUCKET=${BACKUP_BUCKET:-cra-backups}
REGION=${OCI_REGION:-ap-hyderabad-1}

namespace() { oci_ os ns get --query data --raw-output | tr -d '"'; }

health() {
  local domain="" url value=0
  if [[ -f $APP_DIR/.env ]]; then
    domain=$(sed -n 's/^DOMAIN=//p' "$APP_DIR/.env" | tail -1 | tr -d '"'"'"' ')
  fi
  if [[ -n $domain ]]; then
    # Through Caddy and TLS on this machine, without depending on outside DNS.
    url=(--resolve "$domain:443:127.0.0.1" "https://$domain/healthz")
  else
    url=("http://127.0.0.1/healthz")
  fi
  if "$CURL" -fsS --max-time 10 "${url[@]}" 2>/dev/null | grep -q '"status":"ok"'; then
    value=1
  fi
  mkdir -p "$WORK_DIR"
  local f
  f=$(mktemp "$WORK_DIR/metric.XXXXXX.json")
  cat > "$f" <<EOF
[{"namespace": "cra_app", "compartmentId": "$COMPARTMENT_ID", "name": "health_up",
  "dimensions": {"host": "$(hostname -s)"},
  "datapoints": [{"timestamp": "$(date -u +%Y-%m-%dT%H:%M:%SZ)", "value": $value}]}]
EOF
  oci_ monitoring metric-data post --metric-data "file://$f" \
    --endpoint "https://telemetry-ingestion.$REGION.oraclecloud.com" > /dev/null
  rm -f "$f"
  log "health_up=$value"
}

backup() {
  local stage name archive db
  mkdir -p "$WORK_DIR"
  STAGE=$(mktemp -d "$WORK_DIR/backup.XXXXXX")
  stage=$STAGE
  for db in $DBS; do
    [[ -f $DATA/$db ]] || continue
    # SQLite's online backup: a consistent copy even while the app is writing (WAL mode).
    python3 - "$DATA/$db" "$stage/$db" <<'PY'
import sqlite3, sys
src, dst = sqlite3.connect(sys.argv[1]), sqlite3.connect(sys.argv[2])
with dst:
    src.backup(dst)
src.close(); dst.close()
PY
  done
  for name in $EXTRAS; do
    # The embedding cache saves days of free-tier quota on a rebuild; the index itself
    # can be rebuilt from it, so it is not backed up.
    [[ -f $DATA/$name ]] && cp "$DATA/$name" "$stage/$(basename "$name")"
  done
  if [[ -z $(ls -A "$stage") ]]; then
    log "nothing to back up in $DATA"
    return 0
  fi
  name="daily/$(date -u +%Y-%m-%dT%H%M%SZ).tar.gz"
  archive="$stage.tar.gz"
  (cd "$stage" && tar -czf "$archive" -- *)
  oci_ os object put --namespace "$(namespace)" --bucket-name "$BUCKET" \
    --name "$name" --file "$archive" --no-overwrite > /dev/null
  log "uploaded $name ($(du -h "$archive" | cut -f1))"
}

list_backups() {
  oci_ os object list --namespace "$(namespace)" --bucket-name "$BUCKET" --prefix daily/ \
    --all --query 'data[].name' --raw-output | tr -d '[]",' | sed '/^\s*$/d; s/^\s*//'
}

restore() {
  local object=${1:-} stage f
  if [[ ! $object =~ ^daily/[0-9TZ:-]+\.tar\.gz$ ]]; then
    log "restore needs a backup name like daily/2026-12-12T210000Z.tar.gz (see list-backups)"
    exit 2
  fi
  mkdir -p "$WORK_DIR"
  STAGE=$(mktemp -d "$WORK_DIR/restore.XXXXXX")
  stage=$STAGE
  oci_ os object get --namespace "$(namespace)" --bucket-name "$BUCKET" \
    --name "$object" --file "$stage/backup.tar.gz" > /dev/null
  mkdir -p "$stage/files"
  tar -xzf "$stage/backup.tar.gz" -C "$stage/files" --no-same-owner
  for f in "$stage"/files/*; do
    case $(basename "$f") in
      *.db) rm -f "$DATA/$(basename "$f")"-wal "$DATA/$(basename "$f")"-shm
            cp "$f" "$DATA/" ;;
      embed_cache.jsonl) mkdir -p "$DATA/index"; cp "$f" "$DATA/index/" ;;
      examples.json) cp "$f" "$DATA/" ;;
    esac
  done
  log "restored $object into $DATA; now run: cd $APP_DIR && docker compose up -d --force-recreate app"
}

case ${1:-} in
  health) health ;;
  backup) backup ;;
  list-backups) list_backups ;;
  restore) restore "${2:-}" ;;
  *) echo "usage: cra-ops health|backup|list-backups|restore <object>" >&2; exit 2 ;;
esac
