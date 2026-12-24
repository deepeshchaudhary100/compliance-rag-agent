#!/usr/bin/env bash
# Day-2 operations on the VM, all with the VM's own identity (instance principal, no keys).
#
#   cra-ops health            post health_up=1/0 to OCI Monitoring (namespace cra_app)
#   cra-ops backup            consistent copies of the SQLite databases, the embedding
#                             cache, the owner's decisions and uploaded source PDFs
#                             -> one .tar.gz in Object Storage (daily/<UTC time>.tar.gz)
#   cra-ops list-backups      object names in the backup bucket
#   cra-ops sync-cert         copy Caddy's certificate for $DOMAIN into OCI Certificates
#                             (certificate "cra-tls"), used by the load balancer listener
#   cra-ops sync-config       fetch compose file, Caddyfile, helper scripts and cra-* units
#                             from main; changed ones are installed (pull-based config)
#   cra-ops reload-caddy      reload Caddy if the Caddyfile changed; roll back if it fails
#   cra-ops restore <object>  download one backup and put its files back in data/
#                             (stop the app first: docker compose stop app)
#   cra-ops notify-failure <unit>  email the owner (cra-alerts topic) that a cra-* unit
#                             failed; run by cra-failure@.service (OnFailure=)
#   cra-ops snapshot          write data/ops/health.json (jobs, disk, memory, container,
#                             TLS, backups, recent errors) for /admin/usage; also part of
#                             every `health` run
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
DOCKER=${DOCKER:-docker}
REPO_RAW=${REPO_RAW:-https://raw.githubusercontent.com/deepeshchaudhary100/compliance-rag-agent/main}
STATE=${STATE:-/var/lib/cra-ops}
SNAPSHOT=${SNAPSHOT:-/usr/local/bin/cra-health-snapshot}
CERT_NAME=${CERT_NAME:-cra-tls}
DBS="app.db docs.db ops.db"
# Small files that cost quota or the owner's time to make again: approved publishers
# (email decisions), adopted retrieval tuning, the last eval results.
EXTRAS="index/embed_cache.jsonl examples.json publishers-approved.yaml tuning.json eval/results.json eval/results.md"
# Source PDFs the server cannot fetch again by itself: manual sources (licence click) and
# every PDF uploaded on /admin/usage (the app lists them in data/raw/.uploaded).
MANUAL_RAW=${MANUAL_RAW:-pci-dss-v4.pdf}

STAGE=""
cleanup() { [[ -n $STAGE ]] && rm -rf "$STAGE" "$STAGE.tar.gz"; return 0; }
trap cleanup EXIT
log() { echo "cra-ops: $*" >&2; }
oci_() { "$OCI" --auth instance_principal "$@"; }

# `update` (pull the image, roll back a broken one) and `snapshot` need no OCI configuration.
if [[ ! -f $CONF && ${1:-} != update && ${1:-} != snapshot ]]; then
  log "no $CONF: OCI not configured, nothing to do"
  exit 0
fi
if [[ -f $CONF ]]; then
  # shellcheck source=/dev/null
  source "$CONF"
  : "${COMPARTMENT_ID:?COMPARTMENT_ID missing in $CONF}"
fi
BUCKET=${BACKUP_BUCKET:-cra-backups}
REGION=${OCI_REGION:-ap-hyderabad-1}

namespace() { oci_ os ns get --query data --raw-output | tr -d '"'; }

# The page's view of the VM. Never fails the caller: the health metric matters more.
snapshot() {
  [[ -x $SNAPSHOT ]] || { log "no $SNAPSHOT yet (next sync-config installs it)"; return 0; }
  APP_DIR=$APP_DIR STATE=$STATE DOCKER=$DOCKER timeout 120 "$SNAPSHOT" ||
    log "health snapshot failed"
  return 0
}

health() {
  local domain="" url value=0
  snapshot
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
  # A full disk stops the index, the databases and Docker itself: warn well before.
  local used
  used=$(df -P "$APP_DIR" 2>/dev/null | awk 'NR==2 {gsub("%", "", $5); print $5}')
  if [[ ${used:-0} =~ ^[0-9]+$ ]] && ((used >= ${DISK_ALERT_PCT:-90})); then
    alert "disk" "rag.vexibit.com: VM disk ${used}% full" \
      "The disk holding $APP_DIR is ${used}% full. On the VM: df -h; sudo du -xh --max-depth=2 $APP_DIR/data | sort -h | tail; docker system df"
  fi
}

# Email the owner through the cra-alerts topic (found by name, as cra-a1-retry does), at
# most once per key every 12 hours so an hourly failure is one email, not twelve.
alert() {
  local key=$1 title=$2 body=$3 stamp topic
  mkdir -p "$STATE"
  stamp="$STATE/alert-${key//[^A-Za-z0-9._-]/_}"
  if [[ -n $(find "$stamp" -mmin -$((${ALERT_EVERY_MIN:-720})) 2>/dev/null) ]]; then
    log "alert $key already sent recently"
    return 0
  fi
  topic=$(oci_ ons topic list --compartment-id "$COMPARTMENT_ID" --all \
    --query "data[?name=='cra-alerts'].\"topic-id\" | [0]" --raw-output 2>/dev/null || true)
  if [[ -z $topic || $topic == null ]]; then
    log "no cra-alerts topic: $title not emailed"
    return 0
  fi
  if oci_ ons message publish --topic-id "$topic" --title "$title" --body "$body" >/dev/null; then
    touch "$stamp"
    log "emailed: $title"
  fi
}

notify_failure() {
  local unit=${1:-}
  [[ $unit =~ ^cra-[a-z0-9-]+\.service$ ]] || { log "not a cra unit: $unit"; exit 2; }
  alert "$unit" "rag.vexibit.com: $unit failed" \
    "$unit failed at $(date -u '+%Y-%m-%d %H:%M') UTC. On the VM: systemctl status $unit; journalctl -u $unit -n 100 --no-pager"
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
  local pdf
  for pdf in $MANUAL_RAW $(cat "$DATA/raw/.uploaded" 2>/dev/null || true); do
    [[ $pdf =~ ^[A-Za-z0-9._-]+\.pdf$ && -f $DATA/raw/$pdf ]] || continue
    mkdir -p "$stage/raw"
    cp "$DATA/raw/$pdf" "$stage/raw/$pdf"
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
  # For /admin/usage (the health snapshot): when the last good backup ran, and its size.
  mkdir -p "$STATE"
  printf '{"at": "%s", "name": "%s", "size_bytes": %s}\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    "$name" "$(stat -c %s "$archive")" > "$STATE/last-backup.json"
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
  local restored=()
  for f in "$stage"/files/*; do
    case $(basename "$f") in
      *.db) rm -f "$DATA/$(basename "$f")"-wal "$DATA/$(basename "$f")"-shm
            cp "$f" "$DATA/"; restored+=("$DATA/$(basename "$f")") ;;
      embed_cache.jsonl) mkdir -p "$DATA/index"; cp "$f" "$DATA/index/"
            restored+=("$DATA/index" "$DATA/index/embed_cache.jsonl") ;;
      examples.json|publishers-approved.yaml|tuning.json)
            cp "$f" "$DATA/"; restored+=("$DATA/$(basename "$f")") ;;
      results.json|results.md) mkdir -p "$DATA/eval"; cp "$f" "$DATA/eval/"
            restored+=("$DATA/eval" "$DATA/eval/$(basename "$f")") ;;
      raw)
        mkdir -p "$DATA/raw"; restored+=("$DATA/raw")
        for pdf in "$f"/*.pdf; do
          [[ -f $pdf && $(basename "$pdf") =~ ^[A-Za-z0-9._-]+\.pdf$ ]] || continue
          cp "$pdf" "$DATA/raw/"; restored+=("$DATA/raw/$(basename "$pdf")")
        done ;;
    esac
  done
  # The app runs as uid 10001 and owns data/: files restored by root must stay writable.
  ((${#restored[@]})) && chown --reference="$DATA" "${restored[@]}" 2>/dev/null || true
  log "restored $object into $DATA; now run: cd $APP_DIR && docker compose up -d --force-recreate app"
}


domain() { sed -n 's/^DOMAIN=//p' "$APP_DIR/.env" 2>/dev/null | tail -1 | tr -d '"'"'"' '; }

sync_cert() {
  local d pem stage id
  d=$(domain)
  [[ -n $d ]] || { log "no DOMAIN in .env: nothing to sync"; return 0; }
  mkdir -p "$STATE" "$WORK_DIR"
  STAGE=$(mktemp -d "$WORK_DIR/cert.XXXXXX")
  stage=$STAGE
  # Caddy keeps the certificate in its data volume; read it through the container.
  pem=$("$DOCKER" compose -f "$APP_DIR/docker-compose.yml" exec -T caddy sh -c \
    "f=\$(find /data/caddy/certificates -name '$d.crt' | head -1); [ -n \"\$f\" ] && cat \"\$f\" && cat \"\${f%.crt}.key\"" </dev/null) \
    || { log "no certificate for $d in Caddy yet"; return 0; }
  printf '%s\n' "$pem" > "$stage/all.pem"
  local sum
  sum=$(sha256sum "$stage/all.pem" | cut -d' ' -f1)
  if [[ -f $STATE/cert.sha256 && $(cat "$STATE/cert.sha256") == "$sum" ]]; then
    log "certificate unchanged"
    return 0
  fi
  # Split into leaf, chain and key (Caddy's .crt holds the leaf first, then the chain).
  python3 - "$stage/all.pem" "$stage/body.json" "$COMPARTMENT_ID" "$CERT_NAME" <<'PY'
import json, re, sys
text = open(sys.argv[1]).read()
certs = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text, re.S)
key = re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", text, re.S)
if not certs or not key:
    sys.exit("certificate or key missing")
json.dump({"certificatePem": certs[0] + "\n", "certChainPem": "\n".join(certs[1:]) + "\n",
           "privateKeyPem": key.group(0) + "\n", "compartmentId": sys.argv[3],
           "name": sys.argv[4]}, open(sys.argv[2], "w"))
PY
  chmod 600 "$stage/body.json"
  id=$(oci_ certs-mgmt certificate list --compartment-id "$COMPARTMENT_ID" --name "$CERT_NAME" \
    --lifecycle-state ACTIVE --query 'data.items[0].id' --raw-output 2>/dev/null || true)
  if [[ -z $id || $id == null ]]; then
    oci_ certs-mgmt certificate create-by-importing-config --from-json "file://$stage/body.json" \
      > /dev/null
    log "imported $d as OCI certificate $CERT_NAME"
  else
    python3 - "$stage/body.json" <<'PY'
import json, sys
p = sys.argv[1]; b = json.load(open(p))
for k in ("compartmentId", "name"):
    b.pop(k)
json.dump(b, open(p, "w"))
PY
    oci_ certs-mgmt certificate update-certificate-by-importing-config-details \
      --certificate-id "$id" --from-json "file://$stage/body.json" > /dev/null
    log "updated OCI certificate $CERT_NAME with the renewed certificate"
  fi
  echo "$sum" > "$STATE/cert.sha256"
}

SYNC_FILES="docker-compose.yml:$APP_DIR/docker-compose.yml Caddyfile:$APP_DIR/Caddyfile \
deploy/ops.sh:/usr/local/bin/cra-ops deploy/vault-secrets.sh:/usr/local/bin/cra-vault-secrets \
deploy/run-eval.sh:$APP_DIR/run-eval.sh \
deploy/systemd/cra-update.service:/etc/systemd/system/cra-update.service \
deploy/systemd/cra-update.timer:/etc/systemd/system/cra-update.timer \
deploy/health-snapshot.py:/usr/local/bin/cra-health-snapshot \
deploy/systemd/cra-health.service:/etc/systemd/system/cra-health.service \
deploy/systemd/cra-health.timer:/etc/systemd/system/cra-health.timer \
deploy/systemd/cra-backup.service:/etc/systemd/system/cra-backup.service \
deploy/systemd/cra-backup.timer:/etc/systemd/system/cra-backup.timer \
deploy/systemd/cra-cert.service:/etc/systemd/system/cra-cert.service \
deploy/systemd/cra-cert.timer:/etc/systemd/system/cra-cert.timer \
deploy/systemd/cra-deploy.path:/etc/systemd/system/cra-deploy.path \
deploy/systemd/cra-boot.service:/etc/systemd/system/cra-boot.service \
deploy/systemd/cra-eval.service:/etc/systemd/system/cra-eval.service \
deploy/systemd/cra-eval.timer:/etc/systemd/system/cra-eval.timer \
deploy/systemd/cra-reindex.path:/etc/systemd/system/cra-reindex.path \
deploy/a1-retry.sh:/usr/local/bin/cra-a1-retry \
deploy/systemd/cra-a1-retry.service:/etc/systemd/system/cra-a1-retry.service \
deploy/systemd/cra-a1-retry.timer:/etc/systemd/system/cra-a1-retry.timer \
deploy/cra-run.sh:/usr/local/bin/cra-run deploy/sudoers-cra-run:/etc/sudoers.d/cra-run \
deploy/systemd/cra-discover.service:/etc/systemd/system/cra-discover.service \
deploy/systemd/cra-discover.timer:/etc/systemd/system/cra-discover.timer \
deploy/systemd/cra-selftest.service:/etc/systemd/system/cra-selftest.service \
deploy/systemd/cra-selftest.timer:/etc/systemd/system/cra-selftest.timer \
deploy/systemd/cra-failure@.service:/etc/systemd/system/cra-failure@.service"

sync_config() {
  local pair src dst tmp units=0
  mkdir -p "$WORK_DIR" "$STATE"
  for pair in $SYNC_FILES; do
    src=${pair%%:*}; dst=${pair#*:}
    tmp=$(mktemp "$WORK_DIR/sync.XXXXXX")
    if ! "$CURL" -fsSL --max-time 20 -o "$tmp" "$REPO_RAW/$src" || [[ ! -s $tmp ]]; then
      rm -f "$tmp"; log "could not fetch $src; keeping the current file"; continue
    fi
    if [[ -f $dst ]] && cmp -s "$tmp" "$dst"; then rm -f "$tmp"; continue; fi
    if [[ $dst == /etc/sudoers.d/* ]]; then
      # A broken sudoers file would lock everyone out of sudo: validate it first, and
      # never keep a .prev copy there (sudo would read it too).
      if ! visudo -cf "$tmp" >/dev/null 2>&1; then
        rm -f "$tmp"; log "invalid sudoers $src; keeping the current file"; continue
      fi
      install -m 440 -o root -g root "$tmp" "$dst"
      rm -f "$tmp"; log "updated $dst"; continue
    fi
    [[ -f $dst ]] && cp -p "$dst" "$dst.prev"
    if [[ $dst == "$APP_DIR/Caddyfile" && -f $dst ]]; then
      # Caddy bind-mounts this single file: a new file (new inode) would stay invisible
      # to the running container. Rewrite it in place instead.
      cat "$tmp" >"$dst"
    else
      install -m "$([[ $dst == /usr/local/bin/* ]] && echo 755 || echo 644)" "$tmp" "$dst"
    fi
    rm -f "$tmp"
    log "updated $dst"
    [[ $dst == /etc/systemd/system/* ]] && units=1
    [[ $dst == "$APP_DIR/Caddyfile" ]] && touch "$STATE/caddy-changed"
  done
  # An eval container whose run was killed keeps spending quota: remove it when no
  # eval holds the lock.
  if [[ -f $APP_DIR/run-eval.sh ]] && flock -n /run/cra-eval.lock true 2>/dev/null; then
    bash "$APP_DIR/run-eval.sh" --cleanup || true
  fi
  if [[ $units == 1 ]]; then
    systemctl daemon-reload
    # A changed interval applies to a running timer only after a restart. Never started
    # here otherwise: the A1 retry disables itself for good once an A1 exists.
    if systemctl is-active --quiet cra-a1-retry.timer; then systemctl restart cra-a1-retry.timer || true; fi
    # Calendar timers take a changed schedule on restart too.
    for t in cra-discover.timer cra-selftest.timer; do
      if systemctl is-active --quiet "$t"; then systemctl restart "$t" || true; fi
    done
    # A changed path unit watches its new paths only after a restart.
    if systemctl is-active --quiet cra-reindex.path; then systemctl restart cra-reindex.path || true; fi
  fi
  ensure_units
}

# Every sync, not only when a unit file changed: a unit installed by an older cra-ops,
# or disabled by hand, still ends up enabled.
ensure_units() {
  local u
  for u in cra-cert.timer cra-deploy.path cra-eval.timer cra-reindex.path cra-discover.timer cra-selftest.timer; do
    [[ -f /etc/systemd/system/$u ]] || continue
    systemctl is-enabled --quiet "$u" 2>/dev/null && systemctl is-active --quiet "$u" && continue
    systemctl enable --now "$u" >/dev/null 2>&1 && log "enabled $u" || true
  done
  # Next boot only: starting it here would restart the app on every config sync.
  if [[ -f /etc/systemd/system/cra-boot.service ]] &&
    ! systemctl is-enabled --quiet cra-boot.service 2>/dev/null; then
    systemctl enable cra-boot.service >/dev/null 2>&1 && log "enabled cra-boot.service" || true
  fi
}

reload_caddy() {
  local c=("$DOCKER" compose -f "$APP_DIR/docker-compose.yml")
  [[ -f $APP_DIR/Caddyfile ]] || return 0
  # A container started before an older sync replaced the file still sees the old one
  # (single-file bind mount): recreate it once so it mounts the current file.
  if "${c[@]}" ps --status running --services 2>/dev/null | grep -qx caddy &&
    ! "${c[@]}" exec -T caddy cat /etc/caddy/Caddyfile </dev/null 2>/dev/null |
      cmp -s - "$APP_DIR/Caddyfile"; then
    log "Caddy is not using the current Caddyfile; recreating it"
    if "${c[@]}" up -d --force-recreate caddy </dev/null; then
      sleep 5
      if "${c[@]}" ps --status running --services | grep -qx caddy; then
        rm -f "$STATE/caddy-changed"; return 0
      fi
    fi
    log "Caddy did not start with the new Caddyfile; restoring the previous one"
    if [[ -f $APP_DIR/Caddyfile.prev ]]; then
      cat "$APP_DIR/Caddyfile.prev" >"$APP_DIR/Caddyfile"
      "${c[@]}" up -d --force-recreate caddy </dev/null || true
    fi
    rm -f "$STATE/caddy-changed"; return 0
  fi
  [[ -f $STATE/caddy-changed ]] || return 0
  if "${c[@]}" exec -T caddy caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile </dev/null; then
    log "Caddy reloaded with the new Caddyfile"
  else
    log "new Caddyfile failed to load; restoring the previous one"
    if [[ -f $APP_DIR/Caddyfile.prev ]]; then
      cat "$APP_DIR/Caddyfile.prev" >"$APP_DIR/Caddyfile"
      "${c[@]}" exec -T caddy caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile </dev/null || true
    fi
  fi
  rm -f "$STATE/caddy-changed"
}

# Digest of the image a pull would fetch, read from the registry without downloading it
# (public ghcr.io images: anonymous token). Empty when it cannot be read.
remote_digest() {
  local ref=$1 repo tag token
  [[ $ref == ghcr.io/*:* ]] || return 0
  repo=${ref#ghcr.io/}; tag=${repo##*:}; repo=${repo%:*}
  token=$("$CURL" -fsS --max-time 10 "https://ghcr.io/token?scope=repository:$repo:pull" 2>/dev/null |
    sed -n 's/.*"token" *: *"\([^"]*\)".*/\1/p') || return 0
  [[ -n $token ]] || return 0
  "$CURL" -fsSI --max-time 10 -H "Authorization: Bearer $token" \
    -H "Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json" \
    "https://ghcr.io/v2/$repo/manifests/$tag" 2>/dev/null |
    tr -d '\r' | sed -n 's/^[Dd]ocker-[Cc]ontent-[Dd]igest: *//p' | head -n1 || true
}

# Pull the app image; a new one that is not healthy within ~3 min is rolled back to the
# previous image and remembered, so later runs do not try it again (a fixed build gets a
# new image ID and goes through). The registry digest of a bad image is remembered too:
# without it every 5-minute run downloaded the same broken image again (and the prune
# after it deleted it again) until a fixed build was pushed.
update() {
  local c=("$DOCKER" compose -f "$APP_DIR/docker-compose.yml") img prev new cid status i digest
  mkdir -p "$STATE"
  img=$("${c[@]}" config --images app | head -n1)
  prev=$("$DOCKER" image inspect -f '{{.Id}}' "$img" 2>/dev/null || true)
  digest=$(remote_digest "$img")
  if [[ -n $digest ]] && grep -qxF "$digest" "$STATE/bad-digests" 2>/dev/null; then
    log "skipping $digest: it failed its health check before (not downloaded again)"
    "${c[@]}" up -d --remove-orphans
    return 0
  fi
  "${c[@]}" pull --quiet app
  new=$("$DOCKER" image inspect -f '{{.Id}}' "$img")
  if [[ $new != "$prev" ]] && grep -qxF "$new" "$STATE/bad-images" 2>/dev/null; then
    log "skipping image $new: it failed its health check before"
    [[ -n $prev ]] && "$DOCKER" tag "$prev" "$img"
    "${c[@]}" up -d --remove-orphans
    return 0
  fi
  "${c[@]}" up -d --remove-orphans
  [[ $new == "$prev" ]] && return 0
  cid=$("${c[@]}" ps -q app)
  for ((i = 0; i < ${HEALTH_TRIES:-36}; i++)); do
    status=$("$DOCKER" inspect -f '{{.State.Health.Status}}' "$cid" 2>/dev/null || true)
    [[ $status == healthy ]] && { log "new image $new is healthy"; return 0; }
    sleep "${HEALTH_SLEEP:-5}"
  done
  log "new image $new not healthy ($status): rolling back to $prev"
  echo "$new" >> "$STATE/bad-images"
  printf '{"at": "%s", "bad_image": "%s", "back_to": "%s", "health": "%s"}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${new:0:19}" "${prev:0:19}" "${status:-none}" \
    > "$STATE/last-rollback.json"
  [[ -n $digest ]] && echo "$digest" >> "$STATE/bad-digests"
  if [[ -n $prev ]]; then
    "$DOCKER" tag "$prev" "$img"
    "${c[@]}" up -d --force-recreate app
  fi
  return 1
}

case ${1:-} in
  update) update ;;
  health) health ;;
  snapshot) snapshot ;;
  notify-failure) notify_failure "${2:-}" ;;
  backup) backup ;;
  list-backups) list_backups ;;
  restore) restore "${2:-}" ;;
  sync-cert) sync_cert ;;
  sync-config) sync_config ;;
  reload-caddy) reload_caddy ;;
  *) echo "usage: cra-ops update|health|snapshot|backup|list-backups|restore <object>|sync-cert|sync-config|reload-caddy|notify-failure <unit>" >&2; exit 2 ;;
esac
