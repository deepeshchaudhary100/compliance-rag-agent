#!/usr/bin/env bash
# Keep the app's secrets in OCI Vault instead of plaintext in /opt/cra/.env.
#
#   cra-vault-secrets fetch [--force]  Vault -> /run/cra/secrets.env (RAM only, mode 600)
#   cra-vault-secrets push             one-time migration: .env values -> Vault secrets
#   cra-vault-secrets strip            remove the migrated secrets from .env
#   cra-vault-secrets status           which secrets are in the Vault (names only)
#
# The VM authenticates as itself (instance principal): no API key or password is stored on it.
# Configuration: /opt/cra/vault.env with VAULT_ID, KEY_ID and COMPARTMENT_ID (OCIDs, not secrets).
# Without that file every command is a no-op, so the app keeps working from .env alone.
set -euo pipefail

APP_DIR=${APP_DIR:-/opt/cra}
CONF=${CONF:-$APP_DIR/vault.env}
OUT_DIR=${OUT_DIR:-/run/cra}
OUT=$OUT_DIR/secrets.env
MAX_AGE_MIN=${MAX_AGE_MIN:-360}
OCI=${OCI:-oci}
# Every variable that holds a secret. Each one is stored as Vault secret "cra-<name>".
SECRET_VARS="GEMINI_API_KEY OPENAI_COMPAT_API_KEY BASIC_AUTH_PASSWORD SESSION_SECRET \
GOOGLE_CLIENT_SECRET GITHUB_CLIENT_SECRET SMTP_PASSWORD"
# Without these the app cannot run, so a fetch that misses one fails instead of writing a file.
REQUIRED_VARS="GEMINI_API_KEY SESSION_SECRET"

log() { echo "cra-vault-secrets: $*" >&2; }
secret_name() { local n="cra-${1,,}"; echo "${n//_/-}"; }
oci_() { "$OCI" --auth instance_principal "$@"; }

if [[ ! -f $CONF ]]; then
  log "no $CONF: Vault not configured, using .env only"
  exit 0
fi
# shellcheck source=/dev/null
source "$CONF"
: "${VAULT_ID:?VAULT_ID missing in $CONF}" "${COMPARTMENT_ID:?COMPARTMENT_ID missing in $CONF}"

fetch() {
  if [[ ${1:-} != --force && -s $OUT ]] && [[ -n $(find "$OUT" -mmin -"$MAX_AGE_MIN") ]]; then
    exit 0 # fresh enough; avoids a CLI start per secret on every update tick
  fi
  umask 077
  mkdir -p "$OUT_DIR"
  TMP=$(mktemp "$OUT_DIR/.secrets.XXXXXX")
  trap 'rm -f "$TMP"' EXIT
  local var val got=0
  for var in $SECRET_VARS; do
    if val=$(oci_ secrets secret-bundle get-secret-bundle-by-name --vault-id "$VAULT_ID" \
      --secret-name "$(secret_name "$var")" \
      --query 'data."secret-bundle-content".content' --raw-output 2>/dev/null); then
      printf '%s=%s\n' "$var" "$(printf '%s' "$val" | base64 -d)" >>"$TMP"
      got=$((got + 1))
    elif [[ " $REQUIRED_VARS " == *" $var "* ]]; then
      log "required secret $(secret_name "$var") could not be read; keeping the old file"
      exit 1
    fi
  done
  # The same user as .env (opc) must read it, so `docker compose` works by hand too.
  if [[ $EUID -eq 0 && -f $APP_DIR/.env ]]; then
    chown --reference="$APP_DIR/.env" "$OUT_DIR" "$TMP"
  fi
  mv "$TMP" "$OUT"
  trap - EXIT
  log "wrote $got secrets to $OUT"
}

secret_id() {
  oci_ vault secret list -c "$COMPARTMENT_ID" --vault-id "$VAULT_ID" --name "$1" \
    --lifecycle-state ACTIVE --query 'data[0].id' --raw-output 2>/dev/null || true
}

push() {
  : "${KEY_ID:?KEY_ID missing in $CONF}"
  umask 077
  local var val name id
  TMP=$(mktemp)
  trap 'rm -f "$TMP"' EXIT
  for var in $SECRET_VARS; do
    val=$(grep -m1 "^$var=" "$APP_DIR/.env" | cut -d= -f2- || true)
    [[ -n $val ]] || { log "skip $var: empty in .env"; continue; }
    name=$(secret_name "$var")
    # The value goes through a mode-600 temp file, not the command line (visible in ps).
    printf '{"secretContentContent": "%s"}' "$(printf '%s' "$val" | base64 -w0)" >"$TMP"
    id=$(secret_id "$name")
    if [[ -n $id && $id != null ]]; then
      oci_ vault secret update-base64 --secret-id "$id" --from-json "file://$TMP" >/dev/null
      log "updated $name"
    else
      oci_ vault secret create-base64 -c "$COMPARTMENT_ID" --vault-id "$VAULT_ID" \
        --key-id "$KEY_ID" --secret-name "$name" --from-json "file://$TMP" >/dev/null
      log "created $name"
    fi
  done
}

strip() {
  fetch --force
  local var
  for var in $REQUIRED_VARS; do
    grep -q "^$var=." "$OUT" || { log "$var not in $OUT; not stripping"; exit 1; }
  done
  for var in $SECRET_VARS; do
    if grep -q "^$var=." "$OUT"; then
      sed -i "/^$var=/d" "$APP_DIR/.env"
      log "removed $var from .env"
    fi
  done
}

status() {
  local var id
  for var in $SECRET_VARS; do
    id=$(secret_id "$(secret_name "$var")")
    if [[ -n $id && $id != null ]]; then echo "in vault  $var"; else echo "missing   $var"; fi
  done
}

case ${1:-} in
  fetch) fetch "${2:-}" ;;
  push) push ;;
  strip) strip ;;
  status) status ;;
  *) echo "usage: $0 fetch [--force] | push | strip | status" >&2; exit 2 ;;
esac
