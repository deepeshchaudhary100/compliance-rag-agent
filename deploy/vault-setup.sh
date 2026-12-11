#!/usr/bin/env bash
# Install the OCI Vault secrets helper on the VM:
#   curl -fsSL https://raw.githubusercontent.com/deepeshchaudhary100/compliance-rag-agent/main/deploy/vault-setup.sh | sudo bash
# VAULT_ID, KEY_ID and COMPARTMENT_ID may be passed in; otherwise they are looked up by name
# (vault "cra-vault", key "cra-secrets-key", the VM's own compartment) as the VM itself.
# Needs a dynamic group for this VM and a policy that lets it read the vault's secrets
# (see deploy/README.md, "Secrets in OCI Vault").
set -euo pipefail
REPO_RAW=https://raw.githubusercontent.com/deepeshchaudhary100/compliance-rag-agent/main
APP_DIR=/opt/cra

if ! command -v oci >/dev/null; then
  dnf install -y python39-oci-cli || dnf install -y oci-cli
fi
curl -fsSLo /usr/local/bin/cra-vault-secrets "$REPO_RAW/deploy/vault-secrets.sh"
chmod 755 /usr/local/bin/cra-vault-secrets
OCI="oci --auth instance_principal"
if [[ -z ${COMPARTMENT_ID:-} ]]; then
  COMPARTMENT_ID=$(curl -fsS -H "Authorization: Bearer Oracle" \
    http://169.254.169.254/opc/v2/instance/ | python3 -c 'import json,sys; print(json.load(sys.stdin)["compartmentId"])')
fi
if [[ -z ${VAULT_ID:-} ]]; then
  VAULT_ID=$($OCI kms management vault list -c "$COMPARTMENT_ID" --all \
    --query "data[?\"display-name\"=='cra-vault' && \"lifecycle-state\"=='ACTIVE'].id | [0]" --raw-output)
fi
[[ -n $VAULT_ID && $VAULT_ID != null ]] || { echo "vault cra-vault not found"; exit 1; }
if [[ -z ${KEY_ID:-} ]]; then
  endpoint=$($OCI kms management vault get --vault-id "$VAULT_ID" \
    --query 'data."management-endpoint"' --raw-output)
  KEY_ID=$($OCI kms management key list -c "$COMPARTMENT_ID" --endpoint "$endpoint" --all \
    --query "data[?\"display-name\"=='cra-secrets-key' && \"lifecycle-state\"=='ENABLED'].id | [0]" \
    --raw-output)
fi
umask 077
printf 'VAULT_ID=%s\nKEY_ID=%s\nCOMPARTMENT_ID=%s\n' "$VAULT_ID" "$KEY_ID" "$COMPARTMENT_ID" \
  > "$APP_DIR/vault.env"
echo "Wrote $APP_DIR/vault.env (vault and key OCIDs; not secret)."
for f in docker-compose.yml; do curl -fsSLo "$APP_DIR/$f" "$REPO_RAW/$f"; done
curl -fsSLo /etc/systemd/system/cra-update.service "$REPO_RAW/deploy/systemd/cra-update.service"
systemctl daemon-reload
echo "Installed. Next: cra-vault-secrets push && cra-vault-secrets status (see deploy/README.md)."
