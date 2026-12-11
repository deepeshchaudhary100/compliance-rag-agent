#!/usr/bin/env bash
# Install the OCI Vault secrets helper on the VM:
#   curl -fsSL https://raw.githubusercontent.com/deepeshchaudhary100/compliance-rag-agent/main/deploy/vault-setup.sh \
#     | sudo VAULT_ID=... KEY_ID=... COMPARTMENT_ID=... bash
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
if [[ -n ${VAULT_ID:-} ]]; then
  umask 077
  printf 'VAULT_ID=%s\nKEY_ID=%s\nCOMPARTMENT_ID=%s\n' "$VAULT_ID" "${KEY_ID:-}" "${COMPARTMENT_ID:?}" \
    > "$APP_DIR/vault.env"
fi
for f in docker-compose.yml; do curl -fsSLo "$APP_DIR/$f" "$REPO_RAW/$f"; done
curl -fsSLo /etc/systemd/system/cra-update.service "$REPO_RAW/deploy/systemd/cra-update.service"
systemctl daemon-reload
echo "Installed. Next: cra-vault-secrets push && cra-vault-secrets status (see deploy/README.md)."
