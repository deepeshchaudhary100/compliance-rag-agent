#!/usr/bin/env bash
# Install health reporting and daily backups on the VM (after infra/oci is applied):
#   curl -fsSL https://raw.githubusercontent.com/deepeshchaudhary100/compliance-rag-agent/main/deploy/ops-setup.sh | sudo bash
# Needs /opt/cra/vault.env (from vault-setup.sh) for COMPARTMENT_ID.
set -euo pipefail
REPO_RAW=https://raw.githubusercontent.com/deepeshchaudhary100/compliance-rag-agent/main
[[ -f /opt/cra/vault.env ]] || { echo "Run deploy/vault-setup.sh first (writes /opt/cra/vault.env)"; exit 1; }
command -v oci >/dev/null || dnf install -y python39-oci-cli || dnf install -y oci-cli
curl -fsSLo /usr/local/bin/cra-ops "$REPO_RAW/deploy/ops.sh"
chmod 755 /usr/local/bin/cra-ops
for unit in cra-health.service cra-health.timer cra-backup.service cra-backup.timer; do
  curl -fsSLo "/etc/systemd/system/$unit" "$REPO_RAW/deploy/systemd/$unit"
done
systemctl daemon-reload
systemctl enable --now cra-health.timer cra-backup.timer
/usr/local/bin/cra-ops health
echo "Installed. Test a backup now with: sudo /usr/local/bin/cra-ops backup"
