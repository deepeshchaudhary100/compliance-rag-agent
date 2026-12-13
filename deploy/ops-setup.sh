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
curl -fsSLo /usr/local/bin/cra-vault-secrets "$REPO_RAW/deploy/vault-secrets.sh"
chmod 755 /usr/local/bin/cra-vault-secrets
for f in docker-compose.yml Caddyfile; do curl -fsSLo "/opt/cra/$f" "$REPO_RAW/$f"; done
curl -fsSLo /opt/cra/run-eval.sh "$REPO_RAW/deploy/run-eval.sh"
for unit in cra-health.service cra-health.timer cra-backup.service cra-backup.timer \
  cra-cert.service cra-cert.timer cra-update.service cra-deploy.path cra-boot.service \
  cra-eval.service cra-eval.timer cra-reindex.path; do
  curl -fsSLo "/etc/systemd/system/$unit" "$REPO_RAW/deploy/systemd/$unit"
done
systemctl daemon-reload
systemctl enable --now cra-health.timer cra-backup.timer cra-cert.timer cra-deploy.path cra-eval.timer cra-reindex.path
systemctl enable cra-boot.service  # secrets before the app after every reboot
/usr/local/bin/cra-ops health
(cd /opt/cra && docker compose up -d </dev/null && docker compose exec -T caddy caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile </dev/null)
/usr/local/bin/cra-ops sync-cert </dev/null
echo "Installed. Test a backup now with: sudo /usr/local/bin/cra-ops backup"
