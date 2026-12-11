#!/usr/bin/env bash
# Install the A1 launch retry on an Oracle Linux VM:
#   curl -fsSL https://raw.githubusercontent.com/deepeshchaudhary100/compliance-rag-agent/main/deploy/a1-retry-setup.sh | sudo bash
# Needs a dynamic group for this VM and a policy that lets it launch instances
# (see deploy/README.md, "Moving to an Ampere A1 VM").
set -euo pipefail
REPO_RAW=https://raw.githubusercontent.com/deepeshchaudhary100/compliance-rag-agent/main

command -v jq >/dev/null || dnf install -y jq
if ! command -v oci >/dev/null; then
  dnf install -y python39-oci-cli || dnf install -y oci-cli
fi

curl -fsSLo /usr/local/bin/cra-a1-retry "$REPO_RAW/deploy/a1-retry.sh"
chmod 755 /usr/local/bin/cra-a1-retry
for unit in cra-a1-retry.service cra-a1-retry.timer; do
  curl -fsSLo "/etc/systemd/system/$unit" "$REPO_RAW/deploy/systemd/$unit"
done
systemctl daemon-reload
systemctl enable --now cra-a1-retry.timer
systemctl start cra-a1-retry.service || true
echo
journalctl -u cra-a1-retry.service -n 15 --no-pager
echo
echo "Follow it with: journalctl -u cra-a1-retry.service -f"
