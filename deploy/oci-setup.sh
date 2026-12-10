#!/usr/bin/env bash
# Idempotent setup for an Oracle Cloud VM (Ubuntu or Oracle Linux).
# Run as a sudo-capable user:  bash oci-setup.sh
set -euo pipefail

APP_DIR=/opt/cra
REPO_RAW=https://raw.githubusercontent.com/deepeshchaudhary100/compliance-rag-agent/main

. /etc/os-release
echo "Detected: $PRETTY_NAME ($(uname -m))"

# 0. Swap: headroom for ingest and the Python app; 4 GB on 1 GB VMs (E2.1.Micro), else 2 GB.
mem_mb=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
swap_gb=$(( mem_mb < 2000 ? 4 : 2 ))
if ! swapon --show | grep -q /swapfile; then
  sudo fallocate -l "${swap_gb}G" /swapfile || sudo dd if=/dev/zero of=/swapfile bs=1M count=$(( swap_gb * 1024 ))
  sudo chmod 600 /swapfile
  sudo mkswap /swapfile
  sudo swapon /swapfile
  grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab >/dev/null
fi

# 1. Docker engine + compose plugin from the distro / Docker's own repo.
if ! command -v docker >/dev/null; then
  if [[ "$ID" == "ubuntu" ]]; then
    sudo apt-get update -y
    sudo apt-get install -y docker.io docker-compose-v2
  else
    sudo dnf install -y dnf-plugins-core
    sudo dnf config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo
    sudo dnf install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
  fi
  sudo systemctl enable --now docker
  sudo usermod -aG docker "$USER"
fi

# 2. Host firewall: Oracle images block 80/443 even when the VCN allows them.
if [[ "$ID" == "ubuntu" ]]; then
  for port in 80 443; do
    rule=(INPUT -p tcp -m state --state NEW --dport "$port" -j ACCEPT)
    sudo iptables -C "${rule[@]}" 2>/dev/null || sudo iptables -I INPUT 5 "${rule[@]:1}"
  done
  sudo apt-get install -y iptables-persistent >/dev/null
  sudo netfilter-persistent save
else
  sudo firewall-cmd --permanent --add-service=http --add-service=https
  sudo firewall-cmd --reload
fi

# 3. App directory with compose file, Caddyfile and an .env you fill in.
sudo mkdir -p "$APP_DIR/data/raw"
sudo chown -R "$USER" "$APP_DIR"
cd "$APP_DIR"
curl -fsSLo docker-compose.yml "$REPO_RAW/docker-compose.yml"
curl -fsSLo Caddyfile "$REPO_RAW/Caddyfile"
[[ -f .env ]] || curl -fsSLo .env "$REPO_RAW/.env.example"
chmod 600 .env
# The container runs as uid 10001; let it write the index.
sudo chown -R 10001:10001 "$APP_DIR/data"

# 4. Lower memory on 1 GB machines: skip the reranker (swap keeps the app alive, but a
#    cross-encoder on swap is too slow). Use an Ampere A1 VM to keep the reranker on.
if (( mem_mb < 2000 )); then
  grep -q '^RETRIEVAL_MODE=' .env && sed -i 's/^RETRIEVAL_MODE=.*/RETRIEVAL_MODE=hybrid/' .env \
    || echo 'RETRIEVAL_MODE=hybrid' >> .env
  grep -q '^APP_MEM_LIMIT=' .env && sed -i 's/^APP_MEM_LIMIT=.*/APP_MEM_LIMIT=700m/' .env \
    || echo 'APP_MEM_LIMIT=700m' >> .env
  echo "Low memory (${mem_mb} MB): reranker off, app limited to 700 MB."
fi

# 5. Pull-based updates: the VM fetches new images itself; CI never needs SSH access.
for unit in cra-update.service cra-update.timer; do
  sudo curl -fsSLo "/etc/systemd/system/$unit" "$REPO_RAW/deploy/systemd/$unit"
done
sudo systemctl daemon-reload
sudo systemctl enable --now cra-update.timer

cat <<MSG

Next steps (see deploy/README.md):
  1. Edit $APP_DIR/.env: GEMINI_API_KEY, BASIC_AUTH_USER, BASIC_AUTH_PASSWORD, DOMAIN (optional).
  2. Copy the PCI DSS PDF to $APP_DIR/data/raw/pci-dss-v4.pdf (optional but recommended).
  3. cd $APP_DIR && docker compose pull && docker compose up -d
  4. docker compose run --rm app python scripts/fetch_corpus.py
     docker compose run --rm app python scripts/ingest.py
  5. curl -s http://localhost/healthz   -> "index_ready": true
  New images from CI are picked up automatically within ~5 minutes (cra-update.timer).
MSG
