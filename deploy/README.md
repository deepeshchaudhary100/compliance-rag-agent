# Deploying to an Oracle Cloud VM

Target: one Always Free VM (Ampere A1 arm64 or E2 micro amd64) running Docker Compose with Caddy in front. The image is multi-arch and published to GHCR by CI.

## 1. Open ports in the VCN

OCI console → Networking → Virtual cloud networks → your VCN → Security lists → Default security list → **Add ingress rules**:

| Source CIDR | Protocol | Destination port | Why |
|---|---|---|---|
| 0.0.0.0/0 | TCP | 80 | HTTP (and the ACME challenge for HTTPS) |
| 0.0.0.0/0 | TCP | 443 | HTTPS |

Keep the SSH rule (port 22) limited to your own IP address instead of 0.0.0.0/0. (This project's own audit flags open SSH.)

## 2. Make the image pullable

GHCR packages start private. Either make the package public (GitHub → Packages → compliance-rag-agent → Package settings → Change visibility), or on the VM run `docker login ghcr.io` with a personal access token that has only `read:packages`.

## 3. Set up the VM

```bash
curl -fsSLO https://raw.githubusercontent.com/deepeshchaudhary100/compliance-rag-agent/main/deploy/oci-setup.sh
less oci-setup.sh     # read it before running it
bash oci-setup.sh
```

The script:
- installs Docker;
- opens 80/443 in the host firewall (Oracle images block them by default);
- creates `/opt/cra` with the compose file, Caddyfile and an `.env`;
- adds swap (4 GB on 1 GB VMs, 2 GB otherwise), and on machines with less than 2 GB of RAM (such as the Always Free E2.1.Micro) switches to the small TinyBERT reranker. An Always Free Ampere A1 VM runs the more accurate MiniLM reranker;
- installs `cra-update.timer`, which pulls new images from GHCR every 5 minutes. CI never needs SSH access (see `docs/adr/0005-pull-based-deploy.md`).

## 4. Secrets

Edit `/opt/cra/.env` on the VM (never commit it):

- `GEMINI_API_KEY`: from Google AI Studio. Needed for embeddings and web search.
- `OPENAI_COMPAT_API_KEY` (optional): a free Groq key from console.groq.com. Chat then fails over to Groq when Gemini is rate-limited. Leave it empty to run on Gemini alone.

To add or replace a key without it showing on screen or in shell history:

```bash
read -rsp "Key: " K; echo
sed -i "s|^OPENAI_COMPAT_API_KEY=.*|OPENAI_COMPAT_API_KEY=$K|" /opt/cra/.env; unset K
grep -q '^OPENAI_COMPAT_API_KEY=.' /opt/cra/.env && echo set
```
- `BASIC_AUTH_USER` and `BASIC_AUTH_PASSWORD`: protect the demo so the free key is not drained. Without them the API answers 401 (keep `ALLOW_ANONYMOUS=false` on the server).
- `DOMAIN`: a domain name pointing at the VM for automatic HTTPS; leave empty for plain HTTP on the IP.

## 5. Start, fetch, index

```bash
cd /opt/cra
docker compose pull && docker compose up -d
docker compose run --rm app python scripts/fetch_corpus.py
# If fetch reports "[fail] ... not a PDF" (a site served a bot-protection page), download that
# PDF in your browser and copy it to the path it names, e.g.
#   scp -i <key> rbi.pdf opc@<ip>:/opt/cra/data/raw/rbi-itgrcap.pdf
# Optional: copy the PCI DSS PDF to /opt/cra/data/raw/pci-dss-v4.pdf the same way.
docker compose run --rm app python scripts/ingest.py
curl -s localhost/healthz
```

## 6. Check from outside

```bash
curl -u "$USER:$PASS" http://<public-ip>/healthz
```

Open `http://<public-ip>/` in a browser, sign in, click **Use demo snapshot**, then ask "Audit this project against PCI DSS".

## 7. Eval with the real model

```bash
docker compose run --rm app python -m cra.eval.run --out data/results.md
cat /opt/cra/data/results.md
```

The report lands in the mounted data folder. Commit it to `eval/results.md` in the repo and update the README.

## Updating and rollback

Merges to `main` reach the VM within about 5 minutes through `cra-update.timer`. Check it with `systemctl list-timers cra-update.timer` and `journalctl -u cra-update.service`.

To roll back, set `IMAGE_TAG=<older commit sha>` in `/opt/cra/.env`, then run `docker compose up -d`. Remove the line to follow `latest` again.
