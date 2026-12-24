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
- Access control (sign-in, requests, approvals; see ADR 0007):
  - `PUBLIC_URL=https://rag.vexibit.com`, `OWNER_EMAIL=<your email>`.
  - `SESSION_SECRET`: `openssl rand -hex 32`. Without it, sessions and email links reset on every restart.
  - `GOOGLE_CLIENT_ID`/`GOOGLE_CLIENT_SECRET`: a "Web application" OAuth client with redirect URI `https://rag.vexibit.com/auth/google/callback`.
  - `GITHUB_CLIENT_ID`/`GITHUB_CLIENT_SECRET`: an OAuth App with callback `https://rag.vexibit.com/auth/github/callback`.
  - `SMTP_PASSWORD`: a Resend API key (sending access, domain `notify.vexibit.com`). Without it emails are only logged; requests still show on `/admin`.
  - Sign-in buttons appear only for providers whose ID and secret are both set. Basic auth still guards `/admin`.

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
docker compose run --rm app python scripts/build_examples.py   # public example answers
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

Merges to `main` reach the VM right after CI pushes the image: the last CI step sends a GitHub Actions OIDC token to `/api/deploy-hook`, the app checks it (GitHub's signature, this repository, `main`, a push) and writes `data/deploy-request`, and `cra-deploy.path` starts `cra-update.service`. No deploy secret exists anywhere. `cra-update.timer` still checks every 5 minutes as the fallback. Check it with `systemctl list-timers cra-update.timer` and `journalctl -u cra-update.service`.

To roll back, set `IMAGE_TAG=<older commit sha>` in `/opt/cra/.env`, then run `docker compose up -d`. Remove the line to follow `latest` again.

## Moving to an Ampere A1 VM (Always Free, 4 OCPU / 24 GB)

Free-tier A1 capacity is often "Out of host capacity". The small VM can retry the launch every 10 minutes by itself (one launch request per run, alternating 4/24 and 2/12), using its instance principal, so no API key is stored anywhere.

1. In OCI Cloud Shell, create a dynamic group for the small VM and a policy (root compartment):

   ```bash
   VM=$(oci compute instance list -c "$OCI_TENANCY" --lifecycle-state RUNNING \
     --query "data[?shape=='VM.Standard.E2.1.Micro'].id | [0]" --raw-output)
   oci iam dynamic-group create --name cra-a1-launcher \
     --description "Small VM that retries the A1 launch" \
     --matching-rule "ALL {instance.id = '$VM'}"
   oci iam policy create -c "$OCI_TENANCY" --name cra-a1-launch \
     --description "Let the small VM launch the Always Free A1 VM" \
     --statements '["Allow dynamic-group cra-a1-launcher to manage instance-family in tenancy","Allow dynamic-group cra-a1-launcher to use volume-family in tenancy","Allow dynamic-group cra-a1-launcher to use virtual-network-family in tenancy","Allow dynamic-group cra-a1-launcher to inspect compartments in tenancy"]'
   ```

2. On the small VM: `curl -fsSL https://raw.githubusercontent.com/deepeshchaudhary100/compliance-rag-agent/main/deploy/a1-retry-setup.sh | sudo bash`
3. Watch it: `journalctl -u cra-a1-retry.service -f`. Once an A1 instance exists the timer disables itself.
4. Run `oci-setup.sh` on the new VM, copy `/opt/cra/.env` and `/opt/cra/data`, point the DNS record at the new IP, then terminate the small VM and delete the policy and dynamic group.

The script launches at most one A1 instance (4 OCPU / 24 GB, falling back to 2 / 12) with a 50 GB boot volume, which stays inside the Always Free limits.

## Secrets in OCI Vault (recommended)

Moves the secrets out of `/opt/cra/.env` into OCI Vault (Always Free); see [ADR 0008](../docs/adr/0008-oci-vault-secrets.md).

1. Create a vault `cra-vault` (Virtual, not Private) and in it a key `cra-secrets-key` (protection mode **Software**, AES 256): in the Console under Identity & Security → Vault, or in Cloud Shell:
   ```bash
   T=$OCI_TENANCY
   V=$(oci kms management vault create -c $T --display-name cra-vault --vault-type DEFAULT --wait-for-state ACTIVE --query data.id --raw-output)
   ME=$(oci kms management vault get --vault-id $V --query 'data."management-endpoint"' --raw-output)
   K=$(oci kms management key create -c $T --display-name cra-secrets-key --key-shape '{"algorithm":"AES","length":32}' --protection-mode SOFTWARE --endpoint $ME --wait-for-state ENABLED --query data.id --raw-output)
   echo "VAULT_ID=$V KEY_ID=$K COMPARTMENT_ID=$T"
   ```
2. Policies for the VM's dynamic group (`cra-a1-launcher` here). Permanent, read-only (`cra-vault-read`):
   `Allow dynamic-group cra-a1-launcher to read secret-bundles in tenancy where target.secret.name = /cra-*/`
   Temporary, only for setup and migration (`cra-vault-bootstrap`, delete it afterwards):
   `Allow dynamic-group cra-a1-launcher to manage secret-family in tenancy`,
   `Allow dynamic-group cra-a1-launcher to use vaults in tenancy`,
   `Allow dynamic-group cra-a1-launcher to use keys in tenancy`
3. On the VM:
   ```bash
   curl -fsSL https://raw.githubusercontent.com/deepeshchaudhary100/compliance-rag-agent/main/deploy/vault-setup.sh | sudo bash
   sudo /usr/local/bin/cra-vault-secrets push          # .env values -> Vault
   sudo /usr/local/bin/cra-vault-secrets status        # every secret should say "in vault"
   sudo /usr/local/bin/cra-vault-secrets strip         # fetch from Vault, then remove the secrets from .env
   cd /opt/cra && docker compose up -d --force-recreate app && curl -s localhost/healthz
   ```
4. Delete the `cra-vault-bootstrap` policy. From then on the VM can only read `cra-*` secrets.

Rotate a secret: add a new version in the Console (Identity & Security → Vault → cra-vault → Secrets), then `sudo /usr/local/bin/cra-vault-secrets fetch --force && docker compose up -d`.

## Admin password and authenticator codes

- **Forgot the admin password:** sign in on the site with the owner Google/GitHub account, open `/admin/forgot`, and a single-use link (30 minutes) goes to `OWNER_EMAIL`. The new password replaces `BASIC_AUTH_PASSWORD` from then on.
- **From the VM instead** (no email needed): `cd /opt/cra && sudo docker compose exec app python -m cra.access.admin_cli set-password`. It asks twice without echoing and stores only a hash. `... admin_cli status` shows what is in use.
- **Authenticator codes (2FA):** turn them on at `/admin/twofactor` (scan the QR with Google or Microsoft Authenticator, save the 8 recovery codes). The admin pages then ask for a code once per session (12 hours), and an email reset also needs a code or a recovery code. Lost the phone and the recovery codes: `... admin_cli disable-2fa`, then set it up again. The secret is encrypted with `SESSION_SECRET`; changing that secret turns codes off in effect, so run `disable-2fa` and enrol again after rotating it.

## Monitoring, alerts and backups

Apply [`infra/oci`](../infra/oci/README.md) (Terraform, Always Free resources), then install the timers on the VM:

```bash
curl -fsSL https://raw.githubusercontent.com/deepeshchaudhary100/compliance-rag-agent/main/deploy/ops-setup.sh | sudo bash
```

- `cra-health.timer` posts `health_up` (1/0) to OCI Monitoring every 5 minutes; alarms email you when it is 0 for 10 minutes or missing for 15.
- `cra-backup.timer` uploads a consistent copy of the SQLite databases, the embedding cache, approved publishers, retrieval tuning, the last eval results and the source PDFs the server cannot fetch again (PCI DSS and anything uploaded on `/admin/usage`) to Object Storage daily at 03:15 IST; a lifecycle rule keeps 14 days. The VM can create but not delete backups.
- Every scheduled cra-* unit (backup, eval, discovery, self-test, update, certificate, boot) emails the owner through the `cra-alerts` topic when it fails (`OnFailure=cra-failure@%n.service`, at most once per unit every 12 hours), and `cra-ops health` emails when the disk is 90% full. Same topic and policy as the alarms; nothing new to create in OCI.
- The same `cra-ops health` run writes `data/ops/health.json` (`deploy/health-snapshot.py`, installed as `cra-health-snapshot` by the config sync) and `/admin/usage` shows it under **System and infra health**: last result and next run of every cra-* job, disk, RAM and swap, the app container's image, health and last rollback, TLS days left, the A1 retry, the last good backup, and the last 24 hours of warnings and errors from the jobs and the app, grouped with counts. No SSH needed to see what failed. `sudo cra-ops snapshot` refreshes it by hand.
- **Where alerts go (all to `hello@vexibit.com`, never a personal inbox):** OCI alarms and every cra-* failure email go to the `cra-alerts` topic's subscription (`alert_email` in `infra/oci`; to change it, add a subscription for the new address in Console → Notifications → `cra-alerts`, confirm it, then delete the old one). The weekly report, discovery, document-refresh and crosswalk notices go to `REPORT_EMAIL` (default `hello@vexibit.com` in `docker-compose.yml`). Access requests and admin reset links go to `OWNER_EMAIL`. GitHub's own mail (Dependabot alerts, failed uptime or CI runs) goes to the GitHub account's notification email (Settings → Notifications).
- `.github/workflows/uptime.yml` checks `https://rag.vexibit.com/healthz` from outside every 30 minutes; a failed run emails the repository owner.

## Running the eval on the server

After the index is ready (`curl -s localhost/healthz` shows `"index_ready": true`):

```bash
cd /opt/cra
curl -fsSLo deploy-run-eval.sh https://raw.githubusercontent.com/deepeshchaudhary100/compliance-rag-agent/main/deploy/run-eval.sh
sudo bash deploy-run-eval.sh     # hybrid_rerank, model chain, Groq as judge
cat data/eval/results.md
```

Commit the better run as `eval/results.md` and `eval/results.json`; CI then gates every later change on `eval/thresholds.json`. Without SSH: run the **eval-sync** workflow (Actions tab), which downloads the server's latest valid run from `/api/eval/results`, checks it against the thresholds and prints both files in its log.

## SSH via Bastion (Windows, one command)

One-time setup on the laptop:

```powershell
# 1. OCI CLI (Oracle's installer; accept the defaults)
powershell -NoProfile -ExecutionPolicy Bypass -Command "iex ((New-Object System.Net.WebClient).DownloadString('https://raw.githubusercontent.com/oracle/oci-cli/master/scripts/install/install.ps1'))"
# 2. The script
curl.exe -fsSLo $HOME\bastion-ssh.ps1 https://raw.githubusercontent.com/deepeshchaudhary100/compliance-rag-agent/main/deploy/bastion-ssh.ps1
```

Then every time: `powershell -ExecutionPolicy Bypass -File $HOME\bastion-ssh.ps1`.
The first run asks for the bastion OCID and the VM's private IP (Terraform outputs
`bastion_id`, `vm_private_ip`) and opens the browser to sign in to OCI. It uses a
short-lived session token, not an API key, and reuses a Bastion session for up to 3 hours.
