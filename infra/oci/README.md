# OCI ops: alerts, backups, least-privilege policy

Everything here stays in OCI's Always Free tier: a Notifications topic with an email
subscription, three Monitoring alarms, a private Object Storage bucket with a 14-day
lifecycle rule, and two IAM policies.

| Resource | What it does |
| --- | --- |
| `cra-alerts` topic + email | where alarms go (confirm the email OCI sends first) |
| `cra-app-down` | `/healthz` failing for 10 minutes |
| `cra-no-heartbeat` | no health reports for 15 minutes (VM off, timer stopped) |
| `cra-memory-high` | VM memory above 90% for 15 minutes (only if `instance_ocid` is set) |
| `cra-backups` bucket | daily `.tar.gz` of the SQLite databases and the embedding cache |
| `cra-objectstorage-lifecycle` policy | lets Object Storage delete backups after 14 days |
| `cra-vm-runtime` policy | the VM may post `cra_app` metrics, create/read (not delete) backups, and publish to `cra-alerts` (the A1 launch email) |
| `craBastion` (if `instance_ocid` is set) | SSH through OCI Bastion, so port 22 can be closed to the internet |

Not managed here (they already exist): the VM, the `cra-a1-launcher` dynamic group,
`cra-vault`, its key and the `cra-vault-read` policy. Delete the temporary
`cra-vault-bootstrap` policy by hand once the Vault migration is done.

## Apply with Resource Manager (recommended, no keys on your laptop)

1. Console → Developer Services → Resource Manager → Stacks → Create stack.
2. "My configuration", upload this `infra/oci` folder (or a zip of it).
3. Fill in `alert_email` (and `instance_ocid` if you want the memory alarm);
   the tenancy and compartment are filled in for you.
4. Plan, check it only creates the resources above, then Apply.
5. Confirm the subscription email from OCI.
6. On the VM:

   ```bash
   curl -fsSL https://raw.githubusercontent.com/deepeshchaudhary100/compliance-rag-agent/main/deploy/ops-setup.sh | sudo bash
   sudo /usr/local/bin/cra-ops backup        # first backup now
   sudo /usr/local/bin/cra-ops list-backups
   ```

## Restore

```bash
cd /opt/cra && docker compose stop app
sudo /usr/local/bin/cra-ops restore daily/2026-12-12T214500Z.tar.gz
docker compose up -d app
```

Restore drills are worth doing once: a backup that has never been restored is a hope.

## SSH via Bastion

1. Console → Identity & Security → Bastion → `craBastion` → Create session →
   **SSH port forwarding session**, target IP = the VM's private IP (`vm_private_ip`
   output), port 22, and paste your **public** key (`ssh-keygen -y -f cra-vm.key`).
2. Copy the session's SSH command, or use (PowerShell, one line):

   ```powershell
   ssh -i $HOME\.ssh\cra-vm.key -o ProxyCommand="ssh -i $HOME\.ssh\cra-vm.key -W %h:%p -p 22 <SESSION_OCID>@host.bastion.ap-hyderabad-1.oci.oraclecloud.com" opc@<VM_PRIVATE_IP>
   ```

3. Once that works, change the VM subnet's security list rule for TCP 22 from
   `0.0.0.0/0` to `<bastion_private_ip>/32`. Direct SSH from the internet then stops;
   the web ports (80/443) are unchanged.

Sessions last up to 3 hours; create a new one when it expires. If you are ever locked
out, the Console's instance console connection still works.

## Load balancer + WAF (enable_lb = true)

1. On the VM, `cra-ops sync-cert` imports Caddy's certificate as OCI certificate
   `cra-tls` (the `cra-cert.timer` keeps it renewed).
2. Set `enable_lb = true` and `tls_certificate_ocid` to that certificate, apply.
   Output `lb_public_ip` is the address to point `rag.vexibit.com` at.
3. WAF: per-IP rate limit, scanner-path block, and the Recommended protection rules
   (SQL injection, XSS, ...) block on URL/query/headers; on request bodies they only log.
4. Origin lock: attach the `cra-vm` NSG (output `vm_nsg_id`) to the VM's VNIC, then
   remove the security list's 0.0.0.0/0 rules for 80/443. Only the load balancer
   (NSG `cra-lb`) can then reach Caddy; the VM's public IP no longer serves the site.
   Roll back by re-adding those two security list rules.

## Run Command (VM checks without SSH)

OCI Run Command sends a command to the VM's Oracle Cloud Agent; no SSH, no Bastion
session. What it may run as root is fixed by `/etc/sudoers.d/cra-run` (installed and
validated by `cra-ops sync-config`): `/usr/local/bin/cra-run` with one of `status`,
`logs`, `app-logs`, `start-eval`, `start-reindex`. Nothing free-form runs as root.

1. Apply this stack (the `cra-vm-runtime` policy lets this VM fetch commands sent to it).
2. Console → Compute → Instances → the VM → **Oracle Cloud Agent** tab → enable
   **Compute Instance Run Command** (once).
3. Console → the VM → **Run command** → Create, script:

   ```bash
   sudo /usr/local/bin/cra-run status
   ```

   The output shows in the console. From the OCI CLI on your laptop:

   ```powershell
   oci instance-agent command create --compartment-id <compartment> --timeout-in-seconds 120 `
     --target '{"instanceId": "<vm>"}' `
     --content '{"source": {"sourceType": "TEXT", "text": "sudo /usr/local/bin/cra-run status"}, "output": {"outputType": "TEXT"}}'
   ```
