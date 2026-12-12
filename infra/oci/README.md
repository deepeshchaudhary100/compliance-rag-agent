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
| `cra-vm-runtime` policy | the VM may post `cra_app` metrics and create/read (not delete) backups |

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
