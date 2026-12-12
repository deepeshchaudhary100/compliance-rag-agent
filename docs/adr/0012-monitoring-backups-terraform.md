# 0012: Monitoring, backups and Terraform on OCI's free tier

## Context

The app runs on one free VM. Until now nothing told the owner when it was down, and the
SQLite data (users, consents, documents, usage) and the embedding cache (days of free-tier
quota to rebuild) lived only on that VM's disk.

## Decision

- **Two health signals.** Inside: `cra-ops health` checks `/healthz` through Caddy and TLS
  on the VM every 5 minutes and posts `health_up` (1/0) to OCI Monitoring. Alarms fire on
  0 for 10 minutes, and on no data for 15 minutes (VM off, timer dead). Outside: a GitHub
  Actions schedule fetches the public URL every 30 minutes, which also catches DNS, TLS
  and network problems the VM cannot see.
- **Backups.** `cra-ops backup` takes SQLite online backups (consistent while the app is
  writing) plus the embedding cache, tars them and uploads one object per day. A
  lifecycle rule deletes objects after 14 days, which keeps usage far below the free
  Object Storage allowance. The index itself is not backed up: it is rebuilt from the
  cached embeddings.
- **Least privilege.** The VM's policy allows posting only the `cra_app` metric namespace,
  and only creating and reading objects in the backup bucket. It cannot delete or
  overwrite backups, so a compromised VM cannot destroy its own history.
- **Terraform** (`infra/oci`) describes the topic, subscription, alarms, bucket, lifecycle
  rule and policies. It is applied from OCI Resource Manager, so no API key sits on a
  laptop or in CI; CI only runs `fmt` and `validate`. Existing resources (VM, dynamic
  group, Vault) are left out rather than imported, so a mistaken apply cannot touch them.
- Everything is in OCI's Always Free tier; nothing here needs a paid upgrade.

## Consequences

- Alerts arrive by email; restore is one command, but needs a short app stop.
- Scheduled GitHub workflows pause after 60 days without repository activity.
