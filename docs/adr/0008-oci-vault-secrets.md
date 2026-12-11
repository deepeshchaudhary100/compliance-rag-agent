# ADR 0008: Secrets in OCI Vault, read by the VM's instance principal

Status: accepted, 2026-12-11

## Context
Seven secrets (Gemini and Groq keys, basic-auth password, session secret, Google and GitHub OAuth client secrets, Resend SMTP key) lived in plaintext in `/opt/cra/.env` on the VM's disk, mode 600. Anyone with a copy of the boot volume, a backup or a stray `cat` had all of them, there was no record of who read them, and rotating one meant editing a file over SSH.

## Decision
- A Virtual Vault (`cra-vault`) in the home region with a software-protected AES-256 key (`cra-secrets-key`). Secrets and software keys are Always Free; nothing here is billed.
- Each secret is a Vault secret named `cra-<variable>` (for example `cra-gemini-api-key`).
- The VM reads them as itself (instance principal, dynamic group). Its policy is the narrowest that works: `read secret-bundles` for secrets named `cra-*` only. No API key, password or config file with credentials sits on the VM.
- `cra-vault-secrets fetch` writes them to `/run/cra/secrets.env`: RAM only (tmpfs), mode 600, gone on reboot. Docker Compose loads it after `.env`, so `.env` keeps only non-secret settings.
- `cra-update.service` fetches before every deploy. If a required secret cannot be read, the update stops and the running container is left as it was, instead of restarting without secrets. A fresh file (under 6 h) is reused, so the 1 GB VM does not start the OCI CLI seven times every 5 minutes.
- Migration is one-time: a temporary policy lets the VM `push` its `.env` values into the Vault (values go through a mode-600 temp file, never the command line), then `strip` removes them from `.env` and the temporary policy is deleted.
- Rotation: add a new secret version in the Vault, then `cra-vault-secrets fetch --force && docker compose up -d`. Every read is in the OCI Audit log.

## Alternatives
- Keep `.env`: simplest, but plaintext at rest and no audit trail.
- The app reads the Vault itself through the OCI Python SDK: no file at all, but a large dependency in the image and the app would depend on OCI to start, also in local development.
- Docker secrets or SOPS-encrypted files: encryption at rest, but the decryption key still has to live on the VM.
