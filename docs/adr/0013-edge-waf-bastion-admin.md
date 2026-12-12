# 0013: Load balancer with WAF, origin lock, Bastion SSH and owner-only admin

## Context

The VM answered on its public IP for HTTP, HTTPS and SSH. Anything in front of it
(rate limits, scanner blocks, SQL injection filters) could be skipped by going to the IP,
and SSH was open to the internet. The admin pages were protected by one shared basic-auth
password, which a browser remembers with no way to sign out.

## Decision

- **Edge.** A free flexible load balancer (10 Mbps) holds the public IP the domain points
  to, with the free OCI WAF attached: a per-IP rate limit, a block on scanner paths
  (dotfiles, `/wp-`, `/phpmyadmin`, `/cgi-bin`), the Recommended protection rules and
  extra SQL injection checks, blocking on URL, query and headers. On request bodies the
  rules only log, because uploaded policies and snapshots legitimately look like SQL.
- **TLS.** Caddy still obtains the Let's Encrypt certificate (HTTP-01 through the load
  balancer). A daily `cra-ops sync-cert` imports it into OCI Certificates, which the
  load balancer's HTTPS listener uses; the load balancer re-encrypts to Caddy.
- **Origin lock.** Network security groups let only the load balancer reach the VM on
  80/443. The subnet's security list keeps ICMP and SSH from the Bastion's private IP
  only, so the VM's own public IP serves nothing.
- **SSH through OCI Bastion.** `deploy/bastion-ssh.ps1` signs in with a short-lived OCI
  CLI token (browser login, no API key on the laptop), opens or reuses a port-forwarding
  session (up to 3 hours, cached locally so repeat commands skip the CLI) and connects
  with the SSH key that never leaves the laptop. Each step prints with its timing, and
  `-Debug` adds the CLI's debug output and `ssh -v`.
- **Admin pages** (`/admin`, `/admin/usage`, `/metrics`) need two things: a Google or
  GitHub sign-in whose email is in `ADMIN_EMAILS` (default `OWNER_EMAIL`), then the
  basic-auth password. Anyone else gets an owner sign-in page and never a password
  prompt to guess at. Sign out ends the session, which closes admin even when the
  browser still remembers the password. `ADMIN_EMAILS` is separate from `OWNER_EMAIL`
  because the mailbox that receives alerts need not be a Google or GitHub login.

## Consequences

- One more hop and two more managed services, all in the Always Free tier.
- Certificate renewal depends on the sync timer; the alarm on `/healthz` through the
  load balancer catches a failure.
- Bastion sessions take about 30 seconds to create, so the first SSH command of a session
  is slow. Tailscale is the planned addition for quick interactive shells.
- An admin locked out of OAuth can set `ADMIN_OWNER_SESSION=false` in the VM's `.env`
  over SSH.
