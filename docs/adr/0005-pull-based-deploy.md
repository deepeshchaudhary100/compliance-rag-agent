# ADR 0005: Pull-based deployment

Status: accepted, 2026-12-11

## Context
CI builds and scans a multi-arch image and publishes it to GHCR from `main`. Something has to get that image onto the Oracle Cloud VM.

## Decision
The VM pulls. A systemd timer (`deploy/systemd/cra-update.timer`) runs `docker compose pull` and `docker compose up -d` every five minutes; Compose recreates the container only when the image changed. CI holds no SSH key and no server credentials.

## Alternatives
- CI pushes over SSH: needs a private key in GitHub and port 22 reachable from GitHub's changing runner IPs, which is exactly the "SSH open to the internet" finding this project's audit flags.
- Watchtower or a GitOps agent: more moving parts for one service.

## Consequences
Deploys land within about five minutes of a merge to `main`. Rolling back means pinning `IMAGE_TAG` to an earlier commit SHA in `/opt/cra/.env`. SSH stays limited to the owner's IP.
