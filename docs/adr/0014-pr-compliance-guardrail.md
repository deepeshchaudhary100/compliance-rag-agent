# ADR 0014: Run the audit as a PR guardrail in the CI runner

Status: accepted, 2026-12-17

## Context
The audit finds misconfigurations in a snapshot after the fact. The cheapest place to catch
them is the pull request that introduces them, next to the line that does it. The agent's
server is a 1 GB VM on a free tier, so it must not take CI traffic.

## Decision
A `cra-audit` CLI and a composite GitHub Action (`guardrail/`) run the same deterministic rules
and fix templates on `terraform show -json` of a plan, inside the GitHub runner. The CLI adds
only what a PR needs: the Terraform address behind each finding (matched by resource type and
name, and by role for IAM), whether the plan changes it, the `.tf` file and line (following
local module sources), and NIST CSF/ISO mappings from NIST's crosswalk files fetched in the
runner and cached weekly. It reports through annotations and the job summary (no token needed)
and, when the token can write, one upserted summary comment plus inline review comments,
each posted once. It installs only `pydantic` and `httpx` (the `audit` extra) from `uv.lock`
with hashes.

Update, 2026-12-17: line-level fixes are posted as GitHub suggestions (`cra.audit.suggest`),
computed from the user's own `.tf` lines and only for rules where the change is safe and local;
and findings can also be sent to code scanning as SARIF through the REST upload endpoint (no
third-party action), with a run on `main` as the baseline.

## Alternatives
- Call the live server's `/api/audit` from CI: no install, but puts CI load and an access token
  on the VM, and fails when the VM is down.
- SARIF only: good UI, but needs GitHub Advanced Security on private repos and cannot carry
  multi-line fixes, so it is an optional extra next to the comments rather than the main output.
- Let a model review the diff: flexible, but non-deterministic and open to prompt injection
  through resource names (see ADR 0002).

## Consequences
A finding on an unchanged resource is not blamed on the PR (`only-changed`), and plans without
Google credentials work for the demo (`-refresh=false` and a placeholder token). Values known
only after apply are invisible to the plan, so the server-side snapshot audit stays useful for
what is actually deployed.
