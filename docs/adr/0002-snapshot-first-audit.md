# ADR 0002: Audit a configuration snapshot, not a live project

Status: accepted, 2026-12-11

## Context
The audit needs GCP configuration (firewall rules, IAM, buckets, service account keys). There is no GCP account for this project, and an agent with live cloud credentials is a risk in a public demo.

## Decision
The audit tool reads a JSON snapshot in a shape close to Cloud Asset Inventory exports. Findings come from deterministic Python rules, each mapped to control IDs. The model never decides what is a finding; it only explains findings and cites controls. The repo ships a deliberately misconfigured demo snapshot.

## Alternatives
- Live read-only GCP APIs: realistic, but needs an account and credentials on a public server.
- Let the model judge the configuration: flexible, but non-deterministic and open to prompt injection through resource names and descriptions.

## Consequences
Prompt injection hidden in a snapshot cannot remove findings, because the agent re-appends any finding its answer leaves out. A live mode can be added later behind the same `audit(snapshot)` interface by building the snapshot from Cloud Asset Inventory.
