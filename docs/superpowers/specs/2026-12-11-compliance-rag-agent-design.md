# Compliance and Cloud-Security RAG Agent: Design

Date: 2026-12-11. Status: approved by Deepesh on 2026-12-11, including the additions from the hiring-signal research (hybrid retrieval, ablation, split metrics, tracing, injection tests).

Audience note: Deepesh targets SRE and senior cloud roles, so deployment, IaC and observability carry as much weight as RAG depth.

## Intent and why

Deepesh is a DevOps/Cloud engineer (GCP infrastructure, PCI-DSS, RBI IT guidelines, ISO 27001, SIEM) who is job hunting for SRE and senior cloud roles. He wants one AI/RAG agent project he can put on his resume. It should show AI skill and also show his real strength: cloud security and compliance. A generic "chat with a PDF" bot is the failure case, because every other resume has one.

The project: an agent that answers compliance questions with citations, audits a GCP configuration against those controls, and drafts the Terraform fix.

## Goals

1. Answer questions such as "What does PCI DSS require for SSH exposure, and what does that mean on GCP?" with cited passages from public documents.
2. Audit a GCP configuration snapshot (IAM, firewall rules, storage buckets) and report which controls fail, citing the control text.
3. For each failure, draft a Terraform fix as a diff. The agent never applies anything.
4. Ship an evaluation harness with numbers (retrieval hit rate, citation faithfulness, misconfiguration detection recall) that go in the README and on the resume.
5. Run on the Oracle Cloud VM through Docker Compose, with CI on GitHub Actions and a clean public repo (architecture diagram, README, short demo).

## Non-goals

- Live access to a real GCP project (Deepesh has no GCP account).
- Auto-applying fixes.
- Multi-user accounts, billing, scale.
- Training or fine-tuning models.

## Anti-goals (a failure even if it technically works)

- Answers without citations, or citations that do not support the answer.
- Copyrighted standard text committed to the repo (ISO 27001 is paid; its text stays out).
- A look-alike of a tutorial project with no security angle.
- Any path where the agent changes real infrastructure.

## Constraints

- No GCP account. Gemini Pro (consumer) does not include API access, so the LLM key comes from Google AI Studio's free tier. Rate limits apply.
- Host is an Oracle Cloud VM in Hyderabad (`instance-20261211-0137`, public IPv4, free-tier VCN). The VM shape (CPU/RAM) has not been checked yet.
- Public repo, so only public, redistributable inputs.
- Pre-existing language preference: Hinglish for casual chat with Deepesh. Repo and docs are in English.

## Approaches considered

LLM and embeddings:

1. Gemini API, free tier (chosen). Free, needs only a Google account, keeps the Google stack story. Cost: rate limits.
2. Claude API. Better tool-use reliability, small paid cost. Not chosen unless Deepesh has a key and prefers it.
3. Ollama with an open model on the VM. Free, but the VM may be too small and quality is lower. Not chosen.

GCP configuration source:

1. Snapshot mode (chosen). The audit tool reads exported config JSON in the same shape `gcloud asset` / Cloud Asset Inventory exports use. The repo includes a deliberately misconfigured sample project (open SSH to 0.0.0.0/0, a public bucket, an over-broad IAM role) so the demo has findings to catch.
2. Live mode. Same tool interface, calling GCP read-only APIs. Left as a config switch for when an account exists; not built now.

## Design

- Language and framework: Python, FastAPI, a small web UI (chat panel plus a findings table).
- Knowledge base: documents are fetched by a script from their public URLs, not committed. Chunked with section and control IDs kept as metadata, embedded with a Gemini embedding model, stored in Chroma (embedded, persistent volume).
- Sources (public only): RBI Master Direction on IT Governance, Risk, Controls and Assurance Practices, PCI DSS v4.x (free download), NIST SP 800-53 r5, and Google Cloud security documentation. NIST 800-53 overlaps ISO 27001 controls, so ISO-style questions are answered through it. The exact list and licence check happen at plan time.
- Agent: Gemini with three tools:
  - `search_controls(query)`: retrieval with citations.
  - `audit_gcp(snapshot)`: read-only rule checks over the snapshot, each rule linked to a control ID.
  - `propose_fix(finding)`: returns a Terraform diff as text.
- Retrieval: hybrid. BM25 (exact control IDs such as "Requirement 1.3.2") plus dense embeddings, fused with reciprocal rank fusion, then an optional reranker. Each stage can be switched off so an ablation can compare them.
- Guardrails: the agent must cite or say it does not know; `propose_fix` output is text only; no tool has write access anywhere. Snapshot content is treated as data, never as instructions.
- Evaluation: a golden set of about 40 questions with expected controls, plus the sample project's known misconfigurations. Retrieval and generation are measured separately: context recall@k and MRR for retrieval; faithfulness (cited text supports the answer) and citation accuracy for generation; detection recall and precision for the audit. A small prompt-injection set (3-4 cases hidden in snapshot fields). An ablation table (dense only, hybrid, hybrid + rerank) goes in the README. Runs in CI.
- Observability: structured JSON logs with a request ID, per-stage latency and token counts, and a trace view per request. Fits the SRE story.
- Write-ups: short ADRs for the main choices and a "what broke" section in the README.
- Deployment: Docker Compose on the OCI VM; open ports 80/443 in the VCN security list; reverse proxy with TLS if a domain is available, otherwise HTTP behind basic auth; per-IP rate limiting so the free API key is not drained. Secrets in an env file on the VM, never in the repo.
- Repo: GitHub Actions for lint, tests, eval, and image build; README with architecture diagram, eval table and demo GIF.

## My calls (not yet agreed with Deepesh)

- Chroma instead of pgvector, because the VM size is unknown and Chroma is lighter. Revisit after the shape check.
- Documents fetched by script rather than stored, to avoid redistributing them.
- Snapshot-first audit, live GCP deferred.
- Basic auth plus rate limiting on the public endpoint.

## Left to the builder

Chunk sizes, prompt wording, UI layout, the exact rule list for `audit_gcp`, and which free reverse-proxy option to use.

## Open items

- Deepesh to create a Google AI Studio API key.
- Check the VM shape and OS before the plan is written.
- Whether a domain name is available for TLS.
