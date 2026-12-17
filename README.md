# Compliance RAG Agent

[![ci](https://github.com/deepeshchaudhary100/compliance-rag-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/deepeshchaudhary100/compliance-rag-agent/actions/workflows/ci.yml)
[![uptime](https://github.com/deepeshchaudhary100/compliance-rag-agent/actions/workflows/uptime.yml/badge.svg)](https://github.com/deepeshchaudhary100/compliance-rag-agent/actions/workflows/uptime.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**An AI agent that answers compliance questions with checked citations from NIST, PCI DSS and RBI/NPCI rules, audits GCP configurations against 22 deterministic rules, drafts Terraform fixes, and blocks insecure Terraform in pull requests. It runs in production on Oracle Cloud's free tier, behind a load balancer and WAF.**

| | |
|---|---|
| **Live demo** | [rag.vexibit.com](https://rag.vexibit.com): example answers and the demo audit are open; asking the agent needs a Google or GitHub sign-in and owner approval |
| **Guardrail demo** | [PR #156](https://github.com/deepeshchaudhary100/compliance-rag-agent/pull/156): the GitHub Action blocking insecure Terraform, with inline one-click fixes (kept open on purpose) |
| **How it all works** | [`docs/SYSTEM_OVERVIEW.md`](docs/SYSTEM_OVERVIEW.md): every layer, tool, timer and decision |

![Demo: audit findings with draft Terraform fixes](docs/ui.png)

## Highlights

- **Grounded answers you can check.** Hybrid retrieval (BM25 + Gemini embeddings, reciprocal rank fusion, then a cross-encoder reranker) over chunks that keep their control IDs (`AC-6`, `PCI 8.3.6`). The agent may cite only chunks it retrieved in the same request; anything else is stripped. Answers not backed by the sources are labelled as general answers.
- **Tool-using agent.** Five tools: `search_controls`, `audit_gcp`, `propose_fix`, `map_control` (NIST CSF 2.0 and ISO 27001 crosswalk) and `web_search` (Gemini grounded with Google Search).
- **Never down because of one model.** A 10-model chain across Gemini and Groq: when one model is rate-limited or failing it sits out until its provider says it is back, and the next one answers. Every answer's trace names the model that gave it.
- **Prompt-injection resistant audit.** Findings come from code before the model runs, and any finding the model leaves out is appended. Four injection cases in the eval must pass for CI to go green.
- **Shift-left guardrail.** `cra-audit` and a GitHub Action audit `terraform show -json` in the CI runner and comment on the PR with mappings, file and line, one-click suggestions and SARIF for code scanning.
- **Runs itself.** Eight systemd timers on the VM deploy new images, rebuild the index, discover new documents, self-test and tune retrieval, run the eval, back up data and report health, with an email alert when a job fails.
- **Production edge.** OCI Load Balancer with WAF, VM reachable only from it, SSH only through OCI Bastion, secrets from OCI Vault, Caddy with a strict CSP, a read-only non-root container, and owner-only admin pages with an authenticator-app code.

## Architecture

```mermaid
flowchart LR
  user(["Browser, API client or MCP host"]) --> waf["OCI Load Balancer + WAF"]
  subgraph vm["Oracle Cloud VM: Docker Compose"]
    caddy["Caddy: TLS, CSP, SSE streaming"] --> api["FastAPI: auth, rate limits, request IDs"]
    api --> agent["Agent loop: citation check"]
    agent -->|search_controls| retr["Hybrid retriever"]
    retr --> bm25[("BM25")]
    retr --> chroma[("ChromaDB vectors")]
    retr --> rerank["FlashRank reranker"]
    agent -->|audit_gcp, propose_fix| rules["22 audit rules + Terraform fix drafts"]
    agent -->|map_control| xwalk[("NIST crosswalks")]
    api --> dbs[("SQLite: app, docs, ops")]
    timers["systemd timers: deploy, index, discover, eval, backup, health"] -.-> api
  end
  waf --> caddy
  agent -->|function calling| chain["10-model chain: Gemini + Groq"]
  agent -->|web_search| gsearch["Gemini + Google Search"]
  retr -->|query embeddings| emb["gemini-embedding-001"]
  sources[("NIST, PCI DSS, RBI, NPCI, cloud docs")] --> ingest["fetch, parse, chunk, embed"]
  ingest --> bm25
  ingest --> chroma
  ci["GitHub Actions: tests, eval gate, pip-audit, Trivy"] --> ghcr[("GHCR multi-arch image")]
  ghcr -->|pull-based deploy| vm
  pr["Pull request with Terraform"] --> guard["cra-audit GitHub Action"]
  guard -->|comments, suggestions, SARIF| pr
```

Request flow, sequence diagram and every component: [`docs/SYSTEM_OVERVIEW.md`](docs/SYSTEM_OVERVIEW.md). Design decisions: [`docs/adr/`](docs/adr) (14 ADRs).

## Tech stack

| Layer | Tools |
|---|---|
| Language and API | Python 3.12, FastAPI, Uvicorn, Pydantic, Server-Sent Events (`/api/chat/stream`) |
| LLMs | Gemini API (`google-genai`), OpenAI-compatible APIs over `httpx` (Groq), Gemma as last resort |
| Retrieval | `rank-bm25`, ChromaDB, `gemini-embedding-001`, reciprocal rank fusion, FlashRank (`ms-marco-MiniLM-L-12-v2`) |
| Corpus | `pypdf`, BeautifulSoup, YAML source and publisher registries (24 sources, 11 publishers) |
| Agent integrations | MCP server (`cra-mcp`), GitHub Action and CLI (`cra-audit`), SARIF |
| Data and auth | SQLite, Authlib (Google and GitHub OAuth), itsdangerous signed links, TOTP (Fernet-encrypted secrets), SHA-256 hashed API tokens |
| Infrastructure | Oracle Cloud (VM, Flexible Load Balancer, WAF, Bastion, Vault, Monitoring, Notifications, Object Storage), Terraform |
| Runtime and ops | Docker Compose, Caddy, systemd timers and path units, Bash, Resend SMTP |
| CI/CD and supply chain | GitHub Actions (SHA-pinned), `uv.lock`, Ruff, pytest, `pip-audit`, Trivy, Dependabot, GHCR (amd64 + arm64), OIDC deploy hook |
| Observability | structlog JSON logs with request IDs, per-request agent traces, Prometheus `/metrics`, OCI alarms, GitHub Actions uptime check |

## Evaluation

`python -m cra.eval.run` scores retrieval (recall@5, MRR), answers (faithfulness by an LLM judge, citation accuracy, refusals), audit detection and prompt-injection cases. CI fails if the committed results drop below [`eval/thresholds.json`](eval/thresholds.json).

Latest published run ([`eval/results.md`](eval/results.md), 14 Dec 2026, 37 answerable + 3 unanswerable questions):

| recall@5 | MRR | faithfulness | citation accuracy | refuses unanswerable | injection cases |
|---|---|---|---|---|---|
| 84% | 0.68 | 97% | 79% | 100% | 4/4 |

The golden set has since grown to 83 questions (80 answerable, 3 unanswerable) as new sources were added; the server's next full eval replaces these numbers.

## Quick start

```bash
cp .env.example .env    # add GEMINI_API_KEY; for local use set ALLOW_ANONYMOUS=true
make install
make fetch              # downloads the open sources into data/raw/
make ingest             # chunks and indexes them into data/index/
make run                # http://localhost:8000
```

The audit works without an API key or an index: open the UI and click **Use demo snapshot**. PCI DSS needs a manual download (licence click-through); see the [system overview](docs/SYSTEM_OVERVIEW.md#corpus).

## Documentation

| Document | What it covers |
|---|---|
| [`docs/SYSTEM_OVERVIEW.md`](docs/SYSTEM_OVERVIEW.md) | The whole system: agent, RAG and LLM pipeline, ops loops, infrastructure, CI/CD, data and auth, API, repo map |
| [`docs/architecture.md`](docs/architecture.md) | Short architecture diagram and chat request flow |
| [`docs/adr/`](docs/adr) | 14 architecture decision records |
| [`SECURITY.md`](SECURITY.md) | Threat model, controls and accepted risks |
| [`deploy/README.md`](deploy/README.md) | Deploying to an Oracle Cloud VM |
| [`infra/oci/README.md`](infra/oci/README.md) | Terraform for alarms, backups, load balancer, WAF and Bastion |
| [`guardrail/README.md`](guardrail/README.md) | Using the PR compliance guardrail in another repository |

## Data and licensing

No standard or regulation text is stored in this repository. [`sources.yaml`](sources.yaml) lists each source, its licence and how it is fetched. ISO 27001 and the CIS benchmark text are licensed and not included; only identifiers are mapped.

## Limitations

- The audit reads a snapshot (Terraform state or plan, Cloud Asset Inventory export), not a live GCP project.
- 22 rules cover part of the CIS GCP benchmark (no logging, KMS, DNS, GKE or org-level checks yet). Control mappings should be reviewed by an assessor before real use.
- Everything runs on free tiers, so answers slow down or fall back to lighter models when daily quotas run out.

## License

MIT. See [`LICENSE`](LICENSE).
