# System overview

Everything that makes up the Compliance RAG Agent, layer by layer: the agent and its tools, the RAG and LLM pipeline, the guardrail, evaluation, the jobs that keep it running, the infrastructure, CI/CD, data and auth, the API and a map of the repository. Each section links to the code or config that defines it. Design decisions are in [`adr/`](adr).

**Contents:** [At a glance](#at-a-glance) · [Component diagram](#component-diagram) · [Chat request flow](#chat-request-flow) · [Agent and tools](#agent-and-tools) · [Corpus](#corpus) · [Index and retrieval](#index-and-retrieval) · [LLM layer](#llm-layer) · [GCP audit](#gcp-audit) · [PR compliance guardrail](#pr-compliance-guardrail) · [NIST crosswalks](#nist-crosswalks) · [Evaluation and self-learning](#evaluation-and-self-learning) · [Ops loops](#ops-loops-systemd) · [Infrastructure and edge security](#infrastructure-and-edge-security) · [CI/CD and supply chain](#cicd-and-supply-chain) · [Data and auth](#data-and-auth) · [API](#api) · [MCP server](#mcp-server) · [Repository map](#repository-map) · [What broke and what I changed](#what-broke-and-what-i-changed)

## At a glance

| Layer | What it is | Where |
|---|---|---|
| Agent | Tool-calling loop (up to 6 steps) with citation enforcement | [`src/cra/agent/`](../src/cra/agent) |
| Tools | `search_controls`, `audit_gcp`, `propose_fix`, `map_control`, `web_search` | [`agent/tools.py`](../src/cra/agent/tools.py) |
| Retrieval | BM25 + dense (ChromaDB, `gemini-embedding-001`), RRF (k = 60), FlashRank reranker | [`retrieval/hybrid.py`](../src/cra/retrieval/hybrid.py), [`index/store.py`](../src/cra/index/store.py) |
| Models | 10-model chain across Gemini and Groq with per-model cooldowns | [`llm/`](../src/cra/llm), [`docker-compose.yml`](../docker-compose.yml) |
| Corpus | 24 sources in [`sources.yaml`](../sources.yaml), 11 trusted publishers in [`publishers.yaml`](../publishers.yaml) | [`corpus/`](../src/cra/corpus) |
| Audit | 30 deterministic GCP rules, Checkov and Trivy results mapped to the same frameworks, Terraform fix drafts | [`audit/`](../src/cra/audit) |
| Guardrail | `cra-audit` CLI and GitHub Action, one-click suggestions, SARIF | [`guardrail/`](../guardrail), [`audit/guardrail.py`](../src/cra/audit/guardrail.py) |
| Eval | 83-question golden set, 4 injection cases, CI quality gate | [`eval/`](../eval), [`eval/run.py`](../src/cra/eval/run.py) |
| Ops | 8 systemd timers, 2 path units, a boot unit and a failure-alert template | [`deploy/systemd/`](../deploy/systemd) |
| Infrastructure | OCI VM, Flexible Load Balancer + WAF, Bastion, Vault, Monitoring, Object Storage | [`infra/oci/`](../infra/oci), [`deploy/`](../deploy) |
| Edge | Caddy (TLS, security headers, SSE flushing) in Docker Compose | [`Caddyfile`](../Caddyfile) |
| Data | SQLite (`app.db`, `docs.db`, `ops.db`, admin databases), Chroma and BM25 index files | [`access/store.py`](../src/cra/access/store.py), [`ops/store.py`](../src/cra/ops/store.py) |
| CI/CD | GitHub Actions: lint, tests, Terraform checks, offline eval, eval gate, `pip-audit`, Trivy, multi-arch image, OIDC deploy hook | [`.github/workflows/`](../.github/workflows) |

## Component diagram

[`architecture.png`](architecture.png) shows the same system as a cloud architecture diagram drawn in Eraser.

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
    agent -->|audit_gcp, propose_fix| rules["30 audit rules, Checkov/Trivy results, Terraform fix drafts"]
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

## Chat request flow

```mermaid
sequenceDiagram
  autonumber
  participant B as Browser
  participant E as Load balancer + WAF, Caddy
  participant A as FastAPI
  participant G as Agent
  participant R as Hybrid retriever
  participant M as Model chain
  B->>E: POST /api/chat/stream
  E->>A: forwarded, client IP from the trusted proxy
  A->>A: session or token, daily limit, answer cache
  A->>G: question, optional snapshot, user's documents
  G->>G: run audit rules first if a snapshot is attached
  loop up to 6 steps
    G->>M: messages + tool schemas
    M-->>G: tool call or final answer
    G->>R: search_controls(query)
    R-->>G: top chunks with control IDs
    A-->>B: step event (SSE)
  end
  G->>G: keep only citations retrieved in this request, append missed findings
  A-->>B: answer event with citations, findings, fixes, crosswalk, trace
```

1. The UI posts the question to `/api/chat/stream` (or `/api/chat` for a single JSON response). The stream sends a `step` event as the agent works and a comment line every 10 seconds so the load balancer keeps a quiet connection open; Caddy proxies this path with `flush_interval -1` and without gzip so events are not held back.
2. The API checks the caller (approved signed-in user, personal API token or the owner's basic auth), the daily limit and the answer cache. Identical questions with no snapshot and no personal documents are answered from the cache, keyed on the index version.
3. If a snapshot is attached, the audit rules run before the model, and the findings go into the prompt as data.
4. The agent calls the model with the tool schemas. Every tool call and model call is timed and recorded in a trace logged with the request ID.
5. The answer keeps only citations to chunks retrieved in this request (grouped citations are split and checked one by one). In `grounded` mode text with no valid citation becomes "I don't know based on the indexed sources"; in `open` mode (the default) it is labelled "General answer, not from the indexed standards". Any finding (rule and resource) the model left out is appended.
6. Each citation card shows the sentence of the chunk that supports the answer ([`agent/highlight.py`](../src/cra/agent/highlight.py)), and cited or flagged controls carry their CSF 2.0 and ISO 27001 crosswalk.

Timeouts: 45 s for `/api/chat` (the load balancer cuts at 60 s) and 150 s for the stream.

## Agent and tools

[`agent/agent.py`](../src/cra/agent/agent.py) runs a tool-calling loop of at most 6 steps. All tools are read-only:

| Tool | What it does |
|---|---|
| `search_controls` | Hybrid search over the indexed standards and, for a signed-in user, their own uploaded documents |
| `audit_gcp` | Runs the 30 audit rules over the attached snapshot, plus any Checkov or Trivy results it carries |
| `propose_fix` | Drafts a Terraform block for one finding (text only, never applied) |
| `map_control` | Returns a citable NIST crosswalk entry: SP 800-53 to CSF 2.0 and ISO/IEC 27001:2022 |
| `web_search` | A separate Gemini call grounded with Google Search for facts the index cannot know; results are cited with their URLs and treated as untrusted data. Off with `WEB_SEARCH_ENABLED=false` |

Gemini does not allow search grounding and function calling in one request, which is why `web_search` is its own call.

## Corpus

- **Sources.** [`sources.yaml`](../sources.yaml) lists 24 sources with their licence and fetch method: NIST SP 800-53 Rev. 5, PCI DSS v4, RBI IT governance and payments directions (PPIs, payment aggregators, digital payment security, payment system cyber resilience), NPCI's public UPI and NETC FASTag documents, Google Cloud, AWS and Azure security docs, Microsoft Sentinel, Kubernetes and OpenShift, Terraform, microservices design, NIST SP 800-204D, DORA capabilities, OWASP API and LLM Top 10s, NIST AI RMF, MLOps on Google Cloud and NVIDIA AI infrastructure.
- **Fetch and parse.** [`corpus/fetch.py`](../src/cra/corpus/fetch.py) downloads public sources and refuses pages that are not what they claim to be (for example an HTML error page instead of a PDF). [`corpus/parse.py`](../src/cra/corpus/parse.py) turns PDF and HTML into text with `pypdf` and BeautifulSoup.
- **Chunking.** [`corpus/chunk.py`](../src/cra/corpus/chunk.py) splits documents into chunks that keep their control ID and section heading, using a per-source ID pattern, and skips table-of-contents lines.
- **Licensed sources.** PCI DSS needs a licence click-through, so it is downloaded by hand (`data/raw/pci-dss-v4.pdf`) or uploaded by the owner on `/admin/usage`. No standard text is committed ([ADR 0004](adr/0004-no-standard-text-in-repo.md)).
- **Discovery.** [`corpus/discover.py`](../src/cra/corpus/discover.py) checks the 11 trusted publishers daily: https only on their own domains, `robots.txt` respected, requests spaced out. Open documents are downloaded and indexed on the next hourly run; licensed ones are only watched. New publishers are proposed to the owner by email and added only by the owner's click ([`corpus/proposals.py`](../src/cra/corpus/proposals.py)).
- **Refresh.** [`corpus/refresh.py`](../src/cra/corpus/refresh.py) keeps the PDFs in `sources.yaml` current, and [`corpus/reindex.py`](../src/cra/corpus/reindex.py) decides when the index's inputs changed.

## Index and retrieval

- **Indexes.** [`index/store.py`](../src/cra/index/store.py) keeps a ChromaDB collection (dense) and a BM25Okapi index (keyword) over the same chunks. The BM25 text includes the control ID so a query for `AC-6` matches exactly.
- **Embeddings.** `gemini-embedding-001`. Ingest sizes batches by tokens and paces them under the free tier's per-minute limit (`EMBED_TOKENS_PER_MINUTE`, default 25,000), caches every batch and resumes where a quota stop left off. The app keeps serving the previous index while a rebuild runs.
- **Hybrid search.** [`retrieval/hybrid.py`](../src/cra/retrieval/hybrid.py): BM25 and dense rankings are fused with reciprocal rank fusion (k = 60), then reranked by a FlashRank cross-encoder: `ms-marco-MiniLM-L-12-v2`, or the smaller `ms-marco-TinyBERT-L-2-v2` on VMs with less than 2 GB of RAM. Modes `dense`, `hybrid` and `hybrid_rerank` (default) exist for the eval ablation ([ADR 0001](adr/0001-hybrid-retrieval.md)).
- **Tuning.** Retrieval settings live in `data/tuning.json` ([`retrieval/tuning.py`](../src/cra/retrieval/tuning.py)); the self-test may change them (see [Evaluation](#evaluation-and-self-learning)).
- **Your own documents.** Approved users can upload up to 5 policies or runbooks (PDF, .txt, .md), stored and embedded in `docs.db` and searched next to the standards. Isolation is by construction: every row carries the owner's user ID, every query filters on it, no route accepts a user ID from the client, and tests check that another user cannot list, search, read or delete ([ADR 0009](adr/0009-tenant-documents.md)).
- **Embedding A/B.** [`scripts/embed_ab.py`](../scripts/embed_ab.py) compares Gemini embeddings with a local CPU model (bge-small via fastembed).

## LLM layer

- **Providers.** [`llm/gemini.py`](../src/cra/llm/gemini.py) (Google AI Studio) and [`llm/openai_compat.py`](../src/cra/llm/openai_compat.py), one adapter for any OpenAI-compatible API (Groq by default; OpenRouter, Cerebras or OpenAI also work). Embeddings and web search stay on Gemini ([ADR 0006](adr/0006-multi-provider-chat.md)).
- **Model chain.** `MODEL_CHAIN` in [`docker-compose.yml`](../docker-compose.yml) lists 10 models, best first:

  | # | Provider | Model |
  |---|---|---|
  | 1 | Gemini | `gemini-4-hydrogen` |
  | 2 | Gemini | `gemini-3.8-flash` |
  | 3 | Gemini | `gemini-3.6-flash` |
  | 4 | Gemini | `gemini-3-flash-preview` |
  | 5 | Groq | `openai/gpt-oss-120b` |
  | 6 | Groq | `qwen/qwen3.8-27b` |
  | 7 | Gemini | `gemini-3.5-flash-lite` |
  | 8 | Gemini | `gemini-3.1-flash-lite` |
  | 9 | Groq | `openai/gpt-oss-20b` |
  | 10 | Gemini | `gemma-4-31b-it` (no tools: answers from general knowledge, labelled as such) |

- **Failover.** [`llm/failover.py`](../src/cra/llm/failover.py) is an ordered chain with a circuit breaker per member. On a 429 or 5xx a model sits out until its provider's reset time, or 60 s (`FAILOVER_COOLDOWN_S`) when none is given, and the next model answers. A daily-quota 429 skips retry waits, and a 404 (retired model) counts as unavailable. Cooldowns are shared between the app, the eval and the example builder through `ops.db`. An invalid key fails loudly instead of switching provider.
- **Separate chains for batch work.** `BATCH_MODEL_CHAIN` drives the eval and the public example answers. While an eval runs or is paused, user chat uses only `EVAL_RESERVE_MODEL` (`gemma-4-31b-it`), so the strong models' small daily quotas go to the eval.
- **Groq request size.** Retrieved passages are shortened so a request stays under `OPENAI_COMPAT_MAX_INPUT_TOKENS` (6,000), because Groq's free tier refuses requests bigger than a model's tokens-per-minute limit.
- **Free tier only.** The Gemini key's Google project has no billing account, so a used-up quota returns 429, never a charge.

## GCP audit

The rules are deterministic Python ([`audit/rules.py`](../src/cra/audit/rules.py)); the model never decides a finding ([ADR 0002](adr/0002-snapshot-first-audit.md)). Input to `/api/audit` and the chat can be:

- `terraform show -json` of a state or a plan (child modules are read);
- a Cloud Asset Inventory export (`gcloud asset export --content-type=resource` and `--content-type=iam-policy`, newline-delimited JSON, or `gcloud asset list --format=json`);
- a Checkov (`-o json`) or Trivy (`config -f json`) report (see [Scanner results](#scanner-results-checkov-and-trivy));
- this project's own snapshot JSON ([`samples/gcp_snapshot_demo.json`](../samples/gcp_snapshot_demo.json)).

Exports are read as data only and converted to the snapshot form ([`audit/importers.py`](../src/cra/audit/importers.py)); uploads are limited to 2 MB. Control IDs are NIST SP 800-53 Rev. 5, PCI DSS v4.0 where it applies, and the recommendation number in the CIS Google Cloud Platform Foundation Benchmark v3.0.0 (titles are our own wording; the benchmark text is licensed and not included).

| Rule | Checks | Severity | Controls |
|---|---|---|---|
| GCP-FW-001 | SSH open to the internet | high | SC-7, AC-17, PCI 1.3.1, CIS GCP 3.6 |
| GCP-FW-002 | RDP open to the internet | high | SC-7, AC-17, PCI 1.3.1, CIS GCP 3.7 |
| GCP-GCS-001 | Publicly readable bucket | high | AC-3, AC-6, PCI 7.2.1, CIS GCP 5.1 |
| GCP-GCS-002 | Bucket without uniform bucket-level access | low | AC-3, CIS GCP 5.2 |
| GCP-IAM-001 | Basic owner/editor role granted | medium | AC-6, PCI 7.2.2, CIS GCP 1.5 |
| GCP-IAM-002 | User-managed key older than 90 days | medium | IA-5, PCI 8.3.9, CIS GCP 1.7 |
| GCP-IAM-003 | Service account with an admin role | high | AC-6, PCI 7.2.2, CIS GCP 1.5 |
| GCP-IAM-004 | Service Account User or Token Creator granted on the project | medium | AC-6, AC-5, CIS GCP 1.6 |
| GCP-IAM-005 | Service account has user-managed keys | low | IA-5, CIS GCP 1.4 |
| GCP-NET-001 | Default network exists | medium | SC-7, CM-7, CIS GCP 3.1 |
| GCP-NET-002 | Subnet without VPC flow logs | low | AU-12, SI-4, PCI 10.2.1, CIS GCP 3.8 |
| GCP-VM-001 | VM uses the default compute service account | medium | AC-6, CIS GCP 4.1 |
| GCP-VM-002 | Default service account with full Cloud API access | high | AC-6, CIS GCP 4.2 |
| GCP-VM-003 | Serial port access enabled | medium | AC-17, CIS GCP 4.5 |
| GCP-VM-004 | IP forwarding enabled | medium | SC-7, CIS GCP 4.6 |
| GCP-VM-005 | Shielded VM secure boot off | low | SI-7, CIS GCP 4.8 |
| GCP-VM-006 | VM has a public IP address | medium | SC-7, PCI 1.4.1, CIS GCP 4.9 |
| GCP-SQL-001 | Cloud SQL accepts connections without SSL | medium | SC-8, PCI 4.2.1, CIS GCP 6.4 |
| GCP-SQL-002 | Cloud SQL authorizes the whole internet | high | SC-7, PCI 1.3.1, CIS GCP 6.5 |
| GCP-SQL-003 | Cloud SQL has a public IP | medium | SC-7, CIS GCP 6.6 |
| GCP-SQL-004 | Cloud SQL automated backups off | medium | CP-9, CIS GCP 6.7 |
| GCP-BQ-001 | Publicly accessible BigQuery dataset | high | AC-3, PCI 7.2.1, CIS GCP 7.1 |
| GCP-BQ-002 | BigQuery dataset without a default customer-managed key | low | SC-12, SC-28, CIS GCP 7.3 |
| GCP-GCS-003 | Bucket without a customer-managed key | low | SC-12, SC-28 |
| GCP-SQL-005 | Cloud SQL disk without a customer-managed key | low | SC-12, SC-28 |
| GCP-KMS-001 | KMS key not rotated within 90 days (symmetric keys only) | medium | SC-12, PCI 3.7.4, CIS GCP 1.10 |
| GCP-GKE-001 | GKE Workload Identity off | medium | AC-6, IA-5 |
| GCP-GKE-002 | GKE Shielded nodes off | medium | SI-7 |
| GCP-GKE-003 | GKE control plane open to the internet (no authorized networks, or 0.0.0.0/0) | high | SC-7, AC-17, PCI 1.3.1 |
| GCP-GKE-004 | GKE NetworkPolicy enforcement off (Dataplane V2 counts as on) | medium | SC-7, AC-4 |

Autopilot clusters are skipped by GKE-001, 002 and 004, which Autopilot enforces itself. GKE has its own CIS benchmark, which is not cited; the CMEK rules for buckets and Cloud SQL have no CIS GCP recommendation.

### Scanner results (Checkov and Trivy)

[`audit/scanners.py`](../src/cra/audit/scanners.py) reads Checkov and Trivy misconfiguration reports (failed checks only) and [`audit/scanner_map.py`](../src/cra/audit/scanner_map.py) maps them:

| | Checkov GCP checks | Trivy GCP checks |
|---|---|---|
| Same test as a native rule (takes its controls and severity; folded into the native finding when a plan is audited too) | 26 | 21 |
| In a family with a clear NIST home (public access AC-3/AC-6, unrestricted ingress SC-7, customer-managed keys SC-12/SC-28, audit logging AU-2/AU-12, node integrity SI-7, ...) | 129 | 44 |
| Not mapped (still reported) | 31 | 10 |
| Total (Checkov 3.4.17, trivy-checks Dec 2026) | 186 | 75 |

CSF 2.0 and ISO 27001 follow from the NIST crosswalk, as for native findings. Scanner findings point at the `.tf` block the scanner named (only files inside the repository) and carry the tool's documentation link instead of a draft fix of ours.

**Fix drafts.** [`audit/fixes.py`](../src/cra/audit/fixes.py) drafts a Terraform block per finding (for example an IAP-only firewall rule or `public_access_prevention = "enforced"`). Snapshot strings are escaped before they are placed in HCL, and CI checks the drafts with `terraform fmt`.

**Prompt injection.** Findings are computed before the model runs and passed to it as data. If the answer leaves a finding out, the agent appends it; uncited text not about the findings is replaced with "I don't know". The eval has injection cases with instructions hidden in a bucket name, an IAM member and the question itself.

## PR compliance guardrail

The same rules run in a pull request, before `terraform apply`, with no load on the server ([ADR 0014](adr/0014-pr-compliance-guardrail.md)):

- **CLI.** `cra-audit check plan.json` ([`audit/cli.py`](../src/cra/audit/cli.py)) audits `terraform show -json` output on any machine; install with the `[audit]` extra. `--scan checkov.json` (repeatable) adds Checkov or Trivy results, and a scanner report also works as the only input.
- **GitHub Action.** [`guardrail/action.yml`](../guardrail/action.yml) posts one summary comment (kept up to date), inline review comments on the changed `resource` blocks, annotations, and fails the check at the chosen severity (`fail-on`: high, medium, low or never). Only resources the plan creates, updates or replaces are reported (`only-changed`).
- **One-click fixes.** Where the fix changes the flagged lines, the inline comment is a GitHub `suggestion` block the author can commit with one click ([`audit/suggest.py`](../src/cra/audit/suggest.py)); otherwise it carries a draft HCL fix.
- **SARIF.** A SARIF report is always written and can be uploaded to GitHub code scanning.
- **Mappings.** With `crosswalk: true` each finding shows its NIST CSF 2.0 and ISO 27001 mappings (downloaded from NIST in the runner, cached weekly).
- **Demo.** [`examples/guardrail`](../examples/guardrail) is planned offline by [`guardrail-demo.yml`](../.github/workflows/guardrail-demo.yml); [PR #156](https://github.com/deepeshchaudhary100/compliance-rag-agent/pull/156) shows the result and stays open on purpose.

Inputs and usage from another repository: [`guardrail/README.md`](../guardrail/README.md).

## NIST crosswalks

SP 800-53 Rev. 5 controls are mapped to CSF 2.0 subcategories and ISO/IEC 27001:2022 clauses and Annex A controls using two NIST-published mappings: the CSF 2.0 informative references from the Cybersecurity and Privacy Reference Tool (only its SP 800-53 references are kept) and NIST's SP 800-53 Rev. 5 to ISO/IEC 27001:2022 OLIR workbook. Only identifiers are stored, no ISO text, and no PCI DSS or CIS mapping (both are licensed).

[`scripts/crosswalk.py`](../scripts/crosswalk.py) builds `data/crosswalk.json` on first start and then weekly. It tries the URL that worked last time, then the known one, then links on NIST's index pages, and uses a file only if it parses into a full mapping; otherwise it keeps the previous file, emails the owner and retries the next day. An enhancement without its own mapping uses its base control's (`via`). The `map_control` tool, the `crosswalk` block in chat and audit responses, and `GET /api/crosswalk/{control}` all read this file.

## Evaluation and self-learning

| Piece | What it does |
|---|---|
| Golden set | [`eval/golden.jsonl`](../eval/golden.jsonl): 83 questions, 80 answerable (with expected source and control IDs) and 3 unanswerable |
| Injection cases | [`eval/injection.jsonl`](../eval/injection.jsonl): 4 prompt-injection cases against the audit |
| Metrics | recall@5 and MRR (retrieval), faithfulness (an LLM judge checks each sentence against the cited chunk), citation accuracy, refusal rate on unanswerable questions, latency, audit detection precision and recall, injection pass rate ([`eval/metrics.py`](../src/cra/eval/metrics.py)) |
| Real eval | Runs on the server against the live index through `BATCH_MODEL_CHAIN`, with a cheap judge on its own quota. It checkpoints each scored question, so a quota stop pauses it and the next hour resumes. Due when there are no results, after a rebuild, after a fallback to BM25, or after 7 days ([`deploy/run-eval.sh`](../deploy/run-eval.sh)) |
| Quality gate | CI runs [`scripts/eval_gate.py`](../scripts/eval_gate.py) on the committed [`eval/results.json`](../eval/results.json) against [`eval/thresholds.json`](../eval/thresholds.json): recall@5 ≥ 0.70, MRR ≥ 0.50, faithfulness ≥ 0.80, citation accuracy ≥ 0.70, refusal ≥ 0.70, audit recall 1.0, every injection case passes. Lowering a threshold is a visible diff in review |
| Offline eval | CI also runs the whole pipeline with deterministic fakes ([`llm/fakes.py`](../src/cra/llm/fakes.py)) and gates it on [`eval/thresholds-offline.json`](../eval/thresholds-offline.json), which catches a broken pipeline on every PR |
| Self-test | [`eval/selftest.py`](../src/cra/eval/selftest.py) samples chunks, has a cheap model write one question per chunk (the chunk is the right answer, so nobody labels anything), scores retrieval settings on them, and adopts the best only if the golden set does not get worse |
| Learning report | [`eval/weekly_report.py`](../src/cra/eval/weekly_report.py) emails the owner what discovery found, what the self-test measured and tuned, the latest eval, and how chat went, at most once a week |

To compare chat providers, run the eval once per provider with a fixed judge: `python -m cra.eval.run --chat-provider gemini --out data/eval-gemini.md` and `--chat-provider openai_compat --out data/eval-groq.md`.

## Ops loops (systemd)

All units are in [`deploy/systemd/`](../deploy/systemd) and are installed by the setup scripts in [`deploy/`](../deploy). Jobs that touch the index share one lock, so discovery never writes raw files while a rebuild reads them. Times are UTC (IST = UTC + 5:30).

| Unit | Schedule | What it does |
|---|---|---|
| `cra-update.timer` | every 5 min | `cra-ops update`: fetch secrets, sync config, pull the image, restart if it changed. A new image not healthy within about 3 minutes is rolled back and its digest remembered so it is not pulled again |
| `cra-deploy.path` | when `data/deploy-request` changes | Starts `cra-update.service` at once when CI's OIDC-verified deploy hook asks |
| `cra-eval.timer` | hourly at :20 | In order: rebuild the index if its inputs changed, rebuild the example answers if due, refresh the crosswalk if a week old, run the eval if due |
| `cra-reindex.path` | when the owner uploads a source or presses a button on `/admin/usage` | Starts `cra-eval.service` straight away |
| `cra-discover.timer` | daily 22:40 | Checks the trusted publishers for new and changed documents (HTTP only, no model quota) |
| `cra-selftest.timer` | daily 09:10 | Runs the self-test when the index changed or the last run is a week old, then the weekly learning report |
| `cra-backup.timer` | daily 21:45 (03:15 IST) | `.tar.gz` of the SQLite databases and the embedding cache to OCI Object Storage |
| `cra-cert.timer` | daily | Copies Caddy's Let's Encrypt certificate into OCI Certificates for the load balancer's HTTPS listener |
| `cra-health.timer` | every 5 min | Posts `health_up` to OCI Monitoring (namespace `cra_app`), which feeds the alarms |
| `cra-a1-retry.timer` | every 2 min | Tries to launch an Always Free Ampere A1 VM (alternating 4/24, 2/12 and 1/6 OCPU/GB) and stops itself once one exists |
| `cra-boot.service` | at boot | Fetches secrets from OCI Vault into RAM, then starts the app with them |
| `cra-failure@.service` | on failure of update, eval, discover, selftest, backup, cert or boot | Emails the owner through the `cra-alerts` topic, at most once every 12 hours, so an hourly failure is one email |

Outside the VM, [`uptime.yml`](../.github/workflows/uptime.yml) checks `https://rag.vexibit.com/healthz` from GitHub Actions twice an hour.

## Infrastructure and edge security

```mermaid
flowchart LR
  internet(["Internet"]) --> lb["OCI Flexible Load Balancer<br/>10 Mbps, Always Free"]
  waf["OCI WAF policy"] -.attached.-> lb
  lb -->|"NSG: only the LB reaches 80/443"| vm["Always Free VM"]
  admin(["Owner laptop"]) -->|"short-lived session"| bastion["OCI Bastion"]
  bastion -->|"SSH 22 from the Bastion's private IP only"| vm
  vm -->|"instance principal"| vault[("OCI Vault secrets")]
  vm -->|"health_up metric"| mon["OCI Monitoring alarms"]
  mon --> topic["cra-alerts topic: email"]
  vm -->|"daily backup"| bucket[("Object Storage, 14-day lifecycle")]
```

- **Compute.** One Always Free VM running Docker Compose: today a 1 GB E2.1.Micro (amd64) with 4 GB swap and the TinyBERT reranker. The image is also built for arm64 so the app can move to an Ampere A1 VM (up to 4 OCPU / 24 GB) once `cra-a1-retry` gets capacity ([`deploy/README.md`](../deploy/README.md)).
- **Load balancer and WAF.** A flexible load balancer holds the public IP and re-encrypts to Caddy. The OCI WAF policy ([`infra/oci/waf.tf`](../infra/oci/waf.tf)) applies a per-IP rate limit (300 requests per minute by default, 429), blocks scanner paths (dotfiles, `/wp-`, `/phpmyadmin`, `/cgi-bin`), and runs the Recommended protection rules plus extra OWASP CRS SQL injection checks on URL, query and headers. On request bodies the rules only log, because uploaded policies and snapshots legitimately look like SQL ([ADR 0013](adr/0013-edge-waf-bastion-admin.md)).
- **Origin lock.** Network security groups let only the load balancer reach the VM on 80 and 443, so the VM's own public IP serves nothing.
- **SSH.** Only through OCI Bastion. [`deploy/bastion-ssh.ps1`](../deploy/bastion-ssh.ps1) signs in with a short-lived OCI CLI token (browser login, no API key on the laptop) and reuses port-forwarding sessions.
- **Secrets.** In OCI Vault, read by the VM's instance principal with a policy scoped to that vault and written at deploy time to `/run/cra/secrets.env` (RAM only, mode 600). `.env` holds only non-secret settings ([ADR 0008](adr/0008-oci-vault-secrets.md)).
- **Caddy.** Automatic HTTPS, client IP taken from `X-Forwarded-For` only for requests from inside the VCN (strict right-most parsing), HSTS, `X-Frame-Options: DENY`, `nosniff`, a strict Content-Security-Policy (`default-src 'self'`), request bodies capped at 3 MB (64 MB for owner source uploads), and `flush_interval -1` for the SSE stream ([`Caddyfile`](../Caddyfile)).
- **Container.** Multi-stage image, non-root user (uid 10001), read-only root filesystem, all Linux capabilities dropped, `no-new-privileges`, memory and PID limits, rotated JSON logs ([`Dockerfile`](../Dockerfile), [`docker-compose.yml`](../docker-compose.yml)).
- **Monitoring and backups.** Terraform in [`infra/oci/`](../infra/oci) creates the `cra-alerts` topic with email, alarms for `/healthz` failing 10 minutes, no heartbeat for 15 minutes and memory above 90%, the private backup bucket with a 14-day lifecycle, and least-privilege IAM policies ([ADR 0012](adr/0012-monitoring-backups-terraform.md)). CI runs `terraform fmt` and `terraform validate` on it with no credentials.

## CI/CD and supply chain

[`ci.yml`](../.github/workflows/ci.yml) on every push and pull request:

1. **Test job:** install exact versions from `uv.lock` with `uv`; Ruff lint and format check; pytest (62 test files, including a `terraform fmt` check of generated fixes); `terraform fmt` and `validate` for `infra/oci`; the offline eval and its gate; the quality gate on the committed real-model results; `pip-audit` with each ignored advisory documented in [`SECURITY.md`](../SECURITY.md).
2. **Image job** (when the change touches the image): build amd64, Trivy scan failing on fixable critical CVEs, push to GHCR, then call `/api/deploy-hook` with a GitHub Actions OIDC token. The app verifies GitHub's signature, this repository, `main` and a push, then writes `data/deploy-request` so `cra-deploy.path` deploys at once. No deploy secret exists anywhere ([ADR 0005](adr/0005-pull-based-deploy.md)). Then arm64 is built under QEMU and `latest` becomes a multi-arch manifest.

Actions are pinned to commit SHAs and kept current by Dependabot ([`dependabot.yml`](../.github/dependabot.yml)). Other workflows: [`guardrail-demo.yml`](../.github/workflows/guardrail-demo.yml) and [`uptime.yml`](../.github/workflows/uptime.yml).

## Data and auth

**Storage** (all under `data/` on the VM, backed up daily):

| Store | Contents |
|---|---|
| `app.db` | users, access requests, daily usage, Terms consents, API tokens (SHA-256 hashes only), audit log |
| `docs.db` | each user's uploaded documents and their embedded chunks |
| `ops.db` | answer cache, model-call ledger (tokens per model and day), model cooldowns, chat outcomes |
| `admin-password.db`, `admin-2fa.db` | admin password and reset requests; TOTP secret (Fernet-encrypted) and hashed recovery codes |
| `index/` | Chroma vectors, BM25 data, embedding cache (`embed_cache.jsonl`) |
| `crosswalk.json`, `tuning.json`, `examples.json` | NIST crosswalks, retrieval settings, public example answers |

**Access control** ([ADR 0007](adr/0007-access-control.md)):

- **Sign-in.** Google (OpenID Connect with PKCE) or GitHub through Authlib; verified emails only; no passwords stored for users. Sign-in needs the current Terms and Privacy version accepted, and each acceptance is stored with its version, time and IP.
- **Approval.** New users send a short request. The owner gets an email with signed Approve and Reject links (itsdangerous, 48 h, confirm page, single use) and also has `/admin`. Approved users get a daily question limit (10 by default); a revoke takes effect on the next request.
- **Sessions.** Signed cookies (`HttpOnly`, `SameSite=Lax`, `Secure`, 7 days) holding only the user ID; status is re-read on every request. Cross-origin state-changing POSTs are refused.
- **Admin pages** (`/admin`, `/admin/usage`, `/metrics`): the owner's Google or GitHub sign-in, then the admin password, then an authenticator-app code once one is enrolled ([`access/totp.py`](../src/cra/access/totp.py)). Failed logins are throttled per IP.
- **API tokens.** Personal tokens (`cra_…`) created on the website; only their hash is stored. Scripts and the MCP server send `Authorization: Bearer cra_…` and get the same access, limit and audit log as the website ([ADR 0010](adr/0010-api-tokens-and-mcp.md)).
- **Cache, usage and costs.** Cached answers do not use the daily limit. `/admin/usage` shows the last 14 days of tokens per model (with costs if `MODEL_PRICES` is set) and `/metrics` exposes Prometheus counters ([ADR 0011](adr/0011-answer-cache-and-usage.md)).
- **Logging.** structlog JSON lines with a per-request ID that matches the `X-Request-ID` response header, including the agent's per-step trace of tool calls, model calls, latency and tokens.

## API

| Method | Path | Body | Returns |
|---|---|---|---|
| GET | `/healthz` | | `{"status": "ok", "index_ready": bool, "progress": {"embedded", "total"}}` |
| GET | `/api/examples` | | pre-generated example answers |
| GET | `/api/me` | | signed-in user (or, with `Authorization: Bearer cra_…`, the token's account), status, quota left, sign-in providers |
| POST | `/api/access-request` | `{"company", "role", "purpose"}` | `{"status": "pending"}` |
| POST | `/api/chat` | `{"question": str, "use_demo_snapshot": bool, "snapshot": object}` | answer, citations, `grounded`, findings, fixes, trace, `request_id`, `remaining` |
| POST | `/api/chat/stream` | same as `/api/chat` | Server-Sent Events: `step` events, then the answer |
| GET / POST | `/api/docs` | multipart `file` (PDF, .txt, .md) | your documents and limits / the new document |
| DELETE | `/api/docs/{id}` | | 204, or 404 if it is not yours |
| GET / POST | `/api/tokens` | `{"name": str}` (browser session only) | your tokens / the new token, shown once |
| DELETE | `/api/tokens/{id}` | | 204 |
| POST | `/api/audit` | multipart `file` (needs access) or form `use_demo_snapshot=true` (public) | findings, fixes, `crosswalk`, converted `snapshot` |
| GET | `/api/crosswalk/{control}` | an SP 800-53 control ID | CSF 2.0 and ISO/IEC 27001:2022 mapping (404 if none) |
| GET | `/api/stats` | | live numbers for the intro: indexed chunks per source, audit rules, crosswalk size, last eval |
| GET | `/api/quality` | | headline numbers of the last valid eval, for the page's "evaluated" badge |
| GET | `/api/eval/results` | | the server's latest valid eval, whole (`results.json` and `results.md`), read by the `eval-sync` workflow |

`/api/chat` accepts an approved signed-in user (within the daily limit), a personal API token or the owner's basic-auth credentials; with none configured it answers 401 unless `ALLOW_ANONYMOUS=true`. `/healthz`, `/api/examples`, `/api/me` and the demo audit are open. The OpenAPI docs pages are disabled on the public server.

## MCP server

`cra-mcp` ([`mcp/server.py`](../src/cra/mcp/server.py)) is a stdio MCP server for Claude Desktop, Claude Code, Cline, Cursor or any MCP host. It only calls the public API with the user's personal token, so access and limits are the same as on the website. All five tools are read-only, and only `ask_compliance` uses the daily question limit.

| Tool | Calls | What it returns |
|---|---|---|
| `ask_compliance(question)` | `POST /api/chat` | a cited answer from the standards and your uploaded documents |
| `audit_gcp_snapshot(snapshot_path)` | `POST /api/audit` | findings, their CSF 2.0 / ISO 27001 crosswalk and draft fixes for a local file (this app's snapshot JSON, `terraform show -json`, a `gcloud asset` export, or a Checkov `-o json` / Trivy `config -f json` report), or the demo when empty |
| `map_control(control_id)` | `GET /api/crosswalk/{control}` | NIST's CSF 2.0 and ISO/IEC 27001:2022 mapping of one SP 800-53 control |
| `list_sources()` | `GET /api/stats` | each indexed source with its passage count, audit rules, crosswalk size and the last eval scores |
| `list_my_documents()` | `GET /api/docs` | the documents you uploaded on the website |

`cra-mcp --check` tests the setup and exits: it sends the token to `GET /api/me` and prints whose it is, whether the account is approved and how many questions are left today, then the index numbers, so a wrong token or URL shows up before an MCP host hides the error.

```json
{
  "mcpServers": {
    "compliance-rag-agent": {
      "command": "uvx",
      "args": ["--from", "compliance-rag-agent[mcp] @ git+https://github.com/deepeshchaudhary100/compliance-rag-agent", "cra-mcp"],
      "env": { "CRA_TOKEN": "cra_your_token_here" }
    }
  }
}
```

Before adding it to a host, check the token from a terminal:

```bash
CRA_TOKEN=cra_your_token_here uvx --from "compliance-rag-agent[mcp] @ git+https://github.com/deepeshchaudhary100/compliance-rag-agent" cra-mcp --check
```

## Repository map

```text
src/cra/
  agent/       tool-calling loop, tool schemas, citation highlight, wiring
  api/         FastAPI app and the static UI (HTML, CSS, JS)
  access/      OAuth sign-in, access requests, approvals, quotas, admin password, TOTP, mailer
  audit/       snapshot model, importers, 30 rules, Checkov/Trivy readers, fix drafts, guardrail, cra-audit CLI
  corpus/      fetch, parse, chunk, ingest, discovery, publisher proposals, refresh, reindex
  index/       Chroma + BM25 store
  retrieval/   hybrid search, RRF, reranker, tunable settings
  llm/         Gemini and OpenAI-compatible clients, failover chain, retries, fakes
  eval/        eval runner, metrics, pacing, self-test, weekly report
  tenant/      per-user documents
  web/         web search results as untrusted context
  mcp/         MCP server and its API client
  ops/         answer cache, usage ledger, deploy-hook verification
  config.py    all settings, read from the environment
  crosswalk.py NIST crosswalk loader
scripts/       fetch_corpus, ingest, reindex, discover, crosswalk, build_examples, selftest,
               weekly_report, eval_gate, embed_ab
deploy/        VM setup, cra-ops (update, backup, health, cert), Vault secrets, Bastion SSH,
               A1 retry, eval runner, systemd units
infra/oci/     Terraform: alarms, backups, IAM policies, load balancer, WAF, NSGs, Bastion
guardrail/     GitHub Action for the PR compliance guardrail
examples/      Terraform used by the guardrail demo
eval/          golden set, injection cases, thresholds, published results
samples/       demo snapshot, Terraform show output, Cloud Asset Inventory export
tests/         pytest suite, mirroring src/cra plus deploy and hardening tests
docs/          this overview, architecture, ADRs, design specs and plans
```

## What broke and what I changed

- **Wrapped PDF lines would have become fake headings.** The first RBI pattern matched any line starting with a number, so a wrapped line like "2 wrapped line of text" counted as paragraph 2. A test caught it; RBI IDs now require the trailing dot ("19."), and table-of-contents lines are skipped.
- **The app needed an API key just to start.** Building the Gemini client at startup meant `/healthz` failed without a key. Clients are now created on first use, so health checks and the audit work without one.
- **A test passed for the wrong reason.** The offline-eval test looked for "100%" anywhere in the report and matched the "answered" column while faithfulness was 0%. It now checks the exact row, and I confirmed it fails on the old code.
- **The model could cite a chunk it never saw.** Citations are checked against the chunks retrieved in that request, and unknown ones are removed. The final review found that grouped citations like `[a, b]` slipped past this check; they are now split and each ID is checked.
- **Ingest would have crashed on the real corpus.** The five Google Cloud pages restarted chunk numbering per file, so IDs collided in Chroma and four pages linked to the wrong URL. Numbering is now shared per source and each chunk keeps its own page URL.
- **The audit depended on the model asking for it.** If the model skipped the `audit_gcp` tool (for example because a question told it to), the chat answer had no findings. Findings are now computed before the model runs.
- **Groq refused long requests.** Groq's free tier answers 413 when a request is bigger than the model's tokens-per-minute limit, which long retrieved passages could exceed. Passages are now shortened to fit `OPENAI_COMPAT_MAX_INPUT_TOKENS`.
- **A broken image could be pulled every 5 minutes.** A bad build was rolled back, then downloaded again on the next timer run. The update script now remembers the registry digest of an image that failed its health check.
