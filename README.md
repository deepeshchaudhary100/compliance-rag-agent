# Compliance RAG Agent

[![ci](https://github.com/deepeshchaudhary100/compliance-rag-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/deepeshchaudhary100/compliance-rag-agent/actions/workflows/ci.yml)

An agent that answers compliance questions with citations from public standards (NIST SP 800-53 Rev. 5, PCI DSS v4, RBI's IT governance and payments directions on PPIs, payment aggregators and digital payment security, NPCI's public UPI and NETC FASTag documents, and Google Cloud security docs), audits a GCP configuration snapshot against those controls, and drafts Terraform fixes for what it finds. It is read-only: fixes are text for a human to review.

Live demo: [rag.vexibit.com](https://rag.vexibit.com). The examples and the demo audit are open; to ask the live agent, sign in with Google or GitHub and request access (approved by hand, 10 questions a day).

![Demo: audit findings with draft Terraform fixes](docs/ui.png)

## What it does

- **Any question, honest labels.** Compliance questions get cited answers from the standards. Anything else is answered from general knowledge (or web search) and labelled "General answer, not from the indexed standards", so a reader always knows which answers are grounded. `ANSWER_MODE=grounded` restores strict refusal, which the eval uses.
- **Beyond compliance.** Official pages on AWS and Azure security, Kubernetes and OpenShift, Terraform, microservices design, DevSecOps supply chain (NIST SP 800-204D), DORA DevOps capabilities, the OWASP API and LLM Top 10s, the NIST AI RMF, MLOps on Google Cloud, NVIDIA GPU infrastructure and a SIEM (Microsoft Sentinel) are indexed next to the standards and the RBI/NPCI payments rules (PA/PG, PPI wallets and gift cards). Daily discovery adds more pages from these publishers, and each area has questions in the golden set so the self-test measures it.
- **Cited answers.** Hybrid retrieval (BM25 + dense embeddings, fused with reciprocal rank fusion, then an ONNX reranker) over chunks that keep their control IDs, such as `AC-6` or `PCI 8.3.6`. The agent may only cite chunks it retrieved in the same request; anything else is stripped, and with no valid citation it answers "I don't know based on the indexed sources."
- **Live web search.** For what the indexed standards cannot know (a new RBI circular, the latest PCI DSS version, a recent advisory), the agent can call `web_search`, a separate Gemini call grounded with Google Search. Gemini does not allow search grounding and function calling in one request. Web results come back with their URLs, are cited like any other chunk, and are treated as untrusted data. Turn it off with `WEB_SEARCH_ENABLED=false`.
- **Multi-provider chat with failover.** Chat runs on Gemini or any OpenAI-compatible API (Groq by default, also OpenRouter, Cerebras or OpenAI) through one small adapter. When the primary is rate-limited or down, requests move to the fallback and the primary is skipped for a cooldown, so a used-up daily quota does not slow every request. Each trace records which model answered. Embeddings and web search stay on Gemini; if web search is unavailable the agent answers from the indexed sources.
- **GCP audit.** 22 deterministic rules for IAM, firewall, network, VM, Cloud Storage, Cloud SQL and BigQuery settings, each mapped to NIST, PCI where it applies, and CIS GCP Foundation Benchmark v3.0.0 numbers. Reads `terraform show -json`, Cloud Asset Inventory exports or a snapshot JSON.
- **PR compliance guardrail.** A GitHub Action ([`guardrail/`](guardrail/README.md)) runs the same rules on `terraform show -json` of a plan in the CI runner and comments on the pull request: failing controls with NIST CSF 2.0 / ISO 27001 mappings, the file and line, a one-click **Commit suggestion** where the fix is a line-level change, and a draft HCL fix otherwise. Findings can also go to GitHub code scanning as SARIF. The check fails on high findings, so a misconfiguration is blocked before `terraform apply`, with no load on the server.
- **Draft fixes.** A Terraform block per finding (for example, an IAP-only firewall rule or `public_access_prevention = "enforced"`), checked with `terraform fmt` in CI.
- **Prompt-injection resistant audit.** Findings come from code, not the model, and are computed before the model runs. The model gets them as data; if its answer leaves any finding (rule and resource) out, the agent appends it, and uncited text that is not about the findings is replaced with "I don't know". The eval includes injection cases with instructions hidden in a bucket name, an IAM member and the question itself.

## Evaluation

`python -m cra.eval.run` measures retrieval and generation separately, plus audit detection and injection cases, for each retrieval mode:

- Retrieval: recall@5 and MRR on 37 answerable questions with expected control IDs.
- Answers: faithfulness (an LLM judge checks each sentence against the cited quotes), citation accuracy, refusal rate on 3 unanswerable questions, latency.
- Audit: detection precision and recall on the demo snapshot; 4 prompt-injection cases.

To compare chat providers, run the eval once per provider with a fixed judge, so the scores are comparable: `python -m cra.eval.run --chat-provider gemini --out data/eval-gemini.md` and `--chat-provider openai_compat --out data/eval-groq.md` (the judge defaults to Gemini). The primary is chosen from those numbers.

Results with the real model and index are published in `eval/results.md` (table) and `eval/results.json` (numbers). **CI is a quality gate:** `scripts/eval_gate.py` checks the committed results against `eval/thresholds.json` (for example recall@5 ≥ 0.70, faithfulness ≥ 0.80, every injection case passes), so a change that makes answers worse cannot be merged by committing its numbers, and lowering a threshold is a visible diff in review. CI also runs the pipeline offline with fakes and gates that on `eval/thresholds-offline.json`, which catches a broken pipeline (audit detection, injection handling) on every PR.

## Architecture

See [`docs/architecture.md`](docs/architecture.md) for the diagram and request flow, and [`docs/adr/`](docs/adr) for the decisions: hybrid retrieval, snapshot-first audit, Gemini free tier, no standard text in the repo, pull-based deployment, multi-provider chat with failover, and the edge (load balancer, WAF, Bastion, owner-only admin).

Stack: Python 3.12, FastAPI, Gemini API (`google-genai`), OpenAI-compatible APIs over `httpx` (Groq), ChromaDB, rank-bm25, flashrank, structlog, Docker Compose, Caddy, GitHub Actions (tests, pip-audit, Trivy, multi-arch image to GHCR), systemd pull-based deploys on an Oracle Cloud VM.

## Access control

Sign-in with Google or GitHub (verified emails only) after ticking the Terms and Privacy checkbox; each acceptance is stored with its version, time and IP. New users send a short request; the owner gets an email with signed Approve/Reject links (confirm page, 48 h, single use) and also has an `/admin` page. Approved users get a daily question limit; revoking takes effect on the next request. See [ADR 0007](docs/adr/0007-access-control.md).

### Your own documents (multi-tenant RAG)

Approved users can upload up to 5 policies or runbooks (PDF, .txt, .md). The agent searches them next to the standards, so a question like "does my password policy meet PCI DSS 8.3.6?" is answered from both, with citations to each. Isolation is by construction: every row carries the owner's user id, every query filters on it, no route accepts a user id from the client, and the agent only ever gets a searcher already bound to the signed-in user. Tests check that another user cannot list, search, read or delete. See [ADR 0009](docs/adr/0009-tenant-documents.md).

### Use it from Claude, Cline or Cursor (MCP)

Create a personal API token on the website (API tokens → New token), then add the MCP server to your host. For Claude Desktop (`claude_desktop_config.json`):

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

Tools: `ask_compliance`, `audit_gcp_snapshot` (a JSON file on your computer, or empty for the demo) and `list_my_documents`. The server only calls the public API with your token, so your access, daily limit and audit log are the same as on the website. Scripts can call the API directly with `Authorization: Bearer cra_…`. See [ADR 0010](docs/adr/0010-api-tokens-and-mcp.md).

### Cache, usage and costs

Identical questions (no snapshot, no personal documents) are answered from a cache keyed on the index version, so they are instant and do not use the daily limit. Every model call's tokens are recorded per model and day: `/admin/usage` shows the last 14 days (with costs if `MODEL_PRICES` is set) and `/metrics` exposes Prometheus counters. See [ADR 0011](docs/adr/0011-answer-cache-and-usage.md).

## Security and operations

The details are in [`SECURITY.md`](SECURITY.md). In short:
- Fail-closed basic auth, with failed logins throttled.
- Per-IP rate limits and request size caps.
- A strict Content-Security-Policy.
- A multi-stage, non-root, read-only container with all capabilities dropped.
- `pip-audit` and Trivy in CI, plus Dependabot.
- Pull-based deploys, so CI never holds SSH keys.
- A load balancer with OCI WAF in front, the VM reachable only from it, SSH only through OCI Bastion, and admin pages behind the owner's Google/GitHub sign-in plus a password ([ADR 0013](docs/adr/0013-edge-waf-bastion-admin.md)).
- Health alarms, an outside uptime check and daily backups to Object Storage, described in Terraform ([`infra/oci`](infra/oci/README.md), [ADR 0012](docs/adr/0012-monitoring-backups-terraform.md)).
- Accepted risks are documented, with the reason each does not apply.

## Quick start

```bash
cp .env.example .env          # add GEMINI_API_KEY from Google AI Studio;
                              # for local use set ALLOW_ANONYMOUS=true (or set basic auth)
make install
make fetch                    # downloads NIST, RBI, NPCI/IHMCL and GCP docs into data/raw/
# PCI DSS: download v4.0.1 from the PCI SSC document library (licence click-through)
#          and save it as data/raw/pci-dss-v4.pdf
make ingest                   # chunks and indexes everything into data/index/
make run                      # http://localhost:8000
```

The audit works without an API key or an index: open the UI and click **Use demo snapshot**.

### NIST crosswalks

SP 800-53 Rev. 5 controls are mapped to CSF 2.0 subcategories and ISO/IEC 27001:2022 clauses and Annex A controls, using two NIST-published mappings: the CSF 2.0 informative references from the Cybersecurity and Privacy Reference Tool (only its SP 800-53 references are kept; the others come from other publishers) and NIST's 800-53 Rev. 5 to ISO/IEC 27001:2022 informative reference (OLIR workbook). NIST works are free to use; only identifiers are stored, no ISO text, and no PCI DSS or CIS mapping (those are licensed).

The VM downloads them on first start and then weekly (`scripts/crosswalk.py`, run by `cra-eval.service`) into `data/crosswalk.json`; download URLs are found automatically: each run tries the URL that worked last time, then the known one, then links on NIST's index pages (NIST does move these files), and uses a file only if it parses into a full mapping. If none works, the previous file is kept, the owner gets an alert email, and it retries the next day. The agent's `map_control` tool returns a citable crosswalk entry, chat and audit responses carry a `crosswalk` block for the cited and flagged controls ("maps to" in the UI), and `GET /api/crosswalk/{control}` returns one entry. An enhancement without its own mapping uses its base control's (`via`).

### Audit input and rules

**Upload snapshot** (and `POST /api/audit`) accepts any of:

- `terraform show -json` of a state, or of a plan (`terraform show -json plan.out`); child modules are read.
- A Cloud Asset Inventory export: `gcloud asset export --content-type=resource` and `--content-type=iam-policy` (newline-delimited JSON; the two can be concatenated), or `gcloud asset list --format=json`.
- This project's own snapshot JSON (`samples/gcp_snapshot_demo.json`).

Exports are read as data only and converted to the snapshot form; the response's `snapshot` field shows what was read. Resource types without a rule are skipped. Uploads are limited to 2 MB, so export one project, or only the asset types below (`--asset-types=compute.googleapis.com/Firewall,…`).

The rules are deterministic code; the model never decides a finding. Control IDs are NIST SP 800-53 r5, PCI DSS v4.0 where it applies, and the recommendation number in the CIS Google Cloud Platform Foundation Benchmark v3.0.0 (titles here are our own wording; the benchmark text is licensed by CIS and not included).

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

With Docker: `mkdir -p data && sudo chown 10001:10001 data` (the container runs as uid 10001), `docker compose up -d`, then `docker compose run --rm app python scripts/fetch_corpus.py` and `docker compose run --rm app python scripts/ingest.py`. Deployment to an Oracle Cloud VM is in [`deploy/README.md`](deploy/README.md).

### PR compliance guardrail (GitHub Action)

`cra-audit check plan.json` audits `terraform show -json` output on any machine, and [`guardrail/action.yml`](guardrail/action.yml) wraps it for pull requests: a summary comment (kept up to date), inline review comments on the changed `resource` blocks with their draft fixes (as one-click GitHub suggestions where the fix changes the flagged lines), annotations, optional SARIF upload to code scanning, and a failing check at the chosen severity. Only resources the plan creates or changes are reported. It runs in the GitHub runner and needs nothing from the VM. Usage, inputs and the demo (`examples/guardrail`, planned offline in [`guardrail-demo.yml`](.github/workflows/guardrail-demo.yml)) are in [`guardrail/README.md`](guardrail/README.md); the design is [ADR 0014](docs/adr/0014-pr-compliance-guardrail.md).

## API

| Method | Path | Body | Returns |
|---|---|---|---|
| GET | `/healthz` | | `{"status": "ok", "index_ready": bool, "progress": {"embedded", "total"}}` |
| GET | `/api/examples` | | pre-generated example answers (`scripts/build_examples.py`) |
| GET | `/api/me` | | signed-in user, status, quota left, sign-in providers |
| POST | `/api/access-request` | `{"company", "role", "purpose"}` | `{"status": "pending"}` |
| POST | `/api/chat` | `{"question": str, "use_demo_snapshot": bool, "snapshot": object}` | answer, citations, `grounded`, findings, fixes, trace, `request_id`, `remaining` |
| GET / POST | `/api/docs` | multipart `file` (PDF, .txt, .md) | your documents and limits / the new document |
| GET / POST | `/api/tokens` | `{"name": str}` (browser session only) | your tokens / the new token, shown once |
| DELETE | `/api/tokens/{id}` | | 204 |
| DELETE | `/api/docs/{id}` | | 204, or 404 if it is not yours |
| POST | `/api/audit` | multipart `file` (needs access) or form `use_demo_snapshot=true` (public) | findings, fixes, `crosswalk`, converted `snapshot` |
| GET | `/api/crosswalk/{control}` | an SP 800-53 control ID | CSF 2.0 and ISO/IEC 27001:2022 mapping (404 if none) |

Every response has an `X-Request-ID` header that matches the JSON log lines (the access log and the agent's per-step trace of tool calls, model calls, latency and token counts). `/api/chat` accepts an approved signed-in user (within the daily limit) or the owner's basic-auth credentials; with neither configured it answers 401 unless `ALLOW_ANONYMOUS=true`. `/healthz`, `/api/examples`, `/api/me` and the demo audit are open. The OpenAPI docs pages are disabled on the public server.

## What broke and what I changed

- **Wrapped PDF lines would have become fake headings.** The first RBI pattern matched any line starting with a number, so a wrapped line like "2 wrapped line of text" counted as paragraph 2. A test caught it; RBI IDs now require the trailing dot ("19."), and table-of-contents lines are skipped.
- **The app needed an API key just to start.** Building the Gemini client at startup meant `/healthz` failed without a key. Clients are now created on first use, so health checks and the audit work without one.
- **A test passed for the wrong reason.** The offline-eval test looked for "100%" anywhere in the report and matched the "answered" column while faithfulness was 0%. It now checks the exact row, and I confirmed it fails on the old code.
- **The model could cite a chunk it never saw.** Designed in from the start: citations are checked against the chunks retrieved in that request, and unknown ones are removed. The final review found that grouped citations like `[a, b]` slipped past this check; they are now split and each ID is checked.
- **Ingest would have crashed on the real corpus.** The five Google Cloud pages restarted chunk numbering per file, so IDs collided in Chroma and four pages linked to the wrong URL. Found in the final review before the first deploy; numbering is now shared per source and each chunk keeps its own page URL.
- **The audit depended on the model asking for it.** If the model skipped the `audit_gcp` tool (for example because a question told it to), the chat answer had no findings. Findings are now computed before the model runs.

More entries will come from the first full eval run with the real model.

## Data and licensing

No standard or regulation text is stored in this repository. `sources.yaml` lists each source, its licence and how it is fetched. ISO 27001 is paid and is not used; NIST SP 800-53 covers overlapping controls. NPCI publishes the full UPI procedural guidelines to members only, so only its public UPI documents are indexed.

## Limitations

- The audit reads a snapshot, not a live GCP project; a live mode would build the same snapshot from Cloud Asset Inventory.
- 22 rules covering part of the CIS GCP benchmark (no logging/monitoring, KMS, DNS, GKE or org-level checks yet). Control mappings should be reviewed by an assessor before any real use.
- Free-tier rate limits apply per Google Cloud project (Gemini) and per account (Groq). With both keys set, chat fails over between them; the API returns 503 only when both are unavailable, or when query embeddings (Gemini only) are. Ingest sizes embedding batches by tokens and paces them under the free tier's per-minute token limit (`EMBED_TOKENS_PER_MINUTE`, default 25,000). It caches every batch, so a run stopped by the daily quota resumes where it left off.

## License

MIT. See [`LICENSE`](LICENSE).
