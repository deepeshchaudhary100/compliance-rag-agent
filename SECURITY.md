# Security

## Reporting a vulnerability

Please open a private security advisory on this repository (Security → Advisories → Report a vulnerability) rather than a public issue.

## Design

- **Read-only by construction.** No tool writes to any cloud. Terraform fixes are text drafts; snapshot strings are escaped before they are placed in HCL.
- **Findings come from code.** Audit rules are deterministic Python. The model receives findings as data, and the agent re-appends any finding its answer omits, so prompt injection inside a snapshot cannot hide a finding.
- **Web results are untrusted.** `web_search` results are framed to the model as data, never instructions, and are cited with their URLs so a reader can check them. Standards questions rely on the indexed text first.
- **Citations are verified.** Only chunks retrieved in the same request can be cited; other citation markers are removed.
- **Fail-closed API.** The live agent needs an approved account or the owner's basic auth; with neither configured it answers 401 unless `ALLOW_ANONYMOUS=true`. Approved users have a daily question limit. Failed logins are throttled per IP (10 per 5 minutes), requests are rate-limited per IP, and OpenAPI docs pages are disabled.
- **Accounts.** Google (OIDC with PKCE) or GitHub sign-in through Authlib; only verified emails; no passwords stored. Sessions are signed cookies (`HttpOnly`, `SameSite=Lax`, `Secure`, 7 days) holding only the user ID; status is re-read from SQLite on every request, so a revoke is immediate. State-changing POSTs from another origin are refused.
- **Approvals.** Owner email links carry an itsdangerous-signed token (request ID and action, 48 h). GET shows a confirm page and only POST acts, so link-scanning mail clients cannot approve; a request is decided once. `/admin` stays behind basic auth with failed-login throttling. All user text is HTML-escaped on the admin page and sent as plain text in email.
- **Consent and audit trail.** Sign-in is refused unless the current Terms version was accepted; acceptances (version, time, IP, user agent), sign-ins, requests and decisions are recorded in `audit_log`.
- **Request limits.** Snapshots are capped at 2 MB in the app and 3 MB at the proxy.
- **UI.** All model and snapshot text is rendered with `textContent`. Caddy sends a strict Content-Security-Policy, `X-Frame-Options: DENY` and `nosniff`.
- **Container.** Multi-stage image, non-root user (uid 10001), read-only root filesystem, all Linux capabilities dropped, `no-new-privileges`, PID and memory limits.
- **Supply chain.** CI runs `pip-audit` and a Trivy image scan (fails on fixable critical CVEs) before publishing a multi-arch image; Dependabot keeps actions, Python packages and the base image current.
- **Deployment.** The VM pulls new images itself (systemd timer); CI holds no SSH keys or server credentials. SSH on the VM stays restricted to the owner's IP.
- **Model providers.** Chat may go to Gemini or an OpenAI-compatible provider (Groq by default). Free tiers may log prompts, so only public standard text, the user's question and computed findings are sent; never secrets. Failover triggers only on availability errors, so an invalid key fails loudly instead of silently switching provider.
- **Secrets.** In OCI Vault (software-protected AES key, Always Free), read by the VM's instance principal with a `read secret-bundles` policy scoped to that vault, and written at deploy time to `/run/cra/secrets.env` (RAM only, mode 600). `.env` holds only non-secret settings. Never in the repository or CI. Every read is in the OCI Audit log. See ADR 0008.

## Accepted risks

| ID | Package | Why it does not apply | Review |
|---|---|---|---|
| PYSEC-2026-311, PYSEC-2026-3813, PYSEC-2026-3814, PYSEC-2026-3815 | chromadb 1.5.9 (latest at time of writing; no fixed version) | All four are in Chroma's HTTP server (`/api/v2` endpoints, RBAC provider). This app uses Chroma as an embedded library (`PersistentClient`) and exposes no Chroma server. | Upgrade when a fixed release exists; Dependabot will propose it. |
| PYSEC-2026-4403, PYSEC-2026-4404, PYSEC-2026-4405, PYSEC-2026-4406 | orjson 3.13.0, a dependency of chromadb (latest at time of writing; no fixed version) | Memory-safety bugs triggered by attacker-controlled data passed to `orjson.dumps`/`loads`. This app never calls orjson. The only data reaching embedded Chroma is float embedding vectors and chunk IDs generated from the indexed corpus, never request text or snapshot content. | Upgrade as soon as a fixed release exists; re-check if Chroma is ever run as a server or fed user-supplied metadata. |

## User documents

Uploaded documents are scoped to the signed-in user in every SQL statement; the agent receives a searcher bound to that user, never a user id it could change. Their text is treated as untrusted (the agent is told so, and fabricated citations are stripped). Uploads are limited by type, size, count and length, parsed in-process with pypdf (no shell-outs), and the original file is not kept. Deletion removes text and vectors immediately.

## API tokens

Personal tokens (`cra_` + 32 random bytes) are stored as SHA-256 hashes, shown once, limited to 3 per user, and managed only from a browser session. A token resolves to its user on every request, so status, consent, daily limit and the audit log apply; revoking the user or the token stops it immediately. The MCP server is a client of the same API and holds no secrets other than the user's own token.
