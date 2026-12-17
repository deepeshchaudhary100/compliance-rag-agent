# Architecture

```mermaid
flowchart LR
  user([Browser]) -->|HTTP, or HTTPS when DOMAIN is set| caddy[Caddy]
  subgraph vm[Oracle Cloud VM, Docker Compose]
    caddy --> api[FastAPI<br/>basic auth, rate limit, request ID, JSON logs]
    api --> agent[Agent loop<br/>citation check]
    agent -->|search_controls| retr[Hybrid retriever]
    retr --> bm25[(BM25)]
    retr --> chroma[(Chroma vectors)]
    retr --> rerank[flashrank reranker]
    agent -->|audit_gcp| rules[Deterministic audit rules]
    agent -->|propose_fix| tf[Terraform fix templates]
    api -->|/api/audit| rules
  end
  agent -->|function calling, primary| gemini[Gemini API]
  agent -.->|failover| groq[OpenAI-compatible API<br/>Groq by default]
  retr -->|query embeddings| gemini
  ingest[scripts/ingest.py] --> bm25
  ingest --> chroma
  sources[(NIST, PCI DSS, RBI, GCP docs)] --> ingest
  gh[GitHub Actions<br/>lint, tests, offline eval, multi-arch image] --> ghcr[(GHCR)]
  ghcr -->|docker compose pull| vm
```

## Request flow (chat)
1. The UI posts a question (and optionally the demo or an uploaded snapshot) to `/api/chat`.
2. If a snapshot is attached, the audit rules run first and the findings are added to the prompt as data. The agent sends the question to the chat model (Gemini by default, failing over to an OpenAI-compatible provider such as Groq) with the tool schemas; the model calls `search_controls`, and `audit_gcp` / `propose_fix` when a snapshot is attached.
3. Every tool call and model call is timed and recorded in a trace, logged with the request ID.
4. The answer keeps only citations to chunks retrieved in this request (grouped citations are split and checked one by one). Text with no valid citation that is not about the findings becomes "I don't know based on the indexed sources." Any finding (rule and resource) the model left out is appended.

## Why these pieces
See the ADRs in `docs/adr/`.

The full system, layer by layer, is in [`SYSTEM_OVERVIEW.md`](SYSTEM_OVERVIEW.md).
