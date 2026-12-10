# Architecture

```mermaid
flowchart LR
  user([Browser]) -->|HTTPS, basic auth| caddy[Caddy]
  subgraph vm[Oracle Cloud VM, Docker Compose]
    caddy --> api[FastAPI<br/>rate limit, request ID, JSON logs]
    api --> agent[Agent loop<br/>citation check]
    agent -->|search_controls| retr[Hybrid retriever]
    retr --> bm25[(BM25)]
    retr --> chroma[(Chroma vectors)]
    retr --> rerank[flashrank reranker]
    agent -->|audit_gcp| rules[Deterministic audit rules]
    agent -->|propose_fix| tf[Terraform fix templates]
    api -->|/api/audit| rules
  end
  agent -->|function calling| gemini[Gemini API]
  retr -->|query embeddings| gemini
  ingest[scripts/ingest.py] --> bm25
  ingest --> chroma
  sources[(NIST, PCI DSS, RBI, GCP docs)] --> ingest
  gh[GitHub Actions<br/>lint, tests, offline eval, multi-arch image] --> ghcr[(GHCR)]
  ghcr -->|docker compose pull| vm
```

## Request flow (chat)
1. The UI posts a question (and optionally the demo or an uploaded snapshot) to `/api/chat`.
2. The agent sends the question to Gemini with the tool schemas. Gemini calls `search_controls`, and `audit_gcp` / `propose_fix` when a snapshot is attached.
3. Every tool call and model call is timed and recorded in a trace, logged with the request ID.
4. The answer keeps only citations to chunks retrieved in this request. No valid citation means "I don't know based on the indexed sources." Any audit finding the model left out is appended.

## Why these pieces
See the ADRs in `docs/adr/`.
