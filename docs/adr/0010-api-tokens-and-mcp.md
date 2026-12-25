# 0010: Personal API tokens and an MCP server

## Context

People want to use the agent from where they already work: Claude Desktop, Claude Code,
Cline, Cursor, scripts. The Model Context Protocol (MCP) is the common way to expose
tools to those hosts. The server must not get a second, weaker way in.

## Decision

- **Personal API tokens.** An approved user creates up to 3 tokens on the website. A token
  is `cra_` + 32 random bytes, shown once; only its SHA-256 is stored (a slow KDF is not
  needed for random 256-bit secrets). Tokens are listed by name and prefix, record when
  they were last used, and are revoked from the same page. Creating, listing and revoking
  require a browser session: a token cannot mint more tokens.
- **Same rules as the browser.** `Authorization: Bearer cra_…` resolves to the same user,
  so status, consent version, daily limit and the audit log all apply. Revoking the user
  stops their tokens on the next request. Bearer requests skip the Origin check, because
  no cookie is involved and there is nothing to forge cross-site.
- **The MCP server is a client, not a second backend.** `cra-mcp` (stdio) runs on the
  user's computer and calls the public REST API with their token. It has five tools:
  `ask_compliance`, `audit_gcp_snapshot` (a local file or Checkov / Trivy report, or the
  demo), `map_control` (the NIST crosswalk), `list_sources` (what is indexed) and
  `list_my_documents`, all marked read-only; only `ask_compliance` uses the daily limit.
  `cra-mcp --check` tests a token against `/api/me`, which reports a Bearer token's
  account (any status, so a pending account is explained rather than hidden). It holds no model keys and no data, and it is
  an optional extra (`[mcp]`), so the server image does not carry the MCP SDK.

## Consequences

- One security boundary (the REST API) for the website, scripts and MCP hosts.
- A leaked token is limited to that user's access and daily limit until it is revoked.
- Installing `cra-mcp` (`compliance-rag-agent[mcp]`) pulls only `httpx` and the MCP SDK;
  the server stack (Chroma, flashrank, FastAPI, google-genai, pypdf) is the `[server]`
  extra that the image installs.
