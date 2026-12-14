"""MCP server (stdio) so Claude Desktop, Claude Code, Cline or any MCP host can use the agent.

    CRA_TOKEN=cra_... CRA_URL=https://rag.vexibit.com cra-mcp

The server only calls the public REST API with your personal token: the same access,
daily limit and audit log as the website. It holds no model keys and no data.
"""

import os
import sys

from cra.mcp.client import CraClient, CraError

DEFAULT_URL = "https://rag.vexibit.com"


def build_server(client: CraClient):
    from mcp.server.mcpserver import MCPServer
    from mcp.types import ToolAnnotations

    server = MCPServer(
        "compliance-rag-agent",
        instructions=(
            "Cited answers about NIST SP 800-53, PCI DSS, RBI IT and Google Cloud security, "
            "plus a deterministic GCP misconfiguration audit. Answers are not legal advice."
        ),
    )
    read_only = ToolAnnotations(readOnlyHint=True, openWorldHint=True)

    def safe(fn, *args) -> str:
        try:
            return fn(*args)
        except CraError as exc:
            return f"Error: {exc}"

    @server.tool(
        description=(
            "Ask a compliance or cloud-security question. Returns an answer with numbered "
            "citations to the standards (and to your uploaded documents, if any)."
        ),
        annotations=read_only,
    )
    def ask_compliance(question: str) -> str:
        return safe(client.ask, question)

    @server.tool(
        description=(
            "Audit a GCP configuration file (path on this computer): this app's snapshot "
            "JSON, `terraform show -json` output, or a `gcloud asset` export, for "
            "misconfigurations mapped to controls, with draft Terraform fixes. Leave the "
            "path empty to audit the built-in demo snapshot."
        ),
        annotations=read_only,
    )
    def audit_gcp_snapshot(snapshot_path: str = "") -> str:
        return safe(client.audit, snapshot_path)

    @server.tool(
        description="List the documents you uploaded on the website.", annotations=read_only
    )
    def list_my_documents() -> str:
        return safe(client.list_docs)

    return server


def client_from_env() -> CraClient:
    token = os.environ.get("CRA_TOKEN", "").strip()
    if not token:
        raise SystemExit("Set CRA_TOKEN to a personal API token (website → API tokens).")
    return CraClient(os.environ.get("CRA_URL", DEFAULT_URL), token)


def main() -> None:
    try:
        server = build_server(client_from_env())
    except ImportError:
        sys.exit('Install the MCP extra: pip install "compliance-rag-agent[mcp]"')
    server.run("stdio")


if __name__ == "__main__":
    main()
