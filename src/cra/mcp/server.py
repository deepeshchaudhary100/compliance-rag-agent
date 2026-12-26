"""MCP server (stdio) so Claude Desktop, Claude Code, Cline or any MCP host can use the agent.

    CRA_TOKEN=cra_... CRA_URL=https://rag.vexibit.com cra-mcp
    CRA_TOKEN=cra_... cra-mcp --check     # test the token and the connection, then exit

The server only calls the public REST API with your personal token: the same access,
daily limit and audit log as the website. It holds no model keys and no data.
"""

import argparse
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
            "a deterministic GCP misconfiguration audit (also of Checkov and Trivy reports) "
            "and NIST's SP 800-53 to CSF 2.0 and ISO/IEC 27001:2022 crosswalk. Only "
            "ask_compliance uses the daily question limit. Answers are not legal advice."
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
            "Audit a GCP configuration file (path on this computer, up to 2 MB): this app's "
            "snapshot JSON, `terraform show -json` output, a `gcloud asset` export, or a "
            "Checkov (`checkov -o json`) or Trivy (`trivy config -f json`) report. Returns "
            "misconfigurations mapped to SP 800-53 controls and their CSF 2.0 / ISO 27001 "
            "crosswalk, with draft Terraform fixes. Leave the path empty to audit the "
            "built-in demo snapshot. Uses no daily question quota."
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

    @server.tool(
        description=(
            "Map one NIST SP 800-53 Rev. 5 control (for example AC-2, SC-7 or SC-7(4)) to "
            "NIST CSF 2.0 subcategories and ISO/IEC 27001:2022 clauses and Annex A controls, "
            "from NIST's published crosswalks. Instant, and uses no daily question quota."
        ),
        annotations=read_only,
    )
    def map_control(control_id: str) -> str:
        return safe(client.map_control, control_id)

    @server.tool(
        description=(
            "What the agent has indexed: each standard or source with its passage count, "
            "the number of GCP audit rules, the crosswalk size and the last evaluation "
            "scores. Call it to see whether a standard is covered before asking about it. "
            "Uses no daily question quota."
        ),
        annotations=read_only,
    )
    def list_sources() -> str:
        return safe(client.stats)

    return server


def client_from_env() -> CraClient:
    token = os.environ.get("CRA_TOKEN", "").strip()
    if not token:
        raise SystemExit("Set CRA_TOKEN to a personal API token (website → API tokens).")
    return CraClient(os.environ.get("CRA_URL", DEFAULT_URL), token)


def check(client: CraClient, url: str) -> int:
    """Test the token and the connection the way an MCP host would; 0 when all is well."""
    print(f"cra-mcp check against {url}")
    try:
        me = client.me()
    except CraError as exc:
        print(f"FAIL: {exc}")
        return 1
    user = me.get("user") if isinstance(me, dict) else None
    if not user:
        print("FAIL: the server answered but did not recognise the token. Check CRA_URL.")
        return 1
    who = user.get("email") or user.get("name") or f"user {user.get('id')}"
    if user.get("status") != "approved":
        print(f"FAIL: the token belongs to {who}, whose access is {user.get('status')}.")
        return 1
    if user.get("needs_consent"):
        print(f"FAIL: {who} must sign in on the website to accept the updated Terms.")
        return 1
    if user.get("daily_limit") is None:
        quota = "no daily question limit"  # the API's null limit means unlimited
    else:
        quota = f"{user.get('remaining')} of {user['daily_limit']} questions left today"
    print(f"OK: token accepted for {who}; {quota}.")
    try:
        print("OK: " + client.stats().split("\n", 1)[0])
    except CraError as exc:
        print(f"WARN: could not read the index numbers: {exc}")
    return 0


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="cra-mcp",
        description="MCP server (stdio) for the compliance RAG agent. Needs CRA_TOKEN.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="test CRA_TOKEN and the connection to CRA_URL, print the result and exit",
    )
    args = parser.parse_args(argv)
    client = client_from_env()
    if args.check:
        sys.exit(check(client, os.environ.get("CRA_URL", DEFAULT_URL)))
    try:
        server = build_server(client)
    except ImportError:
        sys.exit('Install the MCP extra: pip install "compliance-rag-agent[mcp]"')
    server.run("stdio")


if __name__ == "__main__":
    main()
