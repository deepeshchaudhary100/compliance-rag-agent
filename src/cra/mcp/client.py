"""Small HTTP client for the agent's REST API, authenticated with a personal API token."""

import re
from pathlib import Path

import httpx

MAX_SNAPSHOT = 2 * 1024 * 1024
_MARKER = re.compile(r"\[([a-z0-9][a-z0-9\-]*:[^\[\]\s]+:\d+)\]")


class CraError(RuntimeError):
    """A readable error for the MCP host to show."""


class CraClient:
    def __init__(
        self,
        base_url: str,
        token: str,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 120.0,
    ):
        self._http = httpx.Client(
            base_url=base_url.rstrip("/"),
            headers={"Authorization": f"Bearer {token}", "User-Agent": "cra-mcp"},
            transport=transport,
            timeout=timeout,
        )

    def _call(self, method: str, path: str, **kw) -> dict:
        try:
            resp = self._http.request(method, path, **kw)
        except httpx.HTTPError as exc:
            raise CraError(f"Could not reach the agent: {exc}") from exc
        if resp.status_code == 401:
            raise CraError("The API token was refused. Create a new one and set CRA_TOKEN.")
        if resp.status_code >= 400:
            try:
                detail = resp.json().get("detail", resp.text)
            except ValueError:
                detail = resp.text
            raise CraError(f"{resp.status_code}: {detail}")
        return resp.json()

    # --- tools -----------------------------------------------------------

    def ask(self, question: str, use_demo_snapshot: bool = False) -> str:
        data = self._call(
            "POST", "/api/chat", json={"question": question, "use_demo_snapshot": use_demo_snapshot}
        )
        return format_answer(data)

    def audit(self, snapshot_path: str = "") -> str:
        if not snapshot_path:
            data = self._call("POST", "/api/audit", data={"use_demo_snapshot": "true"})
        else:
            path = Path(snapshot_path).expanduser()
            if not path.is_file():
                raise CraError(f"Snapshot file not found: {path}")
            if path.stat().st_size > MAX_SNAPSHOT:
                raise CraError("Snapshot is larger than 2 MB")
            files = {"file": (path.name, path.read_bytes(), "application/json")}
            data = self._call("POST", "/api/audit", files=files)
        return format_audit(data)

    def list_docs(self) -> str:
        data = self._call("GET", "/api/docs")
        docs = data.get("docs", [])
        if not docs:
            return "No documents uploaded. Upload policies on the website under My documents."
        return "\n".join(f"- {d['name']} ({d['chunks']} passages, id {d['id']})" for d in docs)


def format_answer(data: dict) -> str:
    order = [c["chunk_id"] for c in data.get("citations", [])]

    def number(m: re.Match) -> str:
        return f"[{order.index(m.group(1)) + 1}]" if m.group(1) in order else ""

    lines = [_MARKER.sub(number, data.get("text", ""))]
    if order:
        lines.append("\nSources:")
        for i, c in enumerate(data["citations"], start=1):
            parts = [c["source_id"], c.get("control_id"), c.get("url")]
            lines.append(f"[{i}] " + " · ".join(p for p in parts if p))
    if data.get("remaining") is not None:
        lines.append(f"\n({data['remaining']} questions left today)")
    return "\n".join(lines)


def format_audit(data: dict) -> str:
    findings = data.get("findings", [])
    if not findings:
        return f"No findings for project {data.get('project_id', '?')}."
    out = [f"{len(findings)} findings for project {data.get('project_id', '?')}:"]
    for f in findings:
        controls = ", ".join(f.get("control_ids", []))
        out.append(
            f"- [{f['severity']}] {f['rule_id']} on {f['resource']}: {f['detail']} ({controls})"
        )
    for fix in data.get("fixes", []):
        out.append(f"\nDraft fix for {fix['rule_id']} ({fix['resource']}), review before use:")
        out.append(fix["terraform"])
    return "\n".join(out)
