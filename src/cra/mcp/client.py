"""Small HTTP client for the agent's REST API, authenticated with a personal API token."""

import re
from pathlib import Path
from urllib.parse import quote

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

    def map_control(self, control: str) -> str:
        control = (control or "").strip()
        if not control:
            raise CraError("Give an SP 800-53 control ID, for example AC-2 or SC-7(4).")
        data = self._call("GET", f"/api/crosswalk/{quote(control[:20], safe='()')}")
        return format_crosswalk(data)

    def stats(self) -> str:
        return format_stats(self._call("GET", "/api/stats"))

    def me(self) -> dict:
        return self._call("GET", "/api/me")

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
    pid = data.get("project_id") or ""
    # A Checkov or Trivy report names no GCP project; the server calls it unknown-project.
    where = f"project {pid}" if pid and pid != "unknown-project" else "this file"
    if not findings:
        return f"No findings for {where}."
    out = [f"{len(findings)} findings for {where}:"]
    for f in findings:
        controls = ", ".join(f.get("control_ids", []))
        tool = TOOL_NAMES.get(f.get("tool") or "", f.get("tool"))
        rule = f"{tool} {f['rule_id']}" if tool else f["rule_id"]
        line = f"- [{f['severity']}] {rule} on {f['resource']}: {f['detail']} ({controls})"
        if f.get("same_as"):
            line += f"; same check as native rule {f['same_as']}"
        if f.get("url"):
            line += f"; guide: {f['url']}"
        out.append(line)
    crosswalk = data.get("crosswalk") or {}
    if crosswalk:
        out.append("\nNIST crosswalk of these controls:")
        out += [f"- {_crosswalk_line(entry)}" for entry in crosswalk.values()]
    for fix in data.get("fixes", []):
        out.append(f"\nDraft fix for {fix['rule_id']} ({fix['resource']}), review before use:")
        out.append(fix["terraform"])
    return "\n".join(out)


TOOL_NAMES = {"checkov": "Checkov", "trivy": "Trivy"}


def _crosswalk_line(entry: dict) -> str:
    csf = ", ".join(entry.get("csf", [])) or "none"
    iso = ", ".join(entry.get("iso", [])) or "none"
    return f"{entry.get('control', '?')}: CSF 2.0 {csf}; ISO/IEC 27001:2022 {iso}"


def format_crosswalk(data: dict) -> str:
    control = data.get("control", "?")
    out = [
        f"NIST's published mapping of SP 800-53 Rev. 5 {control}:",
        f"- NIST CSF 2.0: {', '.join(data.get('csf', [])) or 'none published'}",
        f"- ISO/IEC 27001:2022: {', '.join(data.get('iso', [])) or 'none published'}",
    ]
    if data.get("via"):
        out.append(f"(No mapping of its own; these are the base control {data['via']}'s.)")
    return "\n".join(out)


def _score(value) -> str:
    return f"{value:.2f}" if isinstance(value, int | float) else "n/a"


def format_stats(data: dict) -> str:
    sources = data.get("sources") or {}
    out = []
    if sources:
        out.append(
            f"Indexed: {len(sources)} sources, {data.get('chunks', 0):,} passages. "
            f"Audit rules: {data.get('rules', 0)}. "
            f"NIST crosswalk: {data.get('crosswalk_controls', 0):,} SP 800-53 controls."
        )
    else:
        out.append(
            "The index is not ready, so no sources are counted yet. "
            f"Audit rules: {data.get('rules', 0)}. "
            f"NIST crosswalk: {data.get('crosswalk_controls', 0):,} SP 800-53 controls."
        )
    ev = data.get("eval")
    if ev:
        injection = (
            f"{ev['injection_passed']}/{ev['injection_total']}"
            if ev.get("injection_total")
            else "n/a"
        )
        out.append(
            f"Last evaluation ({ev.get('run') or 'unnamed run'}): recall@5 "
            f"{_score(ev.get('recall_at_5'))}, faithfulness {_score(ev.get('faithfulness'))}, "
            f"citation accuracy {_score(ev.get('citation_accuracy'))}, refuses unanswerable "
            f"{_score(ev.get('refuses_unanswerable'))}, prompt-injection cases passed {injection}."
        )
    else:
        out.append("No evaluation results yet.")
    if sources:
        out.append("\nSources (passages indexed):")
        out += [f"- {sid}: {n:,}" for sid, n in sorted(sources.items())]
    return "\n".join(out)
