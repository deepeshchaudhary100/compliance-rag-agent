"""Read Checkov and Trivy misconfiguration results, so their hundreds of maintained checks
feed the same audit as the native rules.

Both reports are read as data: nothing in them is executed or fetched, and their text
(titles, messages) is only displayed. Only failed checks are kept. Each result is mapped to
control IDs where the mapping is solid (cra.audit.scanner_map): a check that tests the same
thing as a native rule takes that rule's controls and title; a check in a well-defined
family (public access, unrestricted ingress, customer-managed keys, ...) takes the family's
NIST SP 800-53 r5 controls. Every other failed check is kept, unmapped, so nothing a
scanner found disappears from the report.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel

Tool = Literal["checkov", "trivy"]
TOOL_NAMES = {"checkov": "Checkov", "trivy": "Trivy"}
_SEVERITY = {
    "CRITICAL": "high",
    "HIGH": "high",
    "MEDIUM": "medium",
    "MODERATE": "medium",
    "LOW": "low",
    "INFO": "low",
}


class ScannerShapeError(ValueError):
    """A scanner report field does not have the shape the tool documents."""


class ScannerResult(BaseModel):
    """One failed check from an external scanner, as the snapshot carries it."""

    tool: Tool
    check_id: str
    title: str = ""
    severity: Literal["high", "medium", "low"] | None = None  # None: the report gave none
    resource: str = ""  # Terraform address, e.g. google_compute_firewall.ssh
    file: str = ""  # as the report names it (relative to the scanned directory)
    repo_file: str = ""  # Checkov's path relative to the repository root, if it gave one
    start_line: int = 0
    end_line: int = 0
    url: str = ""  # the check's documentation
    resolution: str = ""  # the tool's own advice (Trivy)


def detect(parsed: Any) -> Tool | None:
    """'checkov' or 'trivy' when parsed is one of their JSON reports, else None."""
    reports = parsed if isinstance(parsed, list) else [parsed]
    if reports and all(isinstance(r, dict) and "check_type" in r for r in reports):
        if all("results" in r or "summary" in r for r in reports):
            return "checkov"
    if (
        isinstance(parsed, dict)
        and "Results" in parsed
        and ("SchemaVersion" in parsed or "ArtifactName" in parsed)
    ):
        return "trivy"
    return None


def _str(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _int(value: Any) -> int:
    return value if isinstance(value, int) and value > 0 else 0


def _list(value: Any, what: str) -> list:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ScannerShapeError(f"{what} should be a list")
    return value


def _dict(value: Any, what: str) -> dict:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ScannerShapeError(f"{what} should be an object")
    return value


def _severity(value: Any) -> str | None:
    return _SEVERITY.get(_str(value).upper())


def from_checkov(parsed: Any) -> list[ScannerResult]:
    """`checkov -o json`: one report, or a list of them when several frameworks ran."""
    out = []
    for report in parsed if isinstance(parsed, list) else [parsed]:
        report = _dict(report, "checkov report")
        results = _dict(report.get("results"), "results")
        for item in _list(results.get("failed_checks"), "failed_checks"):
            item = _dict(item, "failed check")
            lines = _list(item.get("file_line_range"), "file_line_range")
            start = _int(lines[0]) if lines else 0
            end = _int(lines[1]) if len(lines) > 1 else start
            out.append(
                ScannerResult(
                    tool="checkov",
                    check_id=_str(item.get("check_id")),
                    title=_str(item.get("check_name")),
                    severity=_severity(item.get("severity")),
                    resource=_str(item.get("resource_address")) or _str(item.get("resource")),
                    file=_str(item.get("file_path")),
                    repo_file=_str(item.get("repo_file_path")),
                    start_line=start,
                    end_line=max(end, start),
                    url=_str(item.get("guideline")),
                )
            )
    return [r for r in out if r.check_id]


def trivy_id(value: str) -> str:
    """Trivy reports a check as AVD-GCP-0001 (older releases) or GCP-0001 (newer ones,
    with AVD-GCP-0001 kept as an alias): use the AVD form for both."""
    value = value.strip().upper()
    return value if value.startswith("AVD-") or not value else f"AVD-{value}"


def from_trivy(parsed: dict) -> list[ScannerResult]:
    """`trivy config -f json` (or `trivy fs --scanners misconfig -f json`)."""
    out = []
    for result in _list(parsed.get("Results"), "Results"):
        result = _dict(result, "result")
        target = _str(result.get("Target"))
        for m in _list(result.get("Misconfigurations"), "Misconfigurations"):
            m = _dict(m, "misconfiguration")
            if _str(m.get("Status")).upper() not in {"", "FAIL"}:
                continue  # --include-non-failures adds PASS and EXCEPTION rows
            cause = _dict(m.get("CauseMetadata"), "CauseMetadata")
            start = _int(cause.get("StartLine"))
            out.append(
                ScannerResult(
                    tool="trivy",
                    check_id=trivy_id(_str(m.get("AVDID")) or _str(m.get("ID"))),
                    title=_str(m.get("Title")),
                    severity=_severity(m.get("Severity")),
                    resource=_str(cause.get("Resource")),
                    file=target,
                    start_line=start,
                    end_line=max(_int(cause.get("EndLine")), start),
                    url=_str(m.get("PrimaryURL")),
                    resolution=_str(m.get("Resolution")),
                )
            )
    return [r for r in out if r.check_id]


def parse(parsed: Any) -> list[ScannerResult]:
    """Failed checks from a Checkov or Trivy report, one per check and resource."""
    tool = detect(parsed)
    if tool is None:
        raise ScannerShapeError("not a Checkov or Trivy JSON report")
    results = from_checkov(parsed) if tool == "checkov" else from_trivy(parsed)
    seen, out = set(), []
    for r in results:
        key = (r.tool, r.check_id, r.resource, r.file, r.start_line)
        if key not in seen:
            seen.add(key)
            out.append(r)
    return out
