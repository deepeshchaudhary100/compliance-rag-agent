"""PR guardrail: audit a `terraform show -json` plan and say where each finding lives.

The audit itself is the same deterministic rule set the server runs (cra.audit.rules); this
module adds what a pull request needs on top of it: which Terraform address produced each
finding, whether the plan changes that resource, which file and line declare it, the draft
HCL fix, and NIST CSF 2.0 / ISO 27001 mappings when a crosswalk file is available.

Everything here is offline. The plan and the .tf files are read as data, never executed.
"""

import hashlib
import json
import os
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from cra.audit import scanners
from cra.audit.fixes import propose_fix
from cra.audit.rules import RULES, Finding, Severity, audit, scanner_finding
from cra.audit.scanners import TOOL_NAMES, ScannerResult
from cra.audit.snapshot import Snapshot, SnapshotError, load_snapshot
from cra.audit.suggest import Suggestion, suggest
from cra.crosswalk import Crosswalk, normalize

SEVERITY_ORDER: dict[str, int] = {"high": 3, "medium": 2, "low": 1}
MARKER = "<!-- cra-guardrail -->"
UNCHANGED_ACTIONS = ({"no-op"}, {"read"}, {"delete"})

# Which resource types (and which of their attributes) can produce a rule's finding. The
# finding names the GCP resource (a firewall's name, a bucket, an IAM member); these say
# where to look for that name in the plan.
_IAM_PROJECT = {
    "google_project_iam_member": ("member",),
    "google_project_iam_binding": ("members",),
    "google_project_iam_policy": ("policy_data",),
}
_BUCKET_IAM = {
    "google_storage_bucket_iam_member": ("bucket",),
    "google_storage_bucket_iam_binding": ("bucket",),
}
_DATASET = {
    "google_bigquery_dataset": ("dataset_id",),
    "google_bigquery_dataset_iam_member": ("dataset_id",),
    "google_bigquery_dataset_iam_binding": ("dataset_id",),
}
RULE_SOURCES: dict[str, dict[str, tuple[str, ...]]] = {
    "GCP-FW": {"google_compute_firewall": ("name",)},
    "GCP-GCS-001": {**_BUCKET_IAM, "google_storage_bucket": ("name",)},
    "GCP-GCS-002": {"google_storage_bucket": ("name",)},
    "GCP-IAM-001": _IAM_PROJECT,
    "GCP-IAM-002": {"google_service_account_key": ("service_account_id",)},
    "GCP-IAM-003": _IAM_PROJECT,
    "GCP-IAM-004": _IAM_PROJECT,
    "GCP-IAM-005": {"google_service_account_key": ("service_account_id",)},
    "GCP-NET-001": {"google_compute_network": ("name",)},
    "GCP-NET-002": {"google_compute_subnetwork": ("name",)},
    "GCP-VM": {"google_compute_instance": ("name",)},
    "GCP-SQL": {"google_sql_database_instance": ("name",)},
    "GCP-BQ-001": _DATASET,
    "GCP-BQ-002": {"google_bigquery_dataset": ("dataset_id",)},
    "GCP-GCS-003": {"google_storage_bucket": ("name",)},
    "GCP-GKE": {"google_container_cluster": ("name",)},
    "GCP-KMS-001": {"google_kms_crypto_key": ("name",)},
}


class PlanError(ValueError):
    """The input is not a usable `terraform show -json` document."""


@dataclass
class PlanResource:
    address: str
    type: str
    values: dict


@dataclass
class Location:
    path: str  # relative to the repository root, with forward slashes
    line: int
    end_line: int
    file: Path | None = field(default=None, repr=False, compare=False)

    def to_dict(self) -> dict:
        return {"path": self.path, "line": self.line, "end_line": self.end_line}


@dataclass
class GuardrailFinding:
    finding: Finding
    title: str
    addresses: list[str] = field(default_factory=list)
    changed: bool = True
    location: Location | None = None
    fix: str | None = None
    fix_explanation: str | None = None
    crosswalk: dict[str, dict] = field(default_factory=dict)
    suggestion: Suggestion | None = None
    # Checkov / Trivy checks that reported the same problem on the same resource.
    also_reported_by: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        """Stable id for one finding, used to avoid posting the same inline comment twice."""
        return f"{self.finding.rule_id}:{self.finding.resource}"

    def to_dict(self) -> dict:
        return {
            **self.finding.model_dump(),
            "title": self.title,
            "addresses": self.addresses,
            "changed_in_plan": self.changed,
            "location": self.location.to_dict() if self.location else None,
            "fix": self.fix,
            "fix_explanation": self.fix_explanation,
            "crosswalk": self.crosswalk,
            "suggestion": self.suggestion.to_dict() if self.suggestion else None,
            "also_reported_by": self.also_reported_by,
        }


@dataclass
class Report:
    findings: list[GuardrailFinding]
    project_id: str
    is_plan: bool
    only_changed: bool
    skipped_unchanged: int
    resources: int
    crosswalk_controls: int
    plan_path: str = ""
    # Failed checks read from Checkov / Trivy reports, per tool, before de-duplication.
    scanner_results: dict[str, int] = field(default_factory=dict)

    def counts(self) -> dict[str, int]:
        out = {"high": 0, "medium": 0, "low": 0}
        for g in self.findings:
            out[g.finding.severity] += 1
        return out

    def fails(self, fail_on: str) -> bool:
        if fail_on == "never":
            return False
        floor = SEVERITY_ORDER[fail_on]
        return any(SEVERITY_ORDER[g.finding.severity] >= floor for g in self.findings)

    def to_dict(self) -> dict:
        return {
            "tool": "cra-guardrail",
            "plan": self.plan_path,
            "project_id": self.project_id,
            "is_plan": self.is_plan,
            "only_changed": self.only_changed,
            "skipped_unchanged": self.skipped_unchanged,
            "resources": self.resources,
            "rules": len(RULES),
            "scanner_results": self.scanner_results,
            "crosswalk_controls": self.crosswalk_controls,
            "counts": self.counts(),
            "findings": [g.to_dict() for g in self.findings],
        }


# --- reading the plan -------------------------------------------------------------------


def _json(data: bytes | str):
    if isinstance(data, bytes):
        data = data.decode("utf-8-sig")
    try:
        return json.loads(data)
    except json.JSONDecodeError as exc:
        raise PlanError(
            f"not JSON ({exc}); pass the output of `terraform show -json`, "
            "`checkov -o json` or `trivy config -f json`"
        ) from exc


def read_plan(data: bytes | str) -> dict:
    parsed = _json(data)
    if not isinstance(parsed, dict) or "format_version" not in parsed:
        raise PlanError("not `terraform show -json` output (no format_version)")
    if "planned_values" not in parsed and "values" not in parsed:
        raise PlanError("the document has neither planned_values nor values")
    return parsed


def _modules(module: dict) -> Iterator[dict]:
    yield module
    for child in module.get("child_modules") or []:
        if isinstance(child, dict):
            yield from _modules(child)


def plan_resources(plan: dict) -> list[PlanResource]:
    root = (plan.get("planned_values") or plan.get("values") or {}).get("root_module") or {}
    out = []
    for module in _modules(root):
        for res in module.get("resources") or []:
            if isinstance(res, dict) and res.get("mode", "managed") == "managed":
                out.append(
                    PlanResource(
                        address=str(res.get("address", "")),
                        type=str(res.get("type", "")),
                        values=res.get("values") if isinstance(res.get("values"), dict) else {},
                    )
                )
    return out


def changed_addresses(plan: dict) -> set[str] | None:
    """Addresses the plan creates, updates or replaces; None when the input is state, not a
    plan (then nothing is filtered)."""
    changes = plan.get("resource_changes")
    if changes is None:
        return None
    out = set()
    for rc in changes:
        if not isinstance(rc, dict):
            continue
        actions = set((rc.get("change") or {}).get("actions") or [])
        if actions and actions not in UNCHANGED_ACTIONS:
            out.add(str(rc.get("address", "")))
    return out


def _sources(rule_id: str) -> dict[str, tuple[str, ...]]:
    return RULE_SOURCES.get(rule_id) or RULE_SOURCES.get(rule_id.rsplit("-", 1)[0], {})


def _names(attr: str, value) -> set[str]:
    """The names an attribute can match: last path segment, 'b/' bucket prefix removed;
    policy_data is a JSON policy whose members are collected."""
    if attr == "policy_data" and isinstance(value, str):
        try:
            policy = json.loads(value)
        except ValueError:
            return set()
        return {m for b in policy.get("bindings") or [] for m in b.get("members") or []}
    values = value if isinstance(value, list) else [value]
    out = set()
    for v in values:
        if isinstance(v, str) and v:
            out.add(v)
            out.add(v.removeprefix("b/").rsplit("/", 1)[-1])
    return out


def _role_of(finding: Finding) -> str | None:
    first = finding.detail.split(" ", 1)[0]
    return first if first.startswith("roles/") else None


def _role_matches(res: PlanResource, role: str) -> bool:
    if res.values.get("role"):
        return res.values["role"] == role
    if res.type == "google_project_iam_policy":
        try:
            policy = json.loads(res.values.get("policy_data") or "{}")
        except ValueError:
            return False
        return any(b.get("role") == role for b in policy.get("bindings") or [])
    return False


def addresses_for(finding: Finding, resources: list[PlanResource]) -> list[str]:
    sources = _sources(finding.rule_id)
    hits = [
        r
        for r in resources
        if r.type in sources
        and any(finding.resource in _names(a, r.values.get(a)) for a in sources[r.type])
    ]
    role = _role_of(finding)
    if role:
        with_role = [r for r in hits if _role_matches(r, role)]
        hits = with_role or hits
    return [r.address for r in hits]


# --- finding the .tf block ----------------------------------------------------------------


_ADDR_PART = re.compile(r'\["[^"]*"\]|\[\d+\]')


def _split_address(address: str) -> tuple[list[str], str, str] | None:
    """'module.a.module.b.google_x.y["k"]' -> (['a', 'b'], 'google_x', 'y')."""
    parts = _ADDR_PART.sub("", address).split(".")
    modules = []
    while len(parts) >= 2 and parts[0] == "module":
        modules.append(parts[1])
        parts = parts[2:]
    if len(parts) != 2 or parts[0] == "data":
        return None
    return modules, parts[0], parts[1]


def _module_dir(plan: dict, root_dir: Path, modules: list[str]) -> Path | None:
    """Follow local module sources (./ or ../) in the plan's configuration section."""
    config = (plan.get("configuration") or {}).get("root_module") or {}
    here = root_dir
    for name in modules:
        call = (config.get("module_calls") or {}).get(name) or {}
        source = str(call.get("source") or "")
        if not source.startswith(("./", "../")):
            return None
        here = (here / source).resolve()
        config = call.get("module") or {}
    return here


def _strip_strings(line: str) -> str:
    out, in_str, i = [], False, 0
    while i < len(line):
        ch = line[i]
        if in_str:
            if ch == "\\":
                i += 1
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch == "#" or line.startswith("//", i):
            break
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _block_end(lines: list[str], start: int) -> int:
    depth, seen = 0, False
    for n in range(start, len(lines)):
        code = _strip_strings(lines[n])
        depth += code.count("{") - code.count("}")
        seen = seen or "{" in code
        if seen and depth <= 0:
            return n + 1
    return len(lines)


def locate(
    address: str, plan: dict, root_dir: Path, repo_root: Path, cache: dict | None = None
) -> Location | None:
    split = _split_address(address)
    if split is None:
        return None
    modules, kind, name = split
    directory = _module_dir(plan, root_dir, modules)
    if directory is None or not directory.is_dir():
        return None
    header = re.compile(rf'^\s*resource\s+"{re.escape(kind)}"\s+"{re.escape(name)}"\s*\{{')
    cache = {} if cache is None else cache
    for tf in sorted(directory.glob("*.tf")):
        if tf not in cache:
            try:
                cache[tf] = tf.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                cache[tf] = []
        lines = cache[tf]
        for n, line in enumerate(lines):
            if header.match(line):
                try:
                    rel = tf.resolve().relative_to(repo_root.resolve())
                except ValueError:
                    rel = Path(os.path.relpath(tf.resolve(), repo_root.resolve()))
                return Location(rel.as_posix(), n + 1, _block_end(lines, n), tf)
    return None


# --- the report ---------------------------------------------------------------------------


def _crosswalk_for(finding: Finding, crosswalk: Crosswalk | None) -> dict[str, dict]:
    if crosswalk is None:
        return {}
    nist = [c for c in finding.control_ids if normalize(c)]
    return crosswalk.many(dict.fromkeys(nist))


def read_scan(data: bytes | str) -> list[ScannerResult]:
    parsed = _json(data)
    if scanners.detect(parsed) is None:
        raise PlanError("not a Checkov (`-o json`) or Trivy (`config -f json`) report")
    try:
        return scanners.parse(parsed)
    except (scanners.ScannerShapeError, ValueError, TypeError) as exc:
        raise PlanError(f"could not read the scanner report: {exc}") from exc


def _inside(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def scanner_location(
    r: ScannerResult, root_dir: Path, repo_root: Path, cache: dict
) -> Location | None:
    """The .tf block a scanner pointed at: Checkov's repository-relative path first, then
    the file relative to the scanned directory. Only files inside the repository."""
    if not r.start_line:
        return None
    names = [n.lstrip("/") for n in (r.repo_file, r.file) if n]
    candidates = [repo_root / names[0]] if r.repo_file else []
    candidates += [base / n for n in names for base in (root_dir, repo_root)]
    for path in candidates:
        if path.is_file() and _inside(path, repo_root):
            if path not in cache:
                cache[path] = path.read_text(encoding="utf-8", errors="replace").splitlines()
            end = min(max(r.end_line, r.start_line), max(len(cache[path]), r.start_line))
            rel = path.resolve().relative_to(repo_root.resolve()).as_posix()
            return Location(rel, r.start_line, end, path)
    return None


def _scanner_findings(
    results: list[ScannerResult],
    natives: list[GuardrailFinding],
    changed: set[str] | None,
    only_changed: bool,
    root_dir: Path,
    repo_root: Path,
    cache: dict,
) -> tuple[list[GuardrailFinding], int]:
    """Scanner results as guardrail findings. A result that tests what a native rule tests,
    on a resource the native rule already reported, is folded into that finding."""
    out, skipped = [], 0
    for r in results:
        f = scanner_finding(r)
        label = f"{TOOL_NAMES[r.tool]} {r.check_id}"
        twin = next(
            (
                g
                for g in natives
                if f.same_as == g.finding.rule_id and r.resource and r.resource in g.addresses
            ),
            None,
        )
        if twin is not None:
            if label not in twin.also_reported_by:
                twin.also_reported_by.append(label)
            continue
        address = [r.resource] if _split_address(r.resource) else []
        is_changed = changed is None or not address or address[0] in changed
        if only_changed and not is_changed:
            skipped += 1
            continue
        g = GuardrailFinding(
            finding=f,
            title=f.title or r.check_id,
            addresses=address,
            changed=is_changed,
            location=scanner_location(r, root_dir, repo_root, cache),
        )
        if r.resolution or r.url:
            g.fix_explanation = " ".join(
                x for x in (r.resolution, f"Check documentation: {r.url}" if r.url else "") if x
            )
        out.append(g)
    return out, skipped


def check(
    plan_data: bytes | str,
    *,
    root_dir: Path | str = ".",
    repo_root: Path | str = ".",
    only_changed: bool = False,
    crosswalk_file: Path | str | None = None,
    now: datetime | None = None,
    plan_path: str = "",
    scans: list[bytes | str] = (),
) -> Report:
    """Audit a plan (or state). plan_data may also be a Checkov or Trivy report on its own;
    scans are more such reports, audited with the plan."""
    parsed = _json(plan_data)
    results: list[ScannerResult] = []
    if scanners.detect(parsed) is not None:
        results, plan = read_scan(plan_data), {}
        snapshot = Snapshot()
    else:
        plan = read_plan(plan_data)
        try:
            snapshot = load_snapshot(json.dumps(plan))
        except SnapshotError as exc:
            raise PlanError(str(exc)) from exc
    for scan in scans:
        results += read_scan(scan)
    resources = plan_resources(plan) if plan else []
    changed = changed_addresses(plan)
    crosswalk = Crosswalk(Path(crosswalk_file)) if crosswalk_file else None
    if crosswalk is not None and not crosswalk.available():
        crosswalk = None
    root_dir, repo_root = Path(root_dir), Path(repo_root)
    cache: dict = {}
    findings, skipped = [], 0
    natives: list[GuardrailFinding] = []
    for f in audit(snapshot, now=now or datetime.now(UTC)):
        addresses = addresses_for(f, resources)
        is_changed = changed is None or not addresses or any(a in changed for a in addresses)
        if only_changed and not is_changed:
            skipped += 1
            continue
        g = GuardrailFinding(
            finding=f, title=RULES[f.rule_id].title, addresses=addresses, changed=is_changed
        )
        for address in addresses:
            g.location = locate(address, plan, root_dir, repo_root, cache)
            if g.location:
                break
        try:
            fix = propose_fix(f, snapshot)
            g.fix, g.fix_explanation = fix.terraform, fix.explanation
        except (ValueError, StopIteration, KeyError):
            pass
        g.crosswalk = _crosswalk_for(f, crosswalk)
        if g.location and g.location.file in cache:
            g.suggestion = suggest(f, cache[g.location.file], g.location.line, snapshot)
        natives.append(g)
    scanned, scan_skipped = _scanner_findings(
        results, natives, changed, only_changed, root_dir, repo_root, cache
    )
    for g in scanned:
        g.crosswalk = _crosswalk_for(g.finding, crosswalk)
    findings = natives + scanned
    skipped += scan_skipped
    findings.sort(key=lambda g: (-SEVERITY_ORDER[g.finding.severity], g.finding.rule_id))
    return Report(
        findings=findings,
        project_id=snapshot.project_id,
        is_plan=changed is not None,
        only_changed=only_changed and changed is not None,
        skipped_unchanged=skipped,
        resources=len(resources),
        crosswalk_controls=crosswalk.size() if crosswalk else 0,
        plan_path=plan_path,
        scanner_results={
            TOOL_NAMES[t]: sum(r.tool == t for r in results)
            for t in sorted({r.tool for r in results})
        },
    )


# --- rendering ----------------------------------------------------------------------------

_SEV_LABEL = {"high": "HIGH", "medium": "MEDIUM", "low": "LOW"}


def _md_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def _code(text: str) -> str:
    return "`" + text.replace("`", "'") + "`"


def _controls(g: GuardrailFinding) -> str:
    return ", ".join(g.finding.control_ids) or "not mapped yet"


def _scanned_note(report: Report) -> str:
    if not report.scanner_results:
        return ""
    parts = ", ".join(f"{n} from {tool}" for tool, n in report.scanner_results.items())
    return (
        f" Scanner results read: {parts}; a check that repeats a native finding is folded into it."
    )


def _crosswalk_lines(g: GuardrailFinding) -> list[str]:
    lines = []
    for control, entry in g.crosswalk.items():
        csf = ", ".join(entry.get("csf") or []) or "none"
        iso = ", ".join(entry.get("iso") or []) or "none"
        via = f" (via {entry['via']})" if entry.get("via") else ""
        lines.append(f"- NIST {control}{via}: CSF 2.0 {csf}; ISO/IEC 27001:2022 {iso}")
    return lines


def _where(g: GuardrailFinding, repo: str = "", sha: str = "") -> str:
    if g.location:
        loc = f"{g.location.path}#L{g.location.line}"
        if repo and sha:
            url = f"https://github.com/{repo}/blob/{sha}/{loc}"
            return f"[{_md_cell(loc)}]({url})"
        return _code(loc)
    return "not found in .tf files"


def finding_markdown(g: GuardrailFinding, heading: bool = True) -> str:
    f = g.finding
    parts = []
    if heading:
        parts.append(f"**{_SEV_LABEL[f.severity]} · {f.rule_id} · {g.title}**")
    parts.append(f"{f.detail} (resource {_code(f.resource)}).")
    parts.append(f"Controls: {_controls(g)}")
    if f.tool and f.same_as:
        parts.append(f"Tests the same thing as the native rule {f.same_as}.")
    if f.url:
        parts.append(f"Check documentation: {f.url}")
    if g.also_reported_by:
        parts.append(f"Also reported by {', '.join(g.also_reported_by)}.")
    xw = _crosswalk_lines(g)
    if xw:
        parts.append("\n".join(xw))
    if g.suggestion and g.location:
        s = g.suggestion
        where = f"line {s.start_line}" + (f"-{s.end_line}" if s.end_line != s.start_line else "")
        parts.append(
            f"One-click fix for {_code(g.location.path)} {where}: {s.explanation} "
            "(posted as a GitHub suggestion when those lines are in the pull request's diff)"
        )
    if not g.fix and g.fix_explanation and f.tool:
        parts.append(f"How to fix ({f.tool}): {g.fix_explanation}")
    if g.fix:
        explanation = f"{g.fix_explanation}\n\n" if g.fix_explanation else ""
        parts.append(
            f"Suggested fix (draft, review before applying):\n\n{explanation}"
            f"```hcl\n{g.fix.rstrip()}\n```"
        )
    return "\n\n".join(parts)


def to_markdown(
    report: Report,
    repo: str = "",
    sha: str = "",
    inline_posted: int = 0,
    suggestions_posted: int = 0,
) -> str:
    c = report.counts()
    total = len(report.findings)
    scope = (
        "resources this plan creates or changes"
        if report.only_changed
        else "every resource in the plan"
        if report.is_plan
        else "every resource in the state"
    )
    head = [MARKER, "## Compliance guardrail"]
    checked = (
        f"{len(RULES)} deterministic GCP rules checked {report.resources} resources ({scope})."
        if report.resources or not report.scanner_results
        else "No plan given: only the scanner results are reported."
    ) + _scanned_note(report)
    if total == 0:
        head.append(f"No findings. {checked}")
    else:
        head.append(
            f"**{total} finding{'s' if total != 1 else ''}**: {c['high']} high, "
            f"{c['medium']} medium, {c['low']} low. {checked}"
        )
    notes = []
    if report.skipped_unchanged:
        notes.append(
            f"{report.skipped_unchanged} finding(s) on resources this plan leaves unchanged "
            "are not shown."
        )
    if inline_posted:
        notes.append(f"{inline_posted} finding(s) also posted as inline review comments.")
    if suggestions_posted:
        notes.append(
            f"{suggestions_posted} of them carry a one-click fix: **Commit suggestion** on the "
            "comment applies it."
        )
    if not report.crosswalk_controls:
        notes.append("NIST CSF 2.0 / ISO 27001 crosswalk not loaded for this run.")
    if notes:
        head.append(" ".join(notes))
    if total == 0:
        return "\n\n".join(head) + "\n"
    table = [
        "| Severity | Rule | Resource | Terraform | Where | Controls |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for g in report.findings:
        f = g.finding
        table.append(
            "| "
            + " | ".join(
                [
                    _SEV_LABEL[f.severity],
                    f"{f.rule_id} {_md_cell(g.title)}",
                    _code(_md_cell(f.resource)),
                    _code(", ".join(g.addresses)) if g.addresses else "",
                    _where(g, repo, sha),
                    _md_cell(_controls(g)),
                ]
            )
            + " |"
        )
    details = []
    for g in report.findings:
        f = g.finding
        summary = f"{_SEV_LABEL[f.severity]} · {f.rule_id} · {g.title} · {f.resource}"
        details.append(
            f"<details><summary>{_md_cell(summary)}</summary>\n\n"
            f"{finding_markdown(g, heading=False)}\n\n</details>"
        )
    footer = (
        "<sub>Findings come from code, not a model: the plan is read as data and nothing is "
        "applied. Fixes are drafts. Generated by "
        "[compliance-rag-agent](https://github.com/deepeshchaudhary100/compliance-rag-agent)"
        " guardrail.</sub>"
    )
    return "\n\n".join([*head, "\n".join(table), "\n\n".join(details), footer]) + "\n"


def to_text(report: Report) -> str:
    c = report.counts()
    lines = [
        f"cra-guardrail: {len(report.findings)} finding(s) "
        f"(high {c['high']}, medium {c['medium']}, low {c['low']}) in project "
        f"{report.project_id}; {report.resources} resources, {len(RULES)} rules"
        + "".join(f"; {n} {tool} result(s)" for tool, n in report.scanner_results.items())
        + (
            f"; {report.skipped_unchanged} on unchanged resources skipped"
            if report.skipped_unchanged
            else ""
        )
    ]
    for g in report.findings:
        f = g.finding
        where = f"{g.location.path}:{g.location.line}" if g.location else "-"
        lines.append(
            f"[{f.severity.upper():6}] {f.rule_id} {g.title}: {f.resource} "
            f"({', '.join(g.addresses) or 'no address'}) at {where}"
        )
        lines.append(f"         {f.detail}; controls {_controls(g)}")
        for x in _crosswalk_lines(g):
            lines.append(f"         {x[2:]}")
    return "\n".join(lines) + "\n"


def _escape_data(s: str) -> str:
    return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_prop(s: str) -> str:
    return _escape_data(s).replace(":", "%3A").replace(",", "%2C")


ANNOTATION_LEVEL: dict[Severity, str] = {"high": "error", "medium": "warning", "low": "notice"}


def annotations(report: Report) -> list[str]:
    """GitHub workflow commands; they show on the PR's Files tab with no token at all."""
    out = []
    for g in report.findings:
        f = g.finding
        props = [f"title={_escape_prop(f'{f.rule_id} {g.title}')}"]
        if g.location:
            props = [
                f"file={_escape_prop(g.location.path)}",
                f"line={g.location.line}",
                f"endLine={g.location.end_line}",
                *props,
            ]
        message = f"{f.detail} ({f.resource}). Controls: {_controls(g)}"
        out.append(f"::{ANNOTATION_LEVEL[f.severity]} {','.join(props)}::{_escape_data(message)}")
    return out


# --- SARIF (GitHub code scanning) --------------------------------------------------------

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note"}
SECURITY_SEVERITY = {"high": "8.0", "medium": "5.5", "low": "3.0"}  # code scanning's bands
TOOL_URI = "https://github.com/deepeshchaudhary100/compliance-rag-agent/tree/main/guardrail"


def _sarif_scanner_rule(f: Finding) -> dict:
    controls = ", ".join(f.control_ids) or "not mapped yet"
    title = f.title or f.rule_id
    rule = {
        "id": f.rule_id,
        "name": re.sub(r"[^A-Za-z0-9]+", "", title.title())[:100] or f.rule_id,
        "shortDescription": {"text": title},
        "fullDescription": {"text": f"{title}. Reported by {f.tool}. Controls: {controls}."},
        "help": {"text": f"{title}. Reported by {f.tool}. Mapped controls: {controls}."},
        "defaultConfiguration": {"level": SARIF_LEVEL[f.severity]},
        "properties": {
            "tags": ["security", "terraform", str(f.tool), *f.control_ids],
            "security-severity": SECURITY_SEVERITY[f.severity],
            "precision": "high",
        },
    }
    if f.url:
        rule["helpUri"] = f.url
    return rule


def _sarif_rule(rule_id: str) -> dict:
    meta = RULES[rule_id]
    controls = ", ".join(meta.control_ids)
    return {
        "id": rule_id,
        "name": re.sub(r"[^A-Za-z0-9]+", "", meta.title.title()),
        "shortDescription": {"text": meta.title},
        "fullDescription": {"text": f"{meta.title}. Controls: {controls}."},
        "help": {
            "text": f"{meta.title}. Mapped controls: {controls}. The PR comment carries a "
            "draft Terraform fix.",
            "markdown": f"**{meta.title}**\n\nMapped controls: {controls} (NIST SP 800-53 r5, "
            "PCI DSS v4.0, CIS GCP Foundation Benchmark v3.0.0).\n\nThe guardrail's pull "
            "request comment carries a draft Terraform fix.",
        },
        "defaultConfiguration": {"level": SARIF_LEVEL[meta.severity]},
        "properties": {
            "tags": ["security", "terraform", "gcp", *meta.control_ids],
            "security-severity": SECURITY_SEVERITY[meta.severity],
            "precision": "very-high",
        },
    }


def to_sarif(report: Report, category: str = "cra-guardrail") -> dict:
    """SARIF 2.1.0 for GitHub code scanning. A finding without a .tf location points at the
    plan file, because code scanning drops results that have no location."""
    results = []
    for g in report.findings:
        f = g.finding
        if g.location:
            uri, start, end = g.location.path, g.location.line, g.location.end_line
        else:
            uri, start, end = report.plan_path or "plan.json", 1, 1
        message = f"{f.detail} ({f.resource}). Controls: {_controls(g)}."
        if g.addresses:
            message += f" Terraform: {', '.join(g.addresses)}."
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL[f.severity],
                "message": {"text": message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": start, "endLine": end},
                        }
                    }
                ],
                "partialFingerprints": {
                    "craGuardrail/v1": hashlib.sha256(g.key.encode()).hexdigest()
                },
                "properties": {"severity": f.severity, "controls": f.control_ids},
            }
        )
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "cra-guardrail",
                        "informationUri": TOOL_URI,
                        "semanticVersion": "0.1.0",
                        "rules": [_sarif_rule(r) for r in RULES]
                        + list(
                            {
                                g.finding.rule_id: _sarif_scanner_rule(g.finding)
                                for g in report.findings
                                if g.finding.tool
                            }.values()
                        ),
                    }
                },
                "automationDetails": {"id": f"{category.strip('/')}/"},
                "results": results,
            }
        ],
    }
