"""Draft Terraform fixes for audit findings. Output is text only; nothing is applied.

Snapshot values are untrusted, so every string placed in HCL is escaped.
"""

import re

from pydantic import BaseModel

from cra.audit.rules import Finding
from cra.audit.snapshot import Allowed, FirewallRule, Snapshot

IAP_RANGE = "35.235.240.0/20"
_KEY_POLICY = "iam.disableServiceAccountKeyCreation"


class FixProposal(BaseModel):
    rule_id: str
    resource: str
    terraform: str
    explanation: str


def _q(value: str) -> str:
    """Quote a string for HCL: escape backslashes, quotes, newlines and template sequences."""
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("${", "$${")
        .replace("%{", "%%{")
    )
    return f'"{escaped}"'


def _ident(value: str) -> str:
    name = re.sub(r"[^a-z0-9]+", "_", value.lower()).strip("_") or "fix"
    return name if name[0].isalpha() else f"r_{name}"


def _attrs(pairs: list[tuple[str, str]], indent: int = 2) -> list[str]:
    """Render 'key = value' lines aligned the way terraform fmt aligns them."""
    width = max(len(k) for k, _ in pairs)
    pad = " " * indent
    return [f"{pad}{k.ljust(width)} = {v}" for k, v in pairs]


def _list(values: list[str]) -> str:
    return "[" + ", ".join(_q(v) for v in values) + "]"


def _without_port(spec: str, port: int) -> list[str]:
    low, _, high = spec.partition("-")
    lo, hi = int(low), int(high or low)
    if not lo <= port <= hi:
        return [spec]
    parts = []
    if lo <= port - 1:
        parts.append(str(lo) if lo == port - 1 else f"{lo}-{port - 1}")
    if port + 1 <= hi:
        parts.append(str(hi) if hi == port + 1 else f"{port + 1}-{hi}")
    return parts


def _remaining(rule: FirewallRule, port: int) -> tuple[list[Allowed], bool]:
    """What the rule allowed apart from `port`, and whether it allowed every port."""
    keep, all_ports = [], False
    for a in rule.allowed:
        proto = a.protocol.lower()
        if proto not in {"tcp", "6", "all"}:
            keep.append(a)
        elif not a.ports:
            all_ports = True
        else:
            rest = [p for spec in a.ports for p in _without_port(spec, port)]
            if rest:
                keep.append(Allowed(protocol=a.protocol, ports=rest))
    return keep, all_ports


def _allow_block(a: Allowed) -> list[str]:
    pairs = [("protocol", _q(a.protocol))]
    if a.ports:
        pairs.append(("ports", _list(a.ports)))
    return ["", "  allow {", *_attrs(pairs, indent=4), "  }"]


def _firewall_resource(
    label: str, name: str, ranges: list[str], comment: str, tags: list[str], allows: list[Allowed]
) -> list[str]:
    pairs = [
        ("name", _q(name)),
        ("network", "var.network"),
        ("direction", '"INGRESS"'),
        ("source_ranges", f"{_list(ranges)}{comment}"),
    ]
    if tags:
        pairs.append(("target_tags", _list(tags)))
    lines = [f'resource "google_compute_firewall" "{label}" {{', *_attrs(pairs)]
    for a in allows:
        lines += _allow_block(a)
    return [*lines, "}"]


def _firewall_fix(finding: Finding, snapshot: Snapshot, port: int) -> FixProposal:
    rule = next(r for r in snapshot.firewall_rules if r.name == finding.resource)
    base = _ident(rule.name)
    lines = _firewall_resource(
        f"{base}_{port}",
        rule.name,
        [IAP_RANGE],
        " # Identity-Aware Proxy TCP forwarding",
        rule.target_tags,
        [Allowed(protocol="tcp", ports=[str(port)])],
    )
    keep, all_ports = _remaining(rule, port)
    if keep:
        lines += [
            "",
            "# Other traffic the original rule allowed, unchanged. Review it as well.",
            *_firewall_resource(
                f"{base}_keep_{port}",
                f"{rule.name}-keep",
                rule.source_ranges,
                "",
                rule.target_tags,
                keep,
            ),
        ]
    if all_ports:
        lines += ["", "# The original rule allowed every port; add rules only for ports in use."]
    return FixProposal(
        rule_id=finding.rule_id,
        resource=finding.resource,
        terraform="\n".join(lines) + "\n",
        explanation=(
            f"Allow tcp:{port} on '{rule.name}' only from the Identity-Aware Proxy range, so it is "
            "reachable only through IAP TCP forwarding with IAM checks. Other traffic the rule "
            "allowed moves to a separate rule for review."
        ),
    )


def _bucket_fix(finding: Finding, snapshot: Snapshot) -> FixProposal:
    lines = [
        f'resource "google_storage_bucket" "{_ident(finding.resource)}" {{',
        *_attrs(
            [
                ("name", _q(finding.resource)),
                ("location", "var.location"),
                ("uniform_bucket_level_access", "true"),
                ("public_access_prevention", '"enforced"'),
            ]
        ),
        "}",
    ]
    return FixProposal(
        rule_id=finding.rule_id,
        resource=finding.resource,
        terraform="\n".join(lines) + "\n",
        explanation=(
            "Enforce public access prevention and remove the allUsers/allAuthenticatedUsers "
            "binding; share objects with signed URLs or named groups instead."
        ),
    )


def _basic_role_fix(finding: Finding, snapshot: Snapshot) -> FixProposal:
    principal = finding.resource.split(":", 1)[-1].split("@", 1)[0]
    role = finding.detail.split(" ", 1)[0].split("/")[-1]
    label = f"{_ident(f'{principal}_{role}')}_least_privilege"
    lines = [
        f"# Remove the roles/{role} binding first, then grant only the predefined roles needed.",
        f'resource "google_project_iam_member" "{label}" {{',
        *_attrs(
            [
                ("for_each", "toset(var.required_roles) # e.g. roles/run.developer"),
                ("project", "var.project_id"),
                ("role", "each.value"),
                ("member", _q(finding.resource)),
            ]
        ),
        "}",
    ]
    return FixProposal(
        rule_id=finding.rule_id,
        resource=finding.resource,
        terraform="\n".join(lines) + "\n",
        explanation=(
            f"Drop the project-level basic role from {finding.resource} and grant only the "
            "predefined roles it needs (least privilege)."
        ),
    )


def _old_key_fix(finding: Finding, snapshot: Snapshot) -> FixProposal:
    lines = [
        "# Stop new user-managed keys; delete or rotate the existing old key separately.",
        "# This policy is project-wide: apply it once even if several keys are flagged.",
        'resource "google_org_policy_policy" "disable_sa_key_creation" {',
        *_attrs(
            [
                ("name", f'"projects/${{var.project_id}}/policies/{_KEY_POLICY}"'),
                ("parent", '"projects/${var.project_id}"'),
            ]
        ),
        "",
        "  spec {",
        "    rules {",
        '      enforce = "TRUE"',
        "    }",
        "  }",
        "}",
    ]
    return FixProposal(
        rule_id=finding.rule_id,
        resource=finding.resource,
        terraform="\n".join(lines) + "\n",
        explanation=(
            f"Rotate or delete the old key for {finding.resource}, move the workload to "
            "attached service accounts or Workload Identity Federation, and block new keys."
        ),
    )


def propose_fix(finding: Finding, snapshot: Snapshot) -> FixProposal:
    match finding.rule_id:
        case "GCP-FW-001":
            return _firewall_fix(finding, snapshot, 22)
        case "GCP-FW-002":
            return _firewall_fix(finding, snapshot, 3389)
        case "GCP-GCS-001":
            return _bucket_fix(finding, snapshot)
        case "GCP-IAM-001":
            return _basic_role_fix(finding, snapshot)
        case "GCP-IAM-002":
            return _old_key_fix(finding, snapshot)
    raise ValueError(f"No fix template for rule {finding.rule_id}")
