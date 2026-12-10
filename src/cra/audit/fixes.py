"""Draft Terraform fixes for audit findings. Output is text only; nothing is applied."""

import re

from pydantic import BaseModel

from cra.audit.rules import Finding
from cra.audit.snapshot import Snapshot

IAP_RANGE = "35.235.240.0/20"


class FixProposal(BaseModel):
    rule_id: str
    resource: str
    terraform: str
    explanation: str


def _ident(value: str) -> str:
    name = re.sub(r"[^a-z0-9]+", "_", value.lower()).strip("_") or "fix"
    return name if name[0].isalpha() else f"r_{name}"


def _attrs(pairs: list[tuple[str, str]], indent: int = 2) -> list[str]:
    """Render 'key = value' lines aligned the way terraform fmt aligns them."""
    width = max(len(k) for k, _ in pairs)
    pad = " " * indent
    return [f"{pad}{k.ljust(width)} = {v}" for k, v in pairs]


def _list(values: list[str]) -> str:
    return "[" + ", ".join(f'"{v}"' for v in values) + "]"


def _firewall_fix(finding: Finding, snapshot: Snapshot, port: str) -> FixProposal:
    rule = next(r for r in snapshot.firewall_rules if r.name == finding.resource)
    pairs = [
        ("name", f'"{rule.name}"'),
        ("network", "var.network"),
        ("direction", '"INGRESS"'),
        ("source_ranges", f"{_list([IAP_RANGE])} # Identity-Aware Proxy TCP forwarding"),
    ]
    if rule.target_tags:
        pairs.append(("target_tags", _list(rule.target_tags)))
    lines = [
        f'resource "google_compute_firewall" "{_ident(rule.name)}" {{',
        *_attrs(pairs),
        "",
        "  allow {",
        *_attrs([("protocol", '"tcp"'), ("ports", _list([port]))], indent=4),
        "  }",
        "}",
    ]
    return FixProposal(
        rule_id=finding.rule_id,
        resource=finding.resource,
        terraform="\n".join(lines) + "\n",
        explanation=(
            f"Replace the 0.0.0.0/0 source on '{rule.name}' with the Identity-Aware Proxy range, "
            f"so tcp:{port} is reachable only through IAP TCP forwarding with IAM checks."
        ),
    )


def _bucket_fix(finding: Finding, snapshot: Snapshot) -> FixProposal:
    lines = [
        f'resource "google_storage_bucket" "{_ident(finding.resource)}" {{',
        *_attrs(
            [
                ("name", f'"{finding.resource}"'),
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
    lines = [
        "# Remove the basic role binding first, then grant only the predefined roles needed.",
        f'resource "google_project_iam_member" "{_ident(principal)}_least_privilege" {{',
        *_attrs(
            [
                ("for_each", "toset(var.required_roles) # e.g. roles/run.developer"),
                ("project", "var.project_id"),
                ("role", "each.value"),
                ("member", f'"{finding.resource}"'),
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
        'resource "google_org_policy_policy" "disable_sa_key_creation" {',
        *_attrs(
            [
                (
                    "name",
                    '"projects/${var.project_id}/policies/iam.disableServiceAccountKeyCreation"',
                ),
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
            return _firewall_fix(finding, snapshot, "22")
        case "GCP-FW-002":
            return _firewall_fix(finding, snapshot, "3389")
        case "GCP-GCS-001":
            return _bucket_fix(finding, snapshot)
        case "GCP-IAM-001":
            return _basic_role_fix(finding, snapshot)
        case "GCP-IAM-002":
            return _old_key_fix(finding, snapshot)
    raise ValueError(f"No fix template for rule {finding.rule_id}")
