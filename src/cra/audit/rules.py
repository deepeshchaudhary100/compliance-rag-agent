"""Deterministic GCP misconfiguration rules, each mapped to control IDs.

Findings come from code, never from the model, so text inside a snapshot
cannot change what is reported.
"""

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal

from pydantic import BaseModel

from cra.audit.snapshot import Allowed, Snapshot

Severity = Literal["high", "medium", "low"]
OPEN_RANGES = {"0.0.0.0/0", "::/0"}
PRIVILEGED_ROLES = {"roles/owner", "roles/editor"}
PUBLIC_MEMBERS = {"allUsers", "allAuthenticatedUsers"}
MAX_KEY_AGE = timedelta(days=90)


class Finding(BaseModel):
    rule_id: str
    resource: str
    severity: Severity
    control_ids: list[str]
    detail: str


@dataclass(frozen=True)
class RuleMeta:
    title: str
    severity: Severity
    control_ids: list[str]


RULES: dict[str, RuleMeta] = {
    "GCP-FW-001": RuleMeta("SSH open to the internet", "high", ["SC-7", "AC-17", "PCI 1.3.1"]),
    "GCP-FW-002": RuleMeta("RDP open to the internet", "high", ["SC-7", "AC-17", "PCI 1.3.1"]),
    "GCP-GCS-001": RuleMeta("Publicly readable bucket", "high", ["AC-3", "AC-6", "PCI 7.2.1"]),
    "GCP-IAM-001": RuleMeta("Basic owner/editor role granted", "medium", ["AC-6", "PCI 7.2.2"]),
    "GCP-IAM-002": RuleMeta("User-managed key older than 90 days", "medium", ["IA-5", "PCI 8.3.9"]),
}


def _allows_port(allowed: Allowed, port: int) -> bool:
    if allowed.protocol.lower() not in {"tcp", "6", "all"}:  # GCP also accepts IANA number 6
        return False
    if not allowed.ports:
        return True
    for spec in allowed.ports:
        low, _, high = spec.partition("-")
        if int(low) <= port <= int(high or low):
            return True
    return False


def _open_port(snapshot: Snapshot, port: int) -> Iterator[tuple[str, str]]:
    for rule in snapshot.firewall_rules:
        if rule.direction != "INGRESS" or not OPEN_RANGES & set(rule.source_ranges):
            continue
        if any(_allows_port(a, port) for a in rule.allowed):
            ranges = sorted(OPEN_RANGES & set(rule.source_ranges))
            yield rule.name, f"Firewall rule allows tcp:{port} from {', '.join(ranges)}"


def _fw_ssh(snapshot: Snapshot, now: datetime):
    yield from _open_port(snapshot, 22)


def _fw_rdp(snapshot: Snapshot, now: datetime):
    yield from _open_port(snapshot, 3389)


def _public_buckets(snapshot: Snapshot, now: datetime):
    for bucket in snapshot.buckets:
        for binding in bucket.iam_bindings:
            public = PUBLIC_MEMBERS & set(binding.members)
            if public:
                yield bucket.name, f"{binding.role} granted to {', '.join(sorted(public))}"
                break


def _basic_roles(snapshot: Snapshot, now: datetime):
    for binding in snapshot.project_iam:
        if binding.role not in PRIVILEGED_ROLES:
            continue
        for member in binding.members:
            if member.startswith(("user:", "serviceAccount:")):
                yield member, f"{binding.role} granted at project level"


def _old_keys(snapshot: Snapshot, now: datetime):
    for key in snapshot.service_account_keys:
        age = now - key.valid_after
        if key.key_type == "USER_MANAGED" and age > MAX_KEY_AGE:
            yield key.service_account, f"User-managed key is {age.days} days old"


CHECKS: dict[str, Callable[[Snapshot, datetime], Iterator[tuple[str, str]]]] = {
    "GCP-FW-001": _fw_ssh,
    "GCP-FW-002": _fw_rdp,
    "GCP-GCS-001": _public_buckets,
    "GCP-IAM-001": _basic_roles,
    "GCP-IAM-002": _old_keys,
}


def audit(snapshot: Snapshot, now: datetime | None = None) -> list[Finding]:
    now = now or datetime.now(UTC)
    findings = []
    for rule_id, check in CHECKS.items():
        meta = RULES[rule_id]
        for resource, detail in check(snapshot, now):
            findings.append(
                Finding(
                    rule_id=rule_id,
                    resource=resource,
                    severity=meta.severity,
                    control_ids=list(meta.control_ids),
                    detail=detail,
                )
            )
    return findings
