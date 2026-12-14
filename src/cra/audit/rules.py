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


# Control IDs: NIST SP 800-53 r5, PCI DSS v4.0 where it applies, and the CIS Google Cloud
# Platform Foundation Benchmark v3.0.0 recommendation number. Titles are our own words.
RULES: dict[str, RuleMeta] = {
    "GCP-FW-001": RuleMeta(
        "SSH open to the internet", "high", ["SC-7", "AC-17", "PCI 1.3.1", "CIS GCP 3.6"]
    ),
    "GCP-FW-002": RuleMeta(
        "RDP open to the internet", "high", ["SC-7", "AC-17", "PCI 1.3.1", "CIS GCP 3.7"]
    ),
    "GCP-GCS-001": RuleMeta(
        "Publicly readable bucket", "high", ["AC-3", "AC-6", "PCI 7.2.1", "CIS GCP 5.1"]
    ),
    "GCP-GCS-002": RuleMeta(
        "Bucket without uniform bucket-level access", "low", ["AC-3", "CIS GCP 5.2"]
    ),
    "GCP-IAM-001": RuleMeta(
        "Basic owner/editor role granted", "medium", ["AC-6", "PCI 7.2.2", "CIS GCP 1.5"]
    ),
    "GCP-IAM-002": RuleMeta(
        "User-managed key older than 90 days", "medium", ["IA-5", "PCI 8.3.9", "CIS GCP 1.7"]
    ),
    "GCP-IAM-003": RuleMeta(
        "Service account with an admin role", "high", ["AC-6", "PCI 7.2.2", "CIS GCP 1.5"]
    ),
    "GCP-IAM-004": RuleMeta(
        "Service Account User or Token Creator granted on the project",
        "medium",
        ["AC-6", "AC-5", "CIS GCP 1.6"],
    ),
    "GCP-IAM-005": RuleMeta(
        "Service account has user-managed keys", "low", ["IA-5", "CIS GCP 1.4"]
    ),
    "GCP-NET-001": RuleMeta("Default network exists", "medium", ["SC-7", "CM-7", "CIS GCP 3.1"]),
    "GCP-NET-002": RuleMeta(
        "Subnet without VPC flow logs", "low", ["AU-12", "SI-4", "PCI 10.2.1", "CIS GCP 3.8"]
    ),
    "GCP-VM-001": RuleMeta(
        "VM uses the default compute service account", "medium", ["AC-6", "CIS GCP 4.1"]
    ),
    "GCP-VM-002": RuleMeta(
        "Default service account with full Cloud API access", "high", ["AC-6", "CIS GCP 4.2"]
    ),
    "GCP-VM-003": RuleMeta("Serial port access enabled", "medium", ["AC-17", "CIS GCP 4.5"]),
    "GCP-VM-004": RuleMeta("IP forwarding enabled", "medium", ["SC-7", "CIS GCP 4.6"]),
    "GCP-VM-005": RuleMeta("Shielded VM secure boot off", "low", ["SI-7", "CIS GCP 4.8"]),
    "GCP-VM-006": RuleMeta(
        "VM has a public IP address", "medium", ["SC-7", "PCI 1.4.1", "CIS GCP 4.9"]
    ),
    "GCP-SQL-001": RuleMeta(
        "Cloud SQL accepts connections without SSL", "medium", ["SC-8", "PCI 4.2.1", "CIS GCP 6.4"]
    ),
    "GCP-SQL-002": RuleMeta(
        "Cloud SQL authorizes the whole internet", "high", ["SC-7", "PCI 1.3.1", "CIS GCP 6.5"]
    ),
    "GCP-SQL-003": RuleMeta("Cloud SQL has a public IP", "medium", ["SC-7", "CIS GCP 6.6"]),
    "GCP-SQL-004": RuleMeta("Cloud SQL automated backups off", "medium", ["CP-9", "CIS GCP 6.7"]),
    "GCP-BQ-001": RuleMeta(
        "Publicly accessible BigQuery dataset", "high", ["AC-3", "PCI 7.2.1", "CIS GCP 7.1"]
    ),
}
FULL_API_SCOPE = "https://www.googleapis.com/auth/cloud-platform"
SA_IMPERSONATION_ROLES = {"roles/iam.serviceAccountUser", "roles/iam.serviceAccountTokenCreator"}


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
        if (
            rule.disabled
            or rule.direction != "INGRESS"
            or not OPEN_RANGES & set(rule.source_ranges)
        ):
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


def _is_admin_role(role: str) -> bool:
    name = role.rsplit("/", 1)[-1].lower()
    return role in PRIVILEGED_ROLES or name.endswith("admin")


def _sa_admin(snapshot: Snapshot, now: datetime):
    for binding in snapshot.project_iam:
        if _is_admin_role(binding.role):
            for member in binding.members:
                if member.startswith("serviceAccount:"):
                    yield member, f"{binding.role} granted to a service account"


def _sa_impersonation(snapshot: Snapshot, now: datetime):
    for binding in snapshot.project_iam:
        if binding.role in SA_IMPERSONATION_ROLES:
            for member in binding.members:
                yield member, f"{binding.role} granted on the whole project"


def _user_keys(snapshot: Snapshot, now: datetime):
    seen = set()
    for key in snapshot.service_account_keys:
        if key.key_type == "USER_MANAGED" and key.service_account not in seen:
            seen.add(key.service_account)
            yield key.service_account, "Has user-managed keys; prefer attached accounts or WIF"


def _uniform_access(snapshot: Snapshot, now: datetime):
    for bucket in snapshot.buckets:
        if not bucket.uniform_bucket_level_access:
            yield bucket.name, "Uniform bucket-level access is off (object ACLs apply)"


def _default_network(snapshot: Snapshot, now: datetime):
    for net in snapshot.networks:
        if net.name == "default":
            yield net.name, "The default network exists"


def _flow_logs(snapshot: Snapshot, now: datetime):
    for sub in snapshot.subnetworks:
        if not sub.flow_logs:
            yield sub.name, f"VPC flow logs are off (network {sub.network or 'unknown'})"


def _default_sa(email: str) -> bool:
    return email.endswith("-compute@developer.gserviceaccount.com")


def _vms(snapshot: Snapshot):
    return (vm for vm in snapshot.instances if not vm.gke_node)


def _vm_default_sa(snapshot: Snapshot, now: datetime):
    for vm in _vms(snapshot):
        if any(_default_sa(a.email) for a in vm.service_accounts):
            yield vm.name, "Runs as the default compute service account"


def _vm_full_scope(snapshot: Snapshot, now: datetime):
    for vm in _vms(snapshot):
        if any(_default_sa(a.email) and FULL_API_SCOPE in a.scopes for a in vm.service_accounts):
            yield vm.name, "Default service account with the cloud-platform scope"


def _vm_flag(attr: str, value: bool, detail: str):
    def check(snapshot: Snapshot, now: datetime):
        for vm in _vms(snapshot):
            if getattr(vm, attr) is value:
                yield vm.name, detail

    return check


def _sql_flag(attr: str, value: bool, detail: str):
    def check(snapshot: Snapshot, now: datetime):
        for db in snapshot.sql_instances:
            if getattr(db, attr) is value:
                yield db.name, detail

    return check


def _sql_open(snapshot: Snapshot, now: datetime):
    for db in snapshot.sql_instances:
        if OPEN_RANGES & set(db.authorized_networks):
            yield db.name, "Authorized networks include 0.0.0.0/0"


def _public_datasets(snapshot: Snapshot, now: datetime):
    for ds in snapshot.bigquery_datasets:
        public = PUBLIC_MEMBERS & set(ds.members)
        if public:
            yield ds.name, f"Dataset access granted to {', '.join(sorted(public))}"


CHECKS: dict[str, Callable[[Snapshot, datetime], Iterator[tuple[str, str]]]] = {
    "GCP-FW-001": _fw_ssh,
    "GCP-FW-002": _fw_rdp,
    "GCP-GCS-001": _public_buckets,
    "GCP-GCS-002": _uniform_access,
    "GCP-IAM-001": _basic_roles,
    "GCP-IAM-002": _old_keys,
    "GCP-IAM-003": _sa_admin,
    "GCP-IAM-004": _sa_impersonation,
    "GCP-IAM-005": _user_keys,
    "GCP-NET-001": _default_network,
    "GCP-NET-002": _flow_logs,
    "GCP-VM-001": _vm_default_sa,
    "GCP-VM-002": _vm_full_scope,
    "GCP-VM-003": _vm_flag("serial_port_enabled", True, "Interactive serial port access is on"),
    "GCP-VM-004": _vm_flag("can_ip_forward", True, "IP forwarding is on"),
    "GCP-VM-005": _vm_flag("shielded_secure_boot", False, "Shielded VM secure boot is off"),
    "GCP-VM-006": _vm_flag("public_ip", True, "Has an external IP address"),
    "GCP-SQL-001": _sql_flag("require_ssl", False, "Accepts unencrypted connections"),
    "GCP-SQL-002": _sql_open,
    "GCP-SQL-003": _sql_flag("public_ip", True, "Has a public IP address"),
    "GCP-SQL-004": _sql_flag("backups_enabled", False, "Automated backups are off"),
    "GCP-BQ-001": _public_datasets,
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
