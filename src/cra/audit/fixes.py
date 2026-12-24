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


def _block(header: str, pairs: list[tuple[str, str]], nested: dict | None = None) -> list[str]:
    """A resource block; nested: {block name: pairs} rendered inside it."""
    lines = [f"{header} {{", *_attrs(pairs)]
    for name, inner in (nested or {}).items():
        lines += ["", f"  {name} {{", *_attrs(inner, indent=4), "  }"]
    return [*lines, "}"]


def _simple(finding: Finding, lines: list[str], explanation: str) -> FixProposal:
    return FixProposal(
        rule_id=finding.rule_id,
        resource=finding.resource,
        terraform="\n".join(lines) + "\n",
        explanation=explanation,
    )


def _iam_remove_fix(finding: Finding, snapshot: Snapshot) -> FixProposal:
    role = finding.detail.split(" ", 1)[0]
    label = _ident(f"{finding.resource.split(':', 1)[-1].split('@', 1)[0]}_scoped")
    lines = [
        f"# Remove the project-level {role} binding for this member, then grant",
        "# a narrower role on only the resources it needs, for example:",
        *_block(
            f'resource "google_service_account_iam_member" "{label}"',
            [
                ("service_account_id", "var.target_service_account_id"),
                ("role", _q("roles/iam.serviceAccountUser")),
                ("member", _q(finding.resource)),
            ],
        ),
    ]
    if finding.rule_id == "GCP-IAM-003":
        lines = [
            f"# Remove {role} from this service account and grant predefined, non-admin roles.",
            *_block(
                f'resource "google_project_iam_member" "{label}"',
                [
                    ("for_each", "toset(var.required_roles) # e.g. roles/run.developer"),
                    ("project", "var.project_id"),
                    ("role", "each.value"),
                    ("member", _q(finding.resource)),
                ],
            ),
        ]
    return _simple(
        finding,
        lines,
        f"Replace the project-wide {role} grant on {finding.resource} with the narrowest role "
        "on only the resources it needs.",
    )


def _bucket_uniform_fix(finding: Finding, snapshot: Snapshot) -> FixProposal:
    lines = _block(
        f'resource "google_storage_bucket" "{_ident(finding.resource)}"',
        [
            ("name", _q(finding.resource)),
            ("location", "var.location"),
            ("uniform_bucket_level_access", "true"),
        ],
    )
    return _simple(
        finding,
        lines,
        "Turn on uniform bucket-level access so only IAM controls access; move any object ACL "
        "grants to IAM bindings first.",
    )


def _network_fix(finding: Finding, snapshot: Snapshot) -> FixProposal:
    if finding.rule_id == "GCP-NET-001":
        lines = [
            "# Move workloads to a custom-mode network, then delete the default network.",
            *_block(
                'resource "google_compute_network" "custom"',
                [("name", '"prod-vpc"'), ("auto_create_subnetworks", "false")],
            ),
        ]
        return _simple(
            finding,
            lines,
            "Create a custom-mode VPC with only the subnets and firewall rules you need, move "
            "workloads to it, and delete the default network and its permissive rules.",
        )
    sub = next((x for x in snapshot.subnetworks if x.name == finding.resource), None)
    lines = _block(
        f'resource "google_compute_subnetwork" "{_ident(finding.resource)}"',
        [
            ("name", _q(finding.resource)),
            ("network", _q(sub.network) if sub and sub.network else "var.network"),
            ("region", "var.region"),
            ("ip_cidr_range", "var.ip_cidr_range"),
        ],
        {
            "log_config": [
                ("aggregation_interval", '"INTERVAL_5_SEC"'),
                ("flow_sampling", "0.5"),
                ("metadata", '"INCLUDE_ALL_METADATA"'),
            ]
        },
    )
    return _simple(finding, lines, "Enable VPC flow logs on the subnet for network forensics.")


_VM_TEXT = {
    "GCP-VM-001": "Attach a dedicated, least-privilege service account instead of the default one.",
    "GCP-VM-002": "Use a dedicated service account; with IAM roles scoped down, the "
    "cloud-platform scope no longer grants broad access.",
    "GCP-VM-003": "Turn off interactive serial port access.",
    "GCP-VM-004": "Turn off IP forwarding unless the VM is a router or NAT appliance.",
    "GCP-VM-005": "Turn on Shielded VM secure boot, vTPM and integrity monitoring.",
    "GCP-VM-006": "Remove the external IP; reach the VM through IAP and use Cloud NAT for egress.",
}


def _vm_fix(finding: Finding, snapshot: Snapshot) -> FixProposal:
    pairs = [
        ("name", _q(finding.resource)),
        ("machine_type", "var.machine_type"),
        ("zone", "var.zone"),
    ]
    nested: dict[str, list[tuple[str, str]]] = {}
    match finding.rule_id:
        case "GCP-VM-001" | "GCP-VM-002":
            nested["service_account"] = [
                ("email", "google_service_account.vm.email"),
                ("scopes", '["cloud-platform"] # access is limited by the account\'s IAM roles'),
            ]
        case "GCP-VM-003":
            pairs.append(("metadata", '{ "serial-port-enable" = "false" }'))
        case "GCP-VM-004":
            pairs.append(("can_ip_forward", "false"))
        case "GCP-VM-005":
            nested["shielded_instance_config"] = [
                ("enable_secure_boot", "true"),
                ("enable_vtpm", "true"),
                ("enable_integrity_monitoring", "true"),
            ]
        case "GCP-VM-006":
            nested["network_interface"] = [
                ("subnetwork", "var.subnetwork # no access_config block: no external IP"),
            ]
    lines = [
        "# Only the changed settings are shown; keep the instance's other arguments.",
        *_block(f'resource "google_compute_instance" "{_ident(finding.resource)}"', pairs, nested),
    ]
    return _simple(finding, lines, _VM_TEXT[finding.rule_id])


_SQL_TEXT = {
    "GCP-SQL-001": "Require SSL/TLS for every connection.",
    "GCP-SQL-002": "Remove 0.0.0.0/0 from authorized networks; connect through the Cloud SQL "
    "Auth Proxy or private IP.",
    "GCP-SQL-003": "Use private IP only and connect through the Cloud SQL Auth Proxy.",
    "GCP-SQL-004": "Turn on automated backups and point-in-time recovery.",
}


def _sql_fix(finding: Finding, snapshot: Snapshot) -> FixProposal:
    settings = {
        "GCP-SQL-001": ("ip_configuration", [("ssl_mode", '"ENCRYPTED_ONLY"')]),
        "GCP-SQL-002": (
            "ip_configuration",
            [("ipv4_enabled", "false"), ("private_network", "var.network")],
        ),
        "GCP-SQL-003": (
            "ip_configuration",
            [("ipv4_enabled", "false"), ("private_network", "var.network")],
        ),
        "GCP-SQL-004": (
            "backup_configuration",
            [("enabled", "true"), ("point_in_time_recovery_enabled", "true")],
        ),
    }[finding.rule_id]
    name, inner = settings
    lines = [
        "# Only the changed settings are shown; keep the instance's other arguments.",
        f'resource "google_sql_database_instance" "{_ident(finding.resource)}" {{',
        *_attrs([("name", _q(finding.resource)), ("database_version", "var.database_version")]),
        "",
        "  settings {",
        *_attrs([("tier", "var.tier")], indent=4),
        "",
        f"    {name} {{",
        *_attrs(inner, indent=6),
        "    }",
        "  }",
        "}",
    ]
    return _simple(finding, lines, _SQL_TEXT[finding.rule_id])


def _dataset_fix(finding: Finding, snapshot: Snapshot) -> FixProposal:
    lines = [
        "# Remove the allUsers / allAuthenticatedUsers access entries, then grant named groups:",
        *_block(
            f'resource "google_bigquery_dataset_iam_member" "{_ident(finding.resource)}_readers"',
            [
                ("dataset_id", _q(finding.resource)),
                ("role", '"roles/bigquery.dataViewer"'),
                ("member", '"group:data-readers@example.com"'),
            ],
        ),
    ]
    return _simple(finding, lines, "Remove public access from the dataset; grant named groups.")


def _key_inventory_fix(finding: Finding, snapshot: Snapshot) -> FixProposal:
    fix = _old_key_fix(finding, snapshot)
    return fix.model_copy(
        update={
            "explanation": f"Replace the user-managed keys of {finding.resource} with an attached "
            "service account or Workload Identity Federation, then block new keys."
        }
    )


_KEY = "google_kms_crypto_key.data.id # a key in the same location as the data"


def _cmek_fix(finding: Finding, snapshot: Snapshot) -> FixProposal:
    label = _ident(finding.resource)
    key_note = [
        "# The service agent of the product needs roles/cloudkms.cryptoKeyEncrypterDecrypter",
        "# on the key.",
    ]
    match finding.rule_id:
        case "GCP-GCS-003":
            body = _block(
                f'resource "google_storage_bucket" "{label}"',
                [("name", _q(finding.resource)), ("location", "var.location")],
                {"encryption": [("default_kms_key_name", _KEY)]},
            )
            what = "the bucket's new objects"
        case "GCP-SQL-005":
            body = _block(
                f'resource "google_sql_database_instance" "{label}"',
                [
                    ("name", _q(finding.resource)),
                    ("database_version", "var.database_version"),
                    ("encryption_key_name", _KEY),
                ],
            )
            what = "the instance's disk and backups"
            key_note[-1] = "# on the key. Setting a key on an existing instance recreates it."
        case _:
            body = _block(
                f'resource "google_bigquery_dataset" "{label}"',
                [("dataset_id", _q(finding.resource)), ("location", "var.location")],
                {"default_encryption_configuration": [("kms_key_name", _KEY)]},
            )
            what = "new tables in the dataset"
    lines = [
        "# Only the changed settings are shown; keep the resource's other arguments.",
        *key_note,
        *body,
    ]
    return _simple(finding, lines, f"Encrypt {what} with a Cloud KMS key you control.")


def _kms_fix(finding: Finding, snapshot: Snapshot) -> FixProposal:
    key = next((k for k in snapshot.kms_keys if k.name == finding.resource), None)
    ring = (
        f"google_kms_key_ring.{_ident(key.key_ring)}.id"
        if key and key.key_ring
        else "var.key_ring_id"
    )
    lines = _block(
        f'resource "google_kms_crypto_key" "{_ident(finding.resource)}"',
        [
            ("name", _q(finding.resource)),
            ("key_ring", ring),
            ("rotation_period", '"7776000s" # 90 days'),
        ],
    )
    return _simple(
        finding,
        lines,
        "Rotate the key automatically at least every 90 days; older key versions keep "
        "decrypting existing data.",
    )


_GKE_TEXT = {
    "GCP-GKE-001": "Turn on Workload Identity so pods use their own Kubernetes service accounts, "
    "mapped to IAM, instead of the node's service account.",
    "GCP-GKE-002": "Turn on Shielded GKE nodes (verified node identity and boot integrity).",
    "GCP-GKE-003": "Allow the control plane only from your own networks, or use a private "
    "endpoint reached through a bastion, Connect Gateway or a VPN.",
    "GCP-GKE-004": "Enforce Kubernetes NetworkPolicy. New clusters can use GKE Dataplane V2 "
    '(datapath_provider = "ADVANCED_DATAPATH") instead, which enforces it natively.',
}


def _gke_fix(finding: Finding, snapshot: Snapshot) -> FixProposal:
    pairs = [("name", _q(finding.resource)), ("location", "var.location")]
    nested: dict[str, list[tuple[str, str]]] = {}
    match finding.rule_id:
        case "GCP-GKE-001":
            nested["workload_identity_config"] = [
                ("workload_pool", '"${var.project_id}.svc.id.goog"')
            ]
        case "GCP-GKE-002":
            pairs.append(("enable_shielded_nodes", "true"))
        case "GCP-GKE-003":
            pass  # a nested block inside a nested block: written out below
        case "GCP-GKE-004":
            nested["network_policy"] = [("enabled", "true"), ("provider", '"CALICO"')]
    body = _block(
        f'resource "google_container_cluster" "{_ident(finding.resource)}"', pairs, nested
    )
    if finding.rule_id == "GCP-GKE-004":
        body[-1:] = [
            "",
            "  addons_config {",
            "    network_policy_config {",
            "      disabled = false",
            "    }",
            "  }",
            "}",
        ]
    if finding.rule_id == "GCP-GKE-003":
        body[-1:] = [
            "",
            "  master_authorized_networks_config {",
            "    cidr_blocks {",
            *_attrs([("cidr_block", "var.admin_cidr"), ("display_name", '"admin"')], indent=6),
            "    }",
            "  }",
            "}",
        ]
    lines = ["# Only the changed settings are shown; keep the cluster's other arguments.", *body]
    if finding.rule_id == "GCP-GKE-001":
        lines += [
            "",
            "# And in each node pool's node_config:",
            '#   workload_metadata_config { mode = "GKE_METADATA" }',
        ]
    return _simple(finding, lines, _GKE_TEXT[finding.rule_id])


_FIXERS = {
    "GCP-GCS-002": _bucket_uniform_fix,
    "GCP-GCS-003": _cmek_fix,
    "GCP-SQL-005": _cmek_fix,
    "GCP-BQ-002": _cmek_fix,
    "GCP-KMS-001": _kms_fix,
    **{f"GCP-GKE-00{i}": _gke_fix for i in range(1, 5)},
    "GCP-IAM-003": _iam_remove_fix,
    "GCP-IAM-004": _iam_remove_fix,
    "GCP-IAM-005": _key_inventory_fix,
    "GCP-NET-001": _network_fix,
    "GCP-NET-002": _network_fix,
    "GCP-BQ-001": _dataset_fix,
    **{f"GCP-VM-00{i}": _vm_fix for i in range(1, 7)},
    **{f"GCP-SQL-00{i}": _sql_fix for i in range(1, 5)},
}


def _scanner_fix(finding: Finding) -> FixProposal:
    """A Checkov / Trivy finding has no template of ours: point at the block to change."""
    tool = {"checkov": "Checkov", "trivy": "Trivy"}.get(finding.tool or "", "Scanner")
    lines = [
        f"# {tool} {finding.rule_id}: {finding.title or 'failed check'}".replace("\n", " "),
        f"# Change the block of {finding.resource}".replace("\n", " "),
    ]
    if finding.same_as:
        lines.append(f"# Same problem as native rule {finding.same_as}; audit the plan for its fix")
    if finding.url and finding.url.startswith("https://"):
        lines.append(f"# Remediation guide: {finding.url}".replace("\n", " "))
    return FixProposal(
        rule_id=finding.rule_id,
        resource=finding.resource,
        terraform="\n".join(lines) + "\n",
        explanation=f"{tool} reported this check; its own documentation describes the fix.",
    )


def propose_fix(finding: Finding, snapshot: Snapshot) -> FixProposal:
    if finding.tool:
        return _scanner_fix(finding)
    if finding.rule_id in _FIXERS:
        return _FIXERS[finding.rule_id](finding, snapshot)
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
