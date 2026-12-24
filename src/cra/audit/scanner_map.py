"""Which Checkov and Trivy GCP checks map to which controls.

Two kinds of mapping, both kept to checks whose meaning is unambiguous from the tool's own
check title (Checkov 3.4, trivy-checks main as of Dec 2026):

* SAME_AS: the check tests what a native rule tests. The finding takes the native rule's
  title and controls (NIST SP 800-53 r5, PCI DSS v4.0, CIS GCP v3.0.0), and when a plan is
  audited too, it is folded into the native finding instead of being reported twice.
* FAMILY: the check belongs to a family with a clear NIST SP 800-53 r5 home (public access
  is AC-3, unrestricted ingress is SC-7, customer-managed keys are SC-12/SC-28, ...).

A check in neither table is still reported, as "not mapped". CSF 2.0 and ISO 27001 come
from NIST's crosswalk of these 800-53 IDs, as for the native rules.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Family:
    title: str
    controls: tuple[str, ...]
    severity: str  # used when the report gives no severity (Checkov without a platform key)


FAMILIES: dict[str, Family] = {
    "public": Family("Resource is publicly accessible", ("AC-3", "AC-6", "PCI 7.2.1"), "high"),
    "ingress": Family("Unrestricted network ingress", ("SC-7", "PCI 1.3.1"), "high"),
    "egress": Family("Unrestricted network egress", ("SC-7", "PCI 1.3.2"), "medium"),
    "private": Family("Service reachable from public networks", ("SC-7",), "medium"),
    "cmek": Family("Not encrypted with a customer-managed key", ("SC-12", "SC-28"), "low"),
    "key-protect": Family("Encryption key can be destroyed", ("SC-12",), "medium"),
    "audit-log": Family(
        "Audit logging is off or incomplete", ("AU-2", "AU-12", "PCI 10.2.1"), "medium"
    ),
    "log-retention": Family(
        "Logs can be deleted before their retention", ("AU-9", "AU-11"), "medium"
    ),
    "monitoring": Family("Monitoring is off", ("SI-4",), "low"),
    "tls": Family("Weak or missing encryption in transit", ("SC-8", "SC-13", "PCI 4.2.1"), "high"),
    "backup": Family("Backups or recovery points are off", ("CP-9", "CP-10"), "medium"),
    "dnssec": Family("DNS responses are not signed", ("SC-20",), "medium"),
    "weak-crypto": Family("Weak cryptographic algorithm", ("SC-13",), "medium"),
    "least-privilege": Family("Over-broad permissions", ("AC-6", "PCI 7.2.2"), "medium"),
    "sa-impersonation": Family(
        "Service account impersonation granted broadly", ("AC-6", "AC-5"), "medium"
    ),
    "authn": Family("Weak or legacy authentication", ("IA-2", "IA-5"), "high"),
    "legacy-authz": Family("Legacy authorization is on", ("AC-3",), "high"),
    "integrity": Family("Boot or node integrity protection is off", ("SI-7",), "medium"),
    "patching": Family("Automatic security updates are off", ("SI-2",), "low"),
    "least-functionality": Family("Unneeded database feature is on", ("CM-7",), "medium"),
    "signed-images": Family("Images are not verified before they run", ("CM-14", "SI-7"), "medium"),
    "vuln-scan": Family("Vulnerability scanning is off", ("RA-5",), "medium"),
    "os-login": Family(
        "SSH access is not tied to IAM identities", ("IA-2", "AC-2", "AC-17"), "medium"
    ),
    "federation": Family(
        "Workload identity federation accepts any external identity", ("AC-3", "IA-8"), "high"
    ),
}


def _ids(prefix: str, numbers) -> list[str]:
    return [f"{prefix}{n}" for n in numbers]


def _trivy(numbers) -> list[str]:
    return [f"AVD-GCP-{n:04d}" for n in numbers]


# check id -> native rule id
SAME_AS: dict[str, str] = {
    # Checkov
    "CKV_GCP_2": "GCP-FW-001",
    "CKV_GCP_3": "GCP-FW-002",
    "CKV_GCP_28": "GCP-GCS-001",
    "CKV_GCP_29": "GCP-GCS-002",
    "CKV_GCP_117": "GCP-IAM-001",
    "CKV_GCP_42": "GCP-IAM-003",
    "CKV_GCP_41": "GCP-IAM-004",
    "CKV2_GCP_3": "GCP-IAM-005",
    "CKV_GCP_27": "GCP-NET-001",
    "CKV_GCP_26": "GCP-NET-002",
    "CKV_GCP_30": "GCP-VM-001",
    "CKV_GCP_31": "GCP-VM-002",
    "CKV_GCP_35": "GCP-VM-003",
    "CKV_GCP_36": "GCP-VM-004",
    "CKV_GCP_39": "GCP-VM-005",
    "CKV_GCP_40": "GCP-VM-006",
    "CKV_GCP_6": "GCP-SQL-001",
    "CKV_GCP_11": "GCP-SQL-002",
    "CKV_GCP_60": "GCP-SQL-003",
    "CKV_GCP_14": "GCP-SQL-004",
    "CKV_GCP_15": "GCP-BQ-001",
    "CKV_GCP_81": "GCP-BQ-002",
    "CKV_GCP_43": "GCP-KMS-001",
    "CKV_GCP_71": "GCP-GKE-002",
    "CKV_GCP_18": "GCP-GKE-003",  # authorized networks include 0.0.0.0/0
    "CKV_GCP_12": "GCP-GKE-004",
    # Trivy
    "AVD-GCP-0071": "GCP-FW-001",
    "AVD-GCP-0070": "GCP-FW-002",
    "AVD-GCP-0001": "GCP-GCS-001",
    "AVD-GCP-0002": "GCP-GCS-002",
    "AVD-GCP-0007": "GCP-IAM-003",
    "AVD-GCP-0011": "GCP-IAM-004",
    "AVD-GCP-0010": "GCP-NET-001",
    "AVD-GCP-0029": "GCP-NET-002",
    "AVD-GCP-0044": "GCP-VM-001",
    "AVD-GCP-0032": "GCP-VM-003",
    "AVD-GCP-0043": "GCP-VM-004",
    "AVD-GCP-0067": "GCP-VM-005",
    "AVD-GCP-0031": "GCP-VM-006",
    "AVD-GCP-0015": "GCP-SQL-001",
    "AVD-GCP-0017": "GCP-SQL-002",
    "AVD-GCP-0024": "GCP-SQL-004",
    "AVD-GCP-0046": "GCP-BQ-001",
    "AVD-GCP-0066": "GCP-GCS-003",
    "AVD-GCP-0065": "GCP-KMS-001",
    "AVD-GCP-0055": "GCP-GKE-002",
    "AVD-GCP-0056": "GCP-GKE-004",
}

# family -> check ids
_FAMILY_CHECKS: dict[str, list[str]] = {
    "public": [
        *_ids("CKV_GCP_", [98, 99, 100, 101, 102, 107, 112, 113, 114]),
        *_ids("CKV2_GCP_", [6, 8, 9]),
    ],
    "ingress": [
        *_ids("CKV_GCP_", [75, 77, 88, 106, 128, 129, 130, 131, 132, 133, 134, 135, 136]),
        "CKV2_GCP_12",
        *_trivy([27, 72, 73, 74]),
    ],
    "egress": _trivy([35]),
    "private": [
        *_ids("CKV_GCP_", [20, 25, 64, 86, 87, 89, 94, 103, 124]),
        *_ids("CKV2_GCP_", [28, 32, 33, 34, 36]),
        *_trivy([53, 59, 61]),
    ],
    "cmek": [
        *_ids("CKV_GCP_", [37, 38, 80, 83, 84, 85, 90, 91, 92, 93, 96]),
        *_ids("CKV2_GCP_", [21, 22, 23, 24, 25, 26, 27, 35]),
        *_trivy([33, 34]),
    ],
    "key-protect": ["CKV_GCP_82", *_trivy([37])],
    "audit-log": [
        *_ids("CKV_GCP_", [1, 51, 52, 53, 54, 55, 56, 62, 104, 108, 109, 110, 111, 137]),
        *_ids("CKV_GCP_", [144, 145]),
        *_ids("CKV2_GCP_", [5, 13, 29, 30, 31]),
        *_trivy([14, 16, 18, 20, 22, 25, 60, 76, 77, 79]),
    ],
    "log-retention": ["CKV2_GCP_4"],
    "monitoring": ["CKV_GCP_8", "CKV_GCP_105", *_trivy([52])],
    "tls": ["CKV_GCP_4", "CKV_GCP_97", "CKV2_GCP_37", "CKV2_GCP_38", *_trivy([39])],
    "backup": ["CKV_GCP_78", "CKV2_GCP_20", *_trivy([78])],
    "dnssec": ["CKV_GCP_16", *_trivy([13])],
    "weak-crypto": ["CKV_GCP_17", *_trivy([12])],
    "least-privilege": [
        *_ids("CKV_GCP_", [46, 47, 48, 115, 116, 149]),
        "CKV2_GCP_1",
        *_trivy([4, 6, 8, 50]),
    ],
    "sa-impersonation": ["CKV_GCP_44", "CKV_GCP_45", "CKV_GCP_49", *_trivy([5, 9])],
    "authn": ["CKV_GCP_13", "CKV_GCP_95", "CKV2_GCP_7", *_trivy([64])],
    "legacy-authz": ["CKV_GCP_7", *_trivy([62])],
    "integrity": [
        *_ids("CKV_GCP_", [68, 72, 126, 127, 146, 147, 148]),
        *_trivy([41, 45]),
    ],
    "patching": ["CKV_GCP_10", "CKV_GCP_70", "CKV_GCP_79", "CKV_GCP_150", *_trivy([58])],
    "least-functionality": [
        *_ids("CKV_GCP_", [50, 58, 59, 142, 143]),
        *_trivy([19, 23, 26]),
    ],
    "signed-images": ["CKV_GCP_66"],
    "vuln-scan": ["CKV2_GCP_11"],
    "os-login": ["CKV_GCP_32", "CKV_GCP_33", "CKV_GCP_34", *_trivy([30, 36, 42])],
    "federation": ["CKV_GCP_118", "CKV_GCP_125", *_trivy([68])],
}

FAMILY_OF: dict[str, str] = {
    check: family for family, checks in _FAMILY_CHECKS.items() for check in checks
}
assert not set(FAMILY_OF) & set(SAME_AS), "a check is mapped twice"


def mapped_checks() -> dict[str, int]:
    """How many checks of each tool are mapped (for the README's coverage table)."""
    out = {"checkov": 0, "trivy": 0}
    for check in {*SAME_AS, *FAMILY_OF}:
        out["trivy" if check.startswith("AVD-") else "checkov"] += 1
    return out
