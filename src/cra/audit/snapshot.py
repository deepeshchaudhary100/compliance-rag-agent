"""GCP configuration snapshot: a subset of what Cloud Asset Inventory exports."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from cra.audit.scanners import ScannerResult


class SnapshotError(ValueError):
    """The snapshot is not valid JSON or does not match the expected shape."""


PortSpec = Annotated[str, Field(pattern=r"^\d{1,5}(-\d{1,5})?$")]


class Allowed(BaseModel):
    protocol: str
    ports: list[PortSpec] = []


class FirewallRule(BaseModel):
    name: str
    direction: Literal["INGRESS", "EGRESS"] = "INGRESS"
    source_ranges: list[str] = []
    allowed: list[Allowed] = []
    target_tags: list[str] = []
    description: str = ""
    disabled: bool = False


class IamBinding(BaseModel):
    role: str
    members: list[str] = []


class Bucket(BaseModel):
    name: str
    iam_bindings: list[IamBinding] = []
    public_access_prevention: str = "inherited"
    uniform_bucket_level_access: bool = False
    # Encrypted by default with a customer-managed (Cloud KMS) key. Unknown: not reported.
    cmek: bool = True


class ServiceAccountKey(BaseModel):
    service_account: str
    key_type: Literal["USER_MANAGED", "SYSTEM_MANAGED"]
    valid_after: datetime

    @field_validator("valid_after")
    @classmethod
    def _assume_utc(cls, value: datetime) -> datetime:
        return value if value.tzinfo else value.replace(tzinfo=UTC)


class Network(BaseModel):
    name: str
    auto_create_subnetworks: bool = False


class Subnetwork(BaseModel):
    name: str
    network: str = ""
    flow_logs: bool = False


class InstanceServiceAccount(BaseModel):
    email: str
    scopes: list[str] = []


class Instance(BaseModel):
    """A Compute Engine VM. Unknown settings default to the safe value: not reported."""

    name: str
    service_accounts: list[InstanceServiceAccount] = []
    public_ip: bool = False
    can_ip_forward: bool = False
    serial_port_enabled: bool = False
    shielded_secure_boot: bool = True
    gke_node: bool = False  # GKE manages these VMs; the cluster's settings apply instead


class SqlInstance(BaseModel):
    name: str
    public_ip: bool = False
    authorized_networks: list[str] = []
    require_ssl: bool = True
    backups_enabled: bool = True
    cmek: bool = True  # disk encrypted with a customer-managed key


class BigQueryDataset(BaseModel):
    name: str
    members: list[str] = []  # principals in the dataset's access list
    cmek: bool = True  # a default customer-managed key for its tables


class GkeCluster(BaseModel):
    """A GKE cluster. Unknown settings default to the safe value: not reported."""

    name: str
    autopilot: bool = False  # Autopilot enforces these settings itself
    workload_identity: bool = True
    shielded_nodes: bool = True
    network_policy: bool = True  # NetworkPolicy enforcement, or GKE Dataplane V2
    # The control plane's public endpoint is reachable, from these CIDRs; None when no
    # authorized-networks list restricts it (reachable from any address).
    public_endpoint: bool = False
    authorized_networks: list[str] | None = None


class KmsKey(BaseModel):
    name: str  # the key's own name; key_ring says where it lives
    key_ring: str = ""
    purpose: str = "ENCRYPT_DECRYPT"
    rotation_days: float | None = None  # None: no automatic rotation


class Snapshot(BaseModel):
    # Unknown top-level keys (typos, camelCase exports) must not pass as a clean audit.
    model_config = ConfigDict(extra="forbid")

    project_id: str = "unknown-project"
    firewall_rules: list[FirewallRule] = []
    project_iam: list[IamBinding] = []
    buckets: list[Bucket] = []
    service_account_keys: list[ServiceAccountKey] = []
    networks: list[Network] = []
    subnetworks: list[Subnetwork] = []
    instances: list[Instance] = []
    sql_instances: list[SqlInstance] = []
    bigquery_datasets: list[BigQueryDataset] = []
    gke_clusters: list[GkeCluster] = []
    kms_keys: list[KmsKey] = []
    # Failed checks from a Checkov or Trivy report, audited next to the native rules.
    scanner_results: list[ScannerResult] = []


def load_snapshot(data: bytes | str | Path) -> Snapshot:
    """Read this project's snapshot JSON, `terraform show -json` (state or plan) output, a
    Cloud Asset Inventory export (`gcloud asset export` NDJSON or `gcloud asset list` JSON),
    or a Checkov (`-o json`) or Trivy (`config -f json`) misconfiguration report."""
    from cra.audit import importers, scanners

    if isinstance(data, Path):
        data = data.read_text()
    if isinstance(data, bytes):
        try:
            data = data.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise SnapshotError(f"Snapshot is not valid JSON: {exc}") from exc
    try:
        parsed = json.loads(data)
    except json.JSONDecodeError as exc:
        try:
            parsed = importers.parse_lines(data)  # NDJSON, as gcloud asset export writes it
        except importers.ImportShapeError:
            raise SnapshotError(f"Snapshot is not valid JSON: {exc}") from exc
    tool = scanners.detect(parsed)
    if tool is not None:
        try:
            return Snapshot(scanner_results=scanners.parse(parsed))
        except (scanners.ScannerShapeError, ValueError, TypeError) as exc:
            raise SnapshotError(
                f"Could not read the {scanners.TOOL_NAMES[tool]} report: {exc}"
            ) from exc
    kind = importers.detect(parsed)
    if kind != "snapshot":
        try:
            parsed = (
                importers.from_terraform(parsed)
                if kind == "terraform"
                else importers.from_assets(parsed if isinstance(parsed, list) else [parsed])
            )
        except (importers.ImportShapeError, ValueError, TypeError, AttributeError) as exc:
            label = "terraform show -json output" if kind == "terraform" else "Cloud Asset export"
            raise SnapshotError(f"Could not read the {label}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise SnapshotError("Snapshot must be a JSON object")
    try:
        return Snapshot.model_validate(parsed)
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(str(p) for p in first["loc"])
        raise SnapshotError(f"Snapshot field '{where}': {first['msg']}") from exc
