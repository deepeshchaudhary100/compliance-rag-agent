"""GCP configuration snapshot: a subset of what Cloud Asset Inventory exports."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator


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


class IamBinding(BaseModel):
    role: str
    members: list[str] = []


class Bucket(BaseModel):
    name: str
    iam_bindings: list[IamBinding] = []
    public_access_prevention: str = "inherited"
    uniform_bucket_level_access: bool = False


class ServiceAccountKey(BaseModel):
    service_account: str
    key_type: Literal["USER_MANAGED", "SYSTEM_MANAGED"]
    valid_after: datetime

    @field_validator("valid_after")
    @classmethod
    def _assume_utc(cls, value: datetime) -> datetime:
        return value if value.tzinfo else value.replace(tzinfo=UTC)


class Snapshot(BaseModel):
    # Unknown top-level keys (typos, camelCase exports) must not pass as a clean audit.
    model_config = ConfigDict(extra="forbid")

    project_id: str = "unknown-project"
    firewall_rules: list[FirewallRule] = []
    project_iam: list[IamBinding] = []
    buckets: list[Bucket] = []
    service_account_keys: list[ServiceAccountKey] = []


def load_snapshot(data: bytes | str | Path) -> Snapshot:
    if isinstance(data, Path):
        data = data.read_text()
    try:
        parsed = json.loads(data)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise SnapshotError(f"Snapshot is not valid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise SnapshotError("Snapshot must be a JSON object")
    try:
        return Snapshot.model_validate(parsed)
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(str(p) for p in first["loc"])
        raise SnapshotError(f"Snapshot field '{where}': {first['msg']}") from exc
