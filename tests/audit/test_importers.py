import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from cra.audit.rules import audit
from cra.audit.snapshot import SnapshotError, load_snapshot

NOW = datetime(2026, 12, 11, tzinfo=UTC)
TF = Path("samples/terraform_show_demo.json")
ASSETS = Path("samples/gcp_asset_export_demo.jsonl")


def _found(snapshot):
    return {(f.rule_id, f.resource) for f in audit(snapshot, now=NOW)}


def test_terraform_show_json_is_read_including_child_modules():
    snap = load_snapshot(TF)
    assert snap.project_id == "demo-tf"
    assert _found(snap) == {
        ("GCP-FW-001", "allow-ssh-anywhere"),
        ("GCP-IAM-001", "serviceAccount:ci@demo-tf.iam.gserviceaccount.com"),
        ("GCP-IAM-003", "serviceAccount:ci@demo-tf.iam.gserviceaccount.com"),
        ("GCP-GCS-001", "demo-tf-reports"),
        ("GCP-GCS-002", "demo-tf-reports"),
        ("GCP-IAM-002", "legacy@demo-tf.iam.gserviceaccount.com"),
        ("GCP-IAM-005", "legacy@demo-tf.iam.gserviceaccount.com"),
        ("GCP-NET-001", "default"),
        ("GCP-NET-002", "data"),
        ("GCP-VM-001", "legacy-vm"),
        ("GCP-VM-002", "legacy-vm"),
        ("GCP-VM-003", "legacy-vm"),
        ("GCP-VM-006", "legacy-vm"),
        ("GCP-SQL-001", "payments-db"),
        ("GCP-SQL-002", "payments-db"),
        ("GCP-SQL-003", "payments-db"),
        ("GCP-SQL-005", "payments-db"),
        ("GCP-BQ-001", "exports"),
        ("GCP-BQ-002", "exports"),
        ("GCP-GCS-003", "demo-tf-reports"),
    }


def test_terraform_plan_json_uses_planned_values():
    data = json.loads(TF.read_text())
    plan = {"format_version": "1.2", "planned_values": data["values"]}
    assert _found(load_snapshot(json.dumps(plan))) == _found(load_snapshot(TF))


def test_cloud_asset_export_ndjson_merges_resource_and_iam_policy():
    snap = load_snapshot(ASSETS)
    assert snap.project_id == "demo-assets"
    assert _found(snap) == {
        ("GCP-FW-002", "allow-rdp"),
        ("GCP-IAM-004", "user:dev@example.com"),
        ("GCP-GCS-001", "demo-assets-logs"),
        ("GCP-IAM-005", "batch@demo-assets.iam.gserviceaccount.com"),
        ("GCP-VM-004", "router"),
        ("GCP-SQL-004", "reports"),
        ("GCP-SQL-005", "reports"),
        ("GCP-BQ-001", "open"),
        ("GCP-BQ-002", "open"),
        ("GCP-GCS-003", "demo-assets-logs"),
    }


def test_cloud_asset_list_json_array_with_camel_case_keys():
    rows = [json.loads(line) for line in ASSETS.read_text().splitlines()]
    camel = [
        {
            ("assetType" if k == "asset_type" else "iamPolicy" if k == "iam_policy" else k): v
            for k, v in r.items()
        }
        for r in rows
    ]
    assert _found(load_snapshot(json.dumps(camel))) == _found(load_snapshot(ASSETS))


def test_unknown_asset_types_and_resources_are_ignored():
    rows = [
        {"name": "//x.googleapis.com/projects/p/things/a", "asset_type": "x.googleapis.com/Thing"}
    ]
    assert audit(load_snapshot(json.dumps(rows)), now=NOW) == []
    tf = {
        "format_version": "1.0",
        "values": {"root_module": {"resources": [{"type": "random_id", "values": {}}]}},
    }
    assert audit(load_snapshot(json.dumps(tf)), now=NOW) == []


def test_malformed_export_is_a_snapshot_error():
    with pytest.raises(SnapshotError):
        bad = {"type": "google_compute_firewall", "values": {"allow": "x"}}
        load_snapshot(
            json.dumps({"format_version": "1.0", "values": {"root_module": {"resources": [bad]}}})
        )
    with pytest.raises(SnapshotError):
        load_snapshot('{"asset_type": "a"}\nnot json\n')
