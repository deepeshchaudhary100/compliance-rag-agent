"""CIS Google Cloud Platform Foundation Benchmark v3.0.0 checks (numbering of that version)."""

import json
from datetime import UTC, datetime

import pytest

from cra.audit.rules import RULES, audit
from cra.audit.snapshot import load_snapshot

NOW = datetime(2026, 12, 11, tzinfo=UTC)
DEFAULT_SA = "123456789-compute@developer.gserviceaccount.com"


def _ids(**data):
    return {
        f.rule_id for f in audit(load_snapshot(json.dumps({"project_id": "p", **data})), now=NOW)
    }


# The CIS GCP Foundation Benchmark has no recommendation for these; GKE has its own CIS
# benchmark, which is not cited here.
NO_CIS_GCP = {"GCP-GCS-003", "GCP-SQL-005", *(f"GCP-GKE-00{i}" for i in range(1, 5))}


def test_every_rule_names_a_cis_recommendation():
    for rule_id, meta in RULES.items():
        has_cis = any(c.startswith("CIS GCP ") for c in meta.control_ids)
        assert has_cis != (rule_id in NO_CIS_GCP), rule_id


def test_service_account_with_admin_role():
    iam = [
        {"role": "roles/compute.admin", "members": ["serviceAccount:ci@p.iam.gserviceaccount.com"]}
    ]
    assert "GCP-IAM-003" in _ids(project_iam=iam)
    users = [{"role": "roles/compute.admin", "members": ["user:a@example.com"]}]
    assert "GCP-IAM-003" not in _ids(project_iam=users)


def test_user_granted_service_account_user_at_project_level():
    iam = [{"role": "roles/iam.serviceAccountTokenCreator", "members": ["user:a@example.com"]}]
    assert _ids(project_iam=iam) == {"GCP-IAM-004"}


def test_any_user_managed_key_is_reported_once_per_account():
    keys = [
        {
            "service_account": "a@p",
            "key_type": "USER_MANAGED",
            "valid_after": "2026-12-01T00:00:00Z",
        },
        {
            "service_account": "a@p",
            "key_type": "USER_MANAGED",
            "valid_after": "2026-12-02T00:00:00Z",
        },
    ]
    findings = [
        f
        for f in audit(load_snapshot(json.dumps({"service_account_keys": keys})), now=NOW)
        if f.rule_id == "GCP-IAM-005"
    ]
    assert len(findings) == 1


def test_bucket_without_uniform_access():
    bucket = {"name": "b", "uniform_bucket_level_access": False}
    assert _ids(buckets=[bucket]) == {"GCP-GCS-002"}


def test_default_network_and_flow_logs():
    nets = [{"name": "default", "auto_create_subnetworks": True}, {"name": "prod"}]
    subs = [
        {"name": "a", "network": "prod", "flow_logs": False},
        {"name": "b", "network": "prod", "flow_logs": True},
    ]
    found = audit(load_snapshot(json.dumps({"networks": nets, "subnetworks": subs})), now=NOW)
    assert {(f.rule_id, f.resource) for f in found} == {
        ("GCP-NET-001", "default"),
        ("GCP-NET-002", "a"),
    }


def test_disabled_firewall_rule_is_not_flagged():
    rule = {
        "name": "ssh",
        "source_ranges": ["0.0.0.0/0"],
        "allowed": [{"protocol": "tcp", "ports": ["22"]}],
        "disabled": True,
    }
    assert _ids(firewall_rules=[rule]) == set()


@pytest.mark.parametrize(
    ("instance", "expected"),
    [
        ({"service_accounts": [{"email": DEFAULT_SA, "scopes": []}]}, {"GCP-VM-001"}),
        (
            {
                "service_accounts": [
                    {
                        "email": DEFAULT_SA,
                        "scopes": ["https://www.googleapis.com/auth/cloud-platform"],
                    }
                ]
            },
            {"GCP-VM-001", "GCP-VM-002"},
        ),
        ({"serial_port_enabled": True}, {"GCP-VM-003"}),
        ({"can_ip_forward": True}, {"GCP-VM-004"}),
        ({"shielded_secure_boot": False}, {"GCP-VM-005"}),
        ({"public_ip": True}, {"GCP-VM-006"}),
        ({}, set()),
    ],
)
def test_instance_checks(instance, expected):
    assert _ids(instances=[{"name": "vm", **instance}]) == expected


def test_gke_nodes_using_the_default_sa_are_not_vm_findings():
    vm = {"name": "gke-pool-1", "service_accounts": [{"email": DEFAULT_SA}], "gke_node": True}
    assert _ids(instances=[vm]) == set()


@pytest.mark.parametrize(
    ("sql", "expected"),
    [
        ({"require_ssl": False}, {"GCP-SQL-001"}),
        ({"authorized_networks": ["0.0.0.0/0"], "public_ip": True}, {"GCP-SQL-002", "GCP-SQL-003"}),
        ({"public_ip": True}, {"GCP-SQL-003"}),
        ({"backups_enabled": False}, {"GCP-SQL-004"}),
        ({}, set()),
    ],
)
def test_cloud_sql_checks(sql, expected):
    assert _ids(sql_instances=[{"name": "db", **sql}]) == expected


def test_public_bigquery_dataset():
    ds = [
        {"name": "open", "members": ["allAuthenticatedUsers"]},
        {"name": "ok", "members": ["group:x@y"]},
    ]
    found = audit(load_snapshot(json.dumps({"bigquery_datasets": ds})), now=NOW)
    assert [(f.rule_id, f.resource) for f in found] == [("GCP-BQ-001", "open")]
