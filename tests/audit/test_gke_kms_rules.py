"""GKE, Cloud KMS and customer-managed-key rules: GCP-GKE-001..004, GCP-KMS-001,
GCP-GCS-003, GCP-SQL-005 and GCP-BQ-002."""

import json
from datetime import UTC, datetime

import pytest

from cra.audit.fixes import propose_fix
from cra.audit.rules import audit
from cra.audit.snapshot import load_snapshot
from cra.audit.suggest import suggest

NOW = datetime(2026, 12, 24, tzinfo=UTC)


def _found(**data):
    snap = load_snapshot(json.dumps({"project_id": "p", **data}))
    return {(f.rule_id, f.resource): f for f in audit(snap, now=NOW)}, snap


def _ids(**data):
    return {rule for rule, _ in _found(**data)[0]}


# --- snapshot rules -----------------------------------------------------------------------


def test_a_hardened_cluster_has_no_findings():
    good = {
        "name": "good",
        "workload_identity": True,
        "shielded_nodes": True,
        "network_policy": True,
        "public_endpoint": True,
        "authorized_networks": ["10.0.0.0/8"],
    }
    assert _ids(gke_clusters=[good]) == set()
    assert _ids(gke_clusters=[{"name": "defaults"}]) == set()  # unknown is not reported


def test_each_cluster_setting_is_its_own_rule():
    bad = {
        "name": "bad",
        "workload_identity": False,
        "shielded_nodes": False,
        "network_policy": False,
        "public_endpoint": True,
    }
    found, _ = _found(gke_clusters=[bad])
    assert set(found) == {(f"GCP-GKE-00{i}", "bad") for i in range(1, 5)}
    assert "no authorized networks" in found[("GCP-GKE-003", "bad")].detail
    assert found[("GCP-GKE-003", "bad")].severity == "high"


@pytest.mark.parametrize(
    ("public", "networks", "reported"),
    [
        (True, None, True),  # public endpoint, nothing restricts it
        (True, ["0.0.0.0/0"], True),
        (True, ["::/0", "10.0.0.0/8"], True),
        (True, ["203.0.113.0/24"], False),
        (True, [], False),  # authorized networks on, with no public CIDR
        (False, None, False),  # private endpoint only
    ],
)
def test_public_control_plane(public, networks, reported):
    cluster = {"name": "c", "public_endpoint": public, "authorized_networks": networks}
    assert ("GCP-GKE-003" in _ids(gke_clusters=[cluster])) is reported


def test_autopilot_enforces_node_settings_but_not_the_endpoint():
    cluster = {
        "name": "ap",
        "autopilot": True,
        "workload_identity": False,
        "shielded_nodes": False,
        "network_policy": False,
        "public_endpoint": True,
    }
    assert _ids(gke_clusters=[cluster]) == {"GCP-GKE-003"}


@pytest.mark.parametrize(
    ("key", "reported"),
    [
        ({"rotation_days": 90}, False),
        ({"rotation_days": 30}, False),
        ({"rotation_days": 91}, True),
        ({}, True),  # no automatic rotation
        ({"purpose": "ASYMMETRIC_SIGN"}, False),  # cannot rotate automatically
        ({"purpose": "MAC"}, False),
    ],
)
def test_kms_rotation(key, reported):
    assert ("GCP-KMS-001" in _ids(kms_keys=[{"name": "k", "key_ring": "r", **key}])) is reported


def test_kms_detail_names_the_key_ring():
    found, _ = _found(kms_keys=[{"name": "k", "key_ring": "r", "rotation_days": 365}])
    assert found[("GCP-KMS-001", "k")].detail == "Key r/k rotates every 365 days"


def test_customer_managed_key_rules():
    data = {
        "buckets": [{"name": "plain", "cmek": False}, {"name": "kms"}],
        "sql_instances": [{"name": "db", "cmek": False}],
        "bigquery_datasets": [{"name": "ds", "cmek": False}],
    }
    found, _ = _found(**data)
    assert {k for k in found if k[0] in {"GCP-GCS-003", "GCP-SQL-005", "GCP-BQ-002"}} == {
        ("GCP-GCS-003", "plain"),
        ("GCP-SQL-005", "db"),
        ("GCP-BQ-002", "ds"),
    }
    assert all(found[k].severity == "low" for k in found if k[0] == "GCP-GCS-003")


# --- importers ----------------------------------------------------------------------------


def _plan(*resources):
    return json.dumps(
        {
            "format_version": "1.2",
            "planned_values": {
                "root_module": {
                    "resources": [
                        {"address": f"{t}.x", "mode": "managed", "type": t, "values": v}
                        for t, v in resources
                    ]
                }
            },
        }
    )


def test_terraform_cluster_and_key_are_read():
    snap = load_snapshot(
        _plan(
            (
                "google_container_cluster",
                {
                    "name": "tf-gke",
                    "enable_shielded_nodes": False,
                    "network_policy": [{"enabled": False}],
                    "private_cluster_config": [{"enable_private_endpoint": False}],
                    "master_authorized_networks_config": [
                        {"cidr_blocks": [{"cidr_block": "0.0.0.0/0", "display_name": "all"}]}
                    ],
                },
            ),
            (
                "google_kms_crypto_key",
                {
                    "name": "tf-key",
                    "key_ring": "projects/p/locations/eu/keyRings/ring",
                    "rotation_period": "31536000s",
                },
            ),
            ("google_storage_bucket", {"name": "b", "encryption": []}),
            ("google_sql_database_instance", {"name": "db", "encryption_key_name": "k"}),
            ("google_bigquery_dataset", {"dataset_id": "ds"}),
        )
    )
    gke = snap.gke_clusters[0]
    assert (gke.workload_identity, gke.shielded_nodes, gke.network_policy) == (False,) * 3
    assert gke.public_endpoint and gke.authorized_networks == ["0.0.0.0/0"]
    key = snap.kms_keys[0]
    assert (key.key_ring, key.rotation_days, key.purpose) == ("ring", 365, "ENCRYPT_DECRYPT")
    assert (snap.buckets[0].cmek, snap.sql_instances[0].cmek, snap.bigquery_datasets[0].cmek) == (
        False,
        True,
        False,
    )


def test_terraform_dataplane_v2_and_autopilot_count_as_enforced():
    snap = load_snapshot(
        _plan(
            (
                "google_container_cluster",
                {
                    "name": "dpv2",
                    "datapath_provider": "ADVANCED_DATAPATH",
                    "workload_identity_config": [{"workload_pool": "p.svc.id.goog"}],
                    "private_cluster_config": [{"enable_private_endpoint": True}],
                },
            ),
            ("google_container_cluster", {"name": "ap", "enable_autopilot": True}),
        )
    )
    found = {f.rule_id for f in audit(snap, now=NOW)}
    # Autopilot still exposes a public endpoint with no authorized networks here.
    assert found == {"GCP-GKE-003"}


def _asset(kind, name, data):
    return json.dumps({"name": name, "asset_type": kind, "resource": {"data": data}})


def test_cloud_asset_cluster_and_key_are_read():
    rows = "\n".join(
        [
            _asset(
                "container.googleapis.com/Cluster",
                "//container.googleapis.com/projects/demo-assets/locations/eu/clusters/a-gke",
                {
                    "name": "a-gke",
                    "shieldedNodes": {},  # protobuf JSON leaves false out: off
                    "networkConfig": {"datapathProvider": "LEGACY_DATAPATH"},
                    "masterAuthorizedNetworksConfig": {
                        "enabled": True,
                        "cidrBlocks": [{"cidrBlock": "0.0.0.0/0"}],
                    },
                },
            ),
            _asset(
                "cloudkms.googleapis.com/CryptoKey",
                "//cloudkms.googleapis.com/projects/demo-assets/locations/eu/keyRings/ring/"
                "cryptoKeys/a-key",
                {"purpose": "ENCRYPT_DECRYPT", "rotationPeriod": "7776000s"},
            ),
            _asset(
                "storage.googleapis.com/Bucket",
                "//storage.googleapis.com/a-bucket",
                {
                    "name": "a-bucket",
                    "encryption": {"defaultKmsKeyName": "projects/p/k"},
                    "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True}},
                },
            ),
        ]
    )
    snap = load_snapshot(rows)
    gke = snap.gke_clusters[0]
    assert not gke.workload_identity and not gke.shielded_nodes and not gke.network_policy
    assert gke.authorized_networks == ["0.0.0.0/0"]
    assert snap.kms_keys[0].model_dump() == {
        "name": "a-key",
        "key_ring": "ring",
        "purpose": "ENCRYPT_DECRYPT",
        "rotation_days": 90.0,
    }
    assert snap.buckets[0].cmek is True
    assert {f.rule_id for f in audit(snap, now=NOW)} == {f"GCP-GKE-00{i}" for i in range(1, 5)}


# --- fixes and one-click suggestions ------------------------------------------------------


def test_fixes_set_the_missing_setting():
    found, snap = _found(
        gke_clusters=[{"name": "g", "workload_identity": False, "network_policy": False}],
        kms_keys=[{"name": "k", "key_ring": "ring"}],
        bigquery_datasets=[{"name": "ds", "cmek": False}],
    )
    assert "workload_pool" in propose_fix(found[("GCP-GKE-001", "g")], snap).terraform
    assert "network_policy_config" in propose_fix(found[("GCP-GKE-004", "g")], snap).terraform
    kms = propose_fix(found[("GCP-KMS-001", "k")], snap).terraform
    assert 'rotation_period = "7776000s"' in kms and "google_kms_key_ring.ring.id" in kms
    assert "kms_key_name" in propose_fix(found[("GCP-BQ-002", "ds")], snap).terraform


def test_rotation_suggestion_replaces_or_adds_the_period():
    found, snap = _found(kms_keys=[{"name": "k", "rotation_days": 365}])
    f = found[("GCP-KMS-001", "k")]
    lines = [
        'resource "google_kms_crypto_key" "k" {',
        '  name            = "k"',
        "  key_ring        = google_kms_key_ring.r.id",
        '  rotation_period = "31536000s"',
        "}",
    ]
    s = suggest(f, lines, 1, snap)
    assert (s.start_line, s.replacement) == (4, ['  rotation_period = "7776000s"'])
    s = suggest(f, [lines[0], lines[1], lines[2], "}"], 1, snap)
    assert s.start_line == 1 and s.replacement[1] == '  rotation_period = "7776000s"'


def test_shielded_nodes_suggestion():
    found, snap = _found(gke_clusters=[{"name": "g", "shielded_nodes": False}])
    lines = [
        'resource "google_container_cluster" "g" {',
        '  name                  = "g"',
        "  enable_shielded_nodes = false",
        "}",
    ]
    s = suggest(found[("GCP-GKE-002", "g")], lines, 1, snap)
    assert s.replacement == ["  enable_shielded_nodes = true"]
