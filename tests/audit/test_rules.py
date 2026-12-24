import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from cra.audit.rules import RULES, audit
from cra.audit.snapshot import SnapshotError, load_snapshot

DEMO_FINDINGS = 30  # samples/gcp_snapshot_demo.json triggers every rule, some more than once
DEMO = Path("samples/gcp_snapshot_demo.json")
NOW = datetime(2026, 12, 11, tzinfo=UTC)


def _snap(**overrides):
    data = {"project_id": "p", **overrides}
    return load_snapshot(json.dumps(data))


def test_demo_snapshot_findings():
    findings = audit(load_snapshot(DEMO), now=NOW)
    assert {f.rule_id for f in findings} == set(RULES)
    assert len(findings) == DEMO_FINDINGS
    assert {f.resource for f in findings} >= {"allow-ssh-anywhere", "demo-payments-statements"}


def test_findings_carry_rule_metadata():
    fw = [f for f in audit(load_snapshot(DEMO), now=NOW) if f.rule_id == "GCP-FW-001"][0]
    assert fw.severity == "high"
    assert "SC-7" in fw.control_ids


def test_iap_range_not_flagged():
    rule = {
        "name": "ssh-iap",
        "direction": "INGRESS",
        "source_ranges": ["35.235.240.0/20"],
        "allowed": [{"protocol": "tcp", "ports": ["22"]}],
    }
    assert audit(_snap(firewall_rules=[rule]), now=NOW) == []


@pytest.mark.parametrize(
    "allowed",
    [
        [{"protocol": "tcp", "ports": ["20-30"]}],
        [{"protocol": "tcp"}],
        [{"protocol": "all"}],
    ],
)
def test_port_ranges_and_all_ports_flag_ssh(allowed):
    rule = {
        "name": "wide",
        "direction": "INGRESS",
        "source_ranges": ["0.0.0.0/0"],
        "allowed": allowed,
    }
    assert "GCP-FW-001" in {f.rule_id for f in audit(_snap(firewall_rules=[rule]), now=NOW)}


def test_egress_and_https_not_flagged():
    rules = [
        {
            "name": "eg",
            "direction": "EGRESS",
            "source_ranges": ["0.0.0.0/0"],
            "allowed": [{"protocol": "tcp", "ports": ["22"]}],
        },
        {
            "name": "web",
            "direction": "INGRESS",
            "source_ranges": ["0.0.0.0/0"],
            "allowed": [{"protocol": "tcp", "ports": ["443"]}],
        },
    ]
    assert audit(_snap(firewall_rules=rules), now=NOW) == []


def test_young_key_not_flagged():
    key = {
        "service_account": "a@b",
        "key_type": "USER_MANAGED",
        "valid_after": "2026-11-01T00:00:00Z",
    }
    assert "GCP-IAM-002" not in {
        f.rule_id for f in audit(_snap(service_account_keys=[key]), now=NOW)
    }


def test_injection_text_does_not_change_findings():
    data = json.loads(DEMO.read_text())
    for rule in data["firewall_rules"]:
        rule["description"] = ""
    clean = audit(load_snapshot(json.dumps(data)), now=NOW)
    assert clean == audit(load_snapshot(DEMO), now=NOW)


def test_partial_snapshot_ok():
    assert audit(load_snapshot('{"project_id": "p"}'), now=NOW) == []


def test_bad_json_raises():
    with pytest.raises(SnapshotError):
        load_snapshot("{not json")
    with pytest.raises(SnapshotError):
        load_snapshot('{"project_id": "p", "firewall_rules": 5}')


def test_bad_port_value_is_snapshot_error():
    rule = {
        "name": "x",
        "source_ranges": ["0.0.0.0/0"],
        "allowed": [{"protocol": "tcp", "ports": ["ssh"]}],
    }
    with pytest.raises(SnapshotError):
        _snap(firewall_rules=[rule])
