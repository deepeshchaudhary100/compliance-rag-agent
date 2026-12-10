import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest

from cra.audit.fixes import propose_fix
from cra.audit.rules import RULES, audit
from cra.audit.snapshot import load_snapshot

SNAP = load_snapshot(Path("samples/gcp_snapshot_demo.json"))
FINDINGS = {f.rule_id: f for f in audit(SNAP, now=datetime(2026, 12, 11, tzinfo=UTC))}


def test_fw_fix_uses_iap_range():
    fix = propose_fix(FINDINGS["GCP-FW-001"], SNAP)
    assert 'resource "google_compute_firewall"' in fix.terraform
    assert '"35.235.240.0/20"' in fix.terraform
    assert "0.0.0.0/0" not in fix.terraform
    assert '"bastion"' in fix.terraform  # keeps the original target tags
    assert fix.rule_id == "GCP-FW-001" and fix.resource == "allow-ssh-anywhere"


def test_rdp_fix_keeps_port():
    assert '"3389"' in propose_fix(FINDINGS["GCP-FW-002"], SNAP).terraform


def test_bucket_fix_enforces_pap():
    fix = propose_fix(FINDINGS["GCP-GCS-001"], SNAP)
    assert 'public_access_prevention    = "enforced"' in fix.terraform
    assert '"demo-payments-statements"' in fix.terraform


def test_resource_names_are_valid_identifiers():
    fix = propose_fix(FINDINGS["GCP-IAM-001"], SNAP)
    for line in fix.terraform.splitlines():
        if line.startswith("resource "):
            name = line.split('"')[3]
            assert name.replace("_", "").isalnum() and name[0].isalpha()


@pytest.mark.parametrize("rule_id", sorted(RULES))
def test_every_rule_has_fix(rule_id, tmp_path):
    fix = propose_fix(FINDINGS[rule_id], SNAP)
    assert fix.terraform.strip() and fix.explanation.strip()
    if shutil.which("terraform"):
        (tmp_path / "main.tf").write_text(fix.terraform)
        res = subprocess.run(["terraform", "fmt", "-check", str(tmp_path)], capture_output=True)
        assert res.returncode == 0, res.stdout.decode()
