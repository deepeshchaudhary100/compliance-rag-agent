"""Checkov and Trivy reports feed the audit: their failed checks are kept, mapped to the
same frameworks where the mapping is solid, folded into native findings they repeat, and
pointed at their .tf block."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from cra.audit import cli
from cra.audit.fixes import propose_fix
from cra.audit.guardrail import PlanError, check, to_markdown, to_sarif
from cra.audit.rules import RULES, audit
from cra.audit.scanner_map import FAMILY_OF, SAME_AS, mapped_checks
from cra.audit.scanners import parse, trivy_id
from cra.audit.snapshot import SnapshotError, load_snapshot

NOW = datetime(2026, 12, 24, tzinfo=UTC)
FIX = Path("tests/audit/fixtures/guardrail")
SCANS = Path("tests/audit/fixtures/scanners")
# Real `checkov -d tests/audit/fixtures/guardrail --framework terraform -o json --compact`
# output (Checkov 3.4.17, offline: no severities), with the sandbox path replaced.
CHECKOV = SCANS / "checkov.json"
# A `trivy config -f json` report in Trivy's documented shape (not from a live run).
TRIVY = SCANS / "trivy.json"


def _by(report):
    return {(g.finding.rule_id, g.finding.resource): g for g in report.findings}


def test_checkov_report_keeps_every_failed_check():
    results = parse(json.loads(CHECKOV.read_text()))
    assert len(results) == 13
    ssh = next(r for r in results if r.check_id == "CKV_GCP_2")
    assert ssh.resource == "google_compute_firewall.ssh_vendor"
    assert (ssh.repo_file, ssh.start_line, ssh.end_line) == (
        "/tests/audit/fixtures/guardrail/main.tf",
        108,
        118,
    )
    assert ssh.severity is None  # Checkov gives severities only with a platform key


def test_checkov_list_output_of_several_frameworks():
    one = json.loads(CHECKOV.read_text())
    other = {"check_type": "dockerfile", "results": {"failed_checks": []}, "summary": {}}
    assert len(parse([one, other])) == 13


def test_trivy_report_keeps_failures_and_normalises_ids():
    results = parse(json.loads(TRIVY.read_text()))
    assert [r.check_id for r in results] == [
        "AVD-GCP-0071",
        "AVD-GCP-0066",
        "AVD-GCP-0001",
        "AVD-GCP-0075",
        "AVD-GCP-0031",
    ]  # the PASS row is dropped
    assert results[0].severity == "medium" and results[0].resolution
    assert trivy_id("gcp-0001") == "AVD-GCP-0001" == trivy_id("AVD-GCP-0001")


def test_a_scanner_report_loads_as_a_snapshot_and_audits():
    snapshot = load_snapshot(CHECKOV.read_bytes())
    findings = {f.rule_id: f for f in audit(snapshot, now=NOW)}
    ssh = findings["CKV_GCP_2"]
    assert ssh.same_as == "GCP-FW-001"
    assert ssh.control_ids == RULES["GCP-FW-001"].control_ids
    assert ssh.severity == "high"  # the native rule's severity
    logs = findings["CKV_GCP_62"]  # bucket access logs: audit-logging family
    assert logs.control_ids == ["AU-2", "AU-12", "PCI 10.2.1"] and logs.same_as is None
    unmapped = findings["CKV_GCP_74"]  # private Google access: no solid mapping
    assert unmapped.control_ids == [] and "no framework mapping yet" in unmapped.detail
    assert propose_fix(unmapped, snapshot).terraform.startswith("# Checkov CKV_GCP_74")


def test_a_bad_scanner_report_is_a_snapshot_error():
    bad = {"check_type": "terraform", "results": {"failed_checks": {"not": "a list"}}}
    with pytest.raises(SnapshotError, match="Checkov"):
        load_snapshot(json.dumps(bad))


def test_scanner_only_guardrail_points_at_the_tf_block():
    report = check(CHECKOV.read_bytes(), root_dir=FIX, repo_root=".", now=NOW)
    assert report.resources == 0 and report.scanner_results == {"Checkov": 13}
    ssh = _by(report)[("CKV_GCP_2", "google_compute_firewall.ssh_vendor")]
    assert ssh.location.path == "tests/audit/fixtures/guardrail/main.tf"
    assert (ssh.location.line, ssh.location.end_line) == (108, 118)
    assert ssh.addresses == ["google_compute_firewall.ssh_vendor"]
    assert "No plan given" in to_markdown(report)


def test_trivy_paths_resolve_against_the_terraform_directory():
    report = check(TRIVY.read_bytes(), root_dir=FIX, repo_root=".", now=NOW)
    bucket = _by(report)[("AVD-GCP-0066", "google_storage_bucket.reports")]
    assert bucket.location.path == "tests/audit/fixtures/guardrail/main.tf"
    assert bucket.finding.control_ids == ["SC-12", "SC-28"]
    assert "customer-managed keys" in bucket.fix_explanation


def test_plan_plus_scan_folds_repeats_into_native_findings():
    report = check(
        (FIX / "plan.json").read_bytes(),
        root_dir=FIX,
        repo_root=".",
        now=NOW,
        scans=[CHECKOV.read_bytes(), TRIVY.read_bytes()],
    )
    found = _by(report)
    ssh = found[("GCP-FW-001", "allow-ssh-vendor")]
    assert ssh.also_reported_by == ["Checkov CKV_GCP_2", "Trivy AVD-GCP-0071"]
    assert ssh.fix  # the native finding keeps its draft HCL
    assert ("CKV_GCP_2", "google_compute_firewall.ssh_vendor") not in found
    assert ("CKV_GCP_62", "google_storage_bucket.reports") in found  # not a native rule
    assert "Also reported by Checkov CKV_GCP_2, Trivy AVD-GCP-0071" in to_markdown(report)


def test_only_changed_also_filters_scanner_results(tmp_path):
    plan = json.loads((FIX / "plan.json").read_text())
    for rc in plan["resource_changes"]:
        rc["change"]["actions"] = ["no-op"]
    report = check(
        json.dumps(plan),
        root_dir=FIX,
        repo_root=".",
        now=NOW,
        only_changed=True,
        scans=[CHECKOV.read_bytes()],
    )
    assert report.findings == [] and report.skipped_unchanged > 0


def test_a_scanner_path_outside_the_repository_is_not_followed(tmp_path):
    doc = json.loads(TRIVY.read_text())
    doc["Results"][0]["Target"] = "../../../etc/passwd"
    report = check(json.dumps(doc), root_dir=FIX, repo_root=FIX, now=NOW)
    assert all(g.location is None for g in report.findings)


def test_sarif_lists_scanner_rules():
    report = check(TRIVY.read_bytes(), root_dir=FIX, repo_root=".", now=NOW)
    rules = {r["id"]: r for r in to_sarif(report)["runs"][0]["tool"]["driver"]["rules"]}
    assert "AVD-GCP-0075" in rules and "GCP-FW-001" in rules
    assert rules["AVD-GCP-0001"]["helpUri"].startswith("https://avd.aquasec.com/")


def test_not_a_scanner_report_for_scan():
    with pytest.raises(PlanError, match="Checkov"):
        check((FIX / "plan.json").read_bytes(), root_dir=FIX, scans=[b'{"x": 1}'])


def test_cli_scan_flag(tmp_path, capsys):
    out = tmp_path / "r.json"
    code = cli.main(
        [
            "check",
            str(FIX / "plan.json"),
            "--scan",
            str(CHECKOV),
            "--tf-dir",
            str(FIX),
            "--json-out",
            str(out),
            "--fail-on",
            "never",
        ]
    )
    assert code == 0
    report = json.loads(out.read_text())
    assert report["scanner_results"] == {"Checkov": 13}
    assert cli.main(["check", str(FIX / "plan.json"), "--scan", str(tmp_path / "no")]) == 2


def test_mapping_tables_name_only_known_rules_and_no_check_twice():
    assert set(SAME_AS.values()) <= set(RULES)
    assert not set(SAME_AS) & set(FAMILY_OF)
    counts = mapped_checks()
    assert counts["checkov"] >= 100 and counts["trivy"] >= 50
