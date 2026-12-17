from datetime import UTC, datetime
from pathlib import Path

from cra.audit.guardrail import check, to_sarif
from cra.audit.rules import RULES, Finding
from cra.audit.snapshot import Allowed, FirewallRule, Snapshot
from cra.audit.suggest import suggest

FIX = Path("tests/audit/fixtures/guardrail")
REPORT = check(
    (FIX / "plan.json").read_bytes(), root_dir=FIX, now=datetime(2026, 12, 17, tzinfo=UTC)
)
LINES = (FIX / "main.tf").read_text().splitlines()


def _finding(rule_id: str, resource: str) -> Finding:
    meta = RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        resource=resource,
        severity=meta.severity,
        control_ids=meta.control_ids,
        detail="x",
    )


def _apply(lines, s):
    out = list(lines)
    out[s.start_line - 1 : s.end_line] = s.replacement
    return out


def test_real_plan_suggestions():
    got = {g.finding.rule_id: g.suggestion for g in REPORT.findings}
    assert got["GCP-FW-001"].replacement == [
        '  source_ranges = ["35.235.240.0/20"] # Identity-Aware Proxy TCP forwarding'
    ]
    assert (got["GCP-GCS-001"].start_line, got["GCP-GCS-001"].end_line) == (120, 124)
    assert got["GCP-GCS-001"].replacement == []  # delete the public grant
    assert LINES[got["GCP-VM-006"].start_line - 1].strip() == "access_config {}"
    assert got["GCP-GCS-002"].replacement == ["  uniform_bucket_level_access = true"]
    # No safe line-level change for a broad role: the drafted fix stays the answer.
    assert got["GCP-IAM-001"] is None and got["GCP-IAM-003"] is None


def test_firewall_that_serves_other_ports_gets_no_suggestion():
    lines = [
        'resource "google_compute_firewall" "web" {',
        '  name          = "web"',
        '  source_ranges = ["0.0.0.0/0"]',
        "  allow {",
        '    protocol = "tcp"',
        '    ports    = ["22", "443"]',
        "  }",
        "}",
    ]
    snap = Snapshot(
        firewall_rules=[
            FirewallRule(
                name="web",
                source_ranges=["0.0.0.0/0"],
                allowed=[Allowed(protocol="tcp", ports=["22", "443"])],
            )
        ]
    )
    assert suggest(_finding("GCP-FW-001", "web"), lines, 1, snap) is None
    snap.firewall_rules[0].allowed = [Allowed(protocol="tcp", ports=["22"])]
    s = suggest(_finding("GCP-FW-001", "web"), lines, 1, snap)
    assert s.start_line == 3 and '"35.235.240.0/20"' in s.replacement[0]


def test_missing_attribute_is_inserted_with_a_blank_line_for_fmt():
    lines = [
        'resource "google_storage_bucket" "b" {',
        '  name     = "b"',
        '  location = "EU"',
        "}",
    ]
    s = suggest(_finding("GCP-GCS-002", "b"), lines, 1, Snapshot())
    assert _apply(lines, s) == [
        'resource "google_storage_bucket" "b" {',
        "  uniform_bucket_level_access = true",
        "",
        '  name     = "b"',
        '  location = "EU"',
        "}",
    ]


def test_nested_flags_and_meta_arguments():
    vm = [
        'resource "google_compute_instance" "vm" {',
        '  name           = "vm"',
        "  can_ip_forward = true # router? no",
        "  shielded_instance_config {",
        "    enable_secure_boot = false",
        "  }",
        "  network_interface {",
        "    access_config {",
        '      nat_ip = "1.2.3.4"',
        "    }",
        "  }",
        "}",
    ]
    snap = Snapshot()
    fwd = suggest(_finding("GCP-VM-004", "vm"), vm, 1, snap)
    assert (fwd.start_line, fwd.replacement) == (3, ["  can_ip_forward = false"])
    boot = suggest(_finding("GCP-VM-005", "vm"), vm, 1, snap)
    assert (boot.start_line, boot.replacement) == (5, ["    enable_secure_boot = true"])
    ip = suggest(_finding("GCP-VM-006", "vm"), vm, 1, snap)
    assert (ip.start_line, ip.end_line, ip.replacement) == (8, 10, [])
    grant = [
        'resource "google_storage_bucket_iam_member" "p" {',
        "  for_each = toset(var.buckets)",
        "  bucket   = each.value",
        '  member   = "allUsers"',
        "}",
    ]
    # Deleting a for_each block would drop every instance of it, not just the public one.
    assert suggest(_finding("GCP-GCS-001", "x"), grant, 1, snap) is None


def test_sarif_report():
    sarif = to_sarif(REPORT, category="demo")
    run = sarif["runs"][0]
    assert sarif["version"] == "2.1.0" and run["automationDetails"]["id"] == "demo/"
    assert len(run["tool"]["driver"]["rules"]) == len(RULES)
    rule = next(r for r in run["tool"]["driver"]["rules"] if r["id"] == "GCP-FW-001")
    assert rule["properties"]["security-severity"] == "8.0"
    assert "SC-7" in rule["properties"]["tags"]
    first = run["results"][0]
    assert first["ruleId"] == "GCP-FW-001" and first["level"] == "error"
    loc = first["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "tests/audit/fixtures/guardrail/main.tf"
    assert loc["region"] == {"startLine": 108, "endLine": 118}
    fingerprints = {r["partialFingerprints"]["craGuardrail/v1"] for r in run["results"]}
    assert len(fingerprints) == len(run["results"])
    assert {r["level"] for r in run["results"]} == {"error", "warning", "note"}
