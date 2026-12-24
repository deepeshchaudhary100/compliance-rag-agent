import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from cra.audit import cli
from cra.audit.guardrail import (
    MARKER,
    PlanError,
    annotations,
    check,
    locate,
    to_markdown,
    to_text,
)

NOW = datetime(2026, 12, 17, tzinfo=UTC)
FIX = Path("tests/audit/fixtures/guardrail")
PLAN = FIX / "plan.json"  # real `terraform show -json` of fixtures/guardrail/*.tf (offline plan)


def _report(**kw):
    kw.setdefault("root_dir", FIX)
    kw.setdefault("repo_root", ".")
    return check(PLAN.read_bytes(), now=NOW, **kw)


def _by(report):
    return {(g.finding.rule_id, g.finding.resource): g for g in report.findings}


def test_real_plan_findings_point_at_address_file_and_line():
    found = _by(_report())
    assert set(found) == {
        ("GCP-FW-001", "allow-ssh-vendor"),
        ("GCP-FW-002", "allow-ssh-vendor"),
        ("GCP-GCS-001", "demo-guardrail-reports"),
        ("GCP-GCS-002", "demo-guardrail-reports"),
        ("GCP-GCS-003", "demo-guardrail-reports"),
        ("GCP-IAM-001", "serviceAccount:ci@demo-guardrail.iam.gserviceaccount.com"),
        ("GCP-IAM-003", "serviceAccount:ci@demo-guardrail.iam.gserviceaccount.com"),
        ("GCP-VM-006", "app-1"),
    }
    ssh = found[("GCP-FW-001", "allow-ssh-vendor")]
    assert ssh.addresses == ["google_compute_firewall.ssh_vendor"]
    assert ssh.location.path == "tests/audit/fixtures/guardrail/main.tf"
    assert (ssh.location.line, ssh.location.end_line) == (108, 118)
    assert '"35.235.240.0/20"' in ssh.fix
    # The public grant is the IAM member resource, not the bucket it names.
    public = found[("GCP-GCS-001", "demo-guardrail-reports")]
    assert public.addresses == ["google_storage_bucket_iam_member.reports_public"]
    # The editor grant matches the ci_editor member, not app_logs (another role).
    editor = found[("GCP-IAM-001", "serviceAccount:ci@demo-guardrail.iam.gserviceaccount.com")]
    assert editor.addresses == ["google_project_iam_member.ci_editor"]
    assert editor.location.line == 126


def test_findings_sorted_by_severity_and_every_one_has_a_fix():
    report = _report()
    severities = [g.finding.severity for g in report.findings]
    assert severities == sorted(severities, key=["high", "medium", "low"].index)
    assert all(g.fix for g in report.findings)


def test_fail_on_threshold():
    report = _report()
    assert report.fails("high") and report.fails("low")
    assert not report.fails("never")


def test_only_changed_skips_resources_the_plan_leaves_alone(tmp_path):
    plan = json.loads(PLAN.read_text())
    for rc in plan["resource_changes"]:
        if rc["address"] == "google_compute_instance.app":
            rc["change"]["actions"] = ["no-op"]
    every = check(json.dumps(plan), root_dir=FIX, now=NOW)
    changed = check(json.dumps(plan), root_dir=FIX, now=NOW, only_changed=True)
    assert ("GCP-VM-006", "app-1") in _by(every)
    assert not _by(every)[("GCP-VM-006", "app-1")].changed
    assert ("GCP-VM-006", "app-1") not in _by(changed)
    assert changed.skipped_unchanged == 1 and changed.only_changed


def test_state_output_is_not_filtered():
    # `terraform show -json` of state has no resource_changes: nothing counts as unchanged.
    report = check(
        Path("samples/terraform_show_demo.json").read_bytes(), only_changed=True, now=NOW
    )
    assert not report.is_plan and report.skipped_unchanged == 0 and report.findings


def test_clean_plan_has_no_findings():
    plan = json.loads(PLAN.read_text())
    bad = {
        "google_compute_firewall.ssh_vendor",
        "google_storage_bucket_iam_member.reports_public",
        "google_project_iam_member.ci_editor",
    }
    root = plan["planned_values"]["root_module"]
    root["resources"] = [r for r in root["resources"] if r["address"] not in bad]
    for r in root["resources"]:
        if r["address"] == "google_storage_bucket.reports":
            r["values"]["uniform_bucket_level_access"] = True
            r["values"]["encryption"] = [
                {"default_kms_key_name": "projects/p/locations/eu/keyRings/r/cryptoKeys/k"}
            ]
        if r["address"] == "google_compute_instance.app":
            r["values"]["network_interface"][0]["access_config"] = []
    report = check(json.dumps(plan), root_dir=FIX, now=NOW)
    assert report.findings == [] and not report.fails("low")
    md = to_markdown(report)
    assert md.startswith(MARKER) and "No findings" in md


def test_module_resources_are_found_through_local_sources(tmp_path):
    mod = tmp_path / "modules" / "edge"
    mod.mkdir(parents=True)
    (mod / "fw.tf").write_text(
        '# edge rules\nresource "google_compute_firewall" "open" {\n  name = "x"\n'
        '  allow {\n    protocol = "tcp"\n  }\n}\n'
    )
    plan = {
        "configuration": {
            "root_module": {"module_calls": {"edge": {"source": "./modules/edge", "module": {}}}}
        }
    }
    loc = locate('module.edge.google_compute_firewall.open["a"]', plan, tmp_path, tmp_path)
    assert (loc.path, loc.line, loc.end_line) == ("modules/edge/fw.tf", 2, 7)
    # A registry module has no local files to point at.
    plan["configuration"]["root_module"]["module_calls"]["edge"]["source"] = "terraform-google/x"
    assert locate("module.edge.google_compute_firewall.open", plan, tmp_path, tmp_path) is None


def test_braces_inside_strings_do_not_end_the_block(tmp_path):
    (tmp_path / "main.tf").write_text(
        'resource "google_compute_instance" "vm" {\n'
        '  metadata_startup_script = "echo } # not the end"\n'
        "  # a comment with }\n"
        "  tags = []\n"
        "}\n"
    )
    loc = locate("google_compute_instance.vm", {}, tmp_path, tmp_path)
    assert (loc.line, loc.end_line) == (1, 5)


def test_crosswalk_adds_csf_and_iso(tmp_path):
    xw = tmp_path / "crosswalk.json"
    xw.write_text(
        json.dumps({"controls": {"SC-7": {"csf": ["PR.IR-01"], "iso": ["A.8.20", "A.8.22"]}}})
    )
    report = _report(crosswalk_file=xw)
    ssh = _by(report)[("GCP-FW-001", "allow-ssh-vendor")]
    assert ssh.crosswalk["SC-7"]["csf"] == ["PR.IR-01"]
    assert "AC-17" not in ssh.crosswalk  # not in this crosswalk; PCI and CIS ids never are
    assert "CSF 2.0 PR.IR-01; ISO/IEC 27001:2022 A.8.20, A.8.22" in to_markdown(report)
    assert report.crosswalk_controls == 1


def test_markdown_and_text_reports():
    report = _report()
    md = to_markdown(report, "owner/repo", "abc123")
    assert md.startswith(MARKER)
    assert "**8 findings**: 4 high, 2 medium, 2 low" in md
    assert (
        "[tests/audit/fixtures/guardrail/main.tf#L108]"
        "(https://github.com/owner/repo/blob/abc123/tests/audit/fixtures/guardrail/main.tf#L108)"
    ) in md
    assert "```hcl" in md and "crosswalk not loaded" in md
    text = to_text(report)
    assert "[HIGH  ] GCP-FW-001 SSH open to the internet" in text


def test_annotations_are_escaped_and_levelled():
    lines = annotations(_report())
    assert lines[0].startswith(
        "::error file=tests/audit/fixtures/guardrail/main.tf,line=108,endLine=118,title=GCP-FW-001"
    )
    assert any(line.startswith("::warning ") for line in lines)
    assert any(line.startswith("::notice ") for line in lines)
    # Commas and colons in properties are escaped so the command parses.
    assert "PCI 1.3.1, CIS" in lines[0].split("::", 2)[2]


@pytest.mark.parametrize("data", [b"not json", b"[]", b'{"format_version": "1.0"}'])
def test_bad_input_is_a_plan_error(data):
    with pytest.raises(PlanError):
        check(data)


def test_cli_exit_codes_and_outputs(tmp_path, capsys):
    out = tmp_path / "r.json"
    code = cli.main(
        ["check", str(PLAN), "--format", "json", "--json-out", str(out), "--fail-on", "high"]
    )
    assert code == 1
    report = json.loads(out.read_text())
    assert report["counts"] == {"high": 4, "medium": 2, "low": 2}
    assert json.loads(capsys.readouterr().out)["rules"] == 30
    assert cli.main(["check", str(PLAN), "--fail-on", "never"]) == 0
    bad = tmp_path / "bad.json"
    bad.write_text("{}")
    assert cli.main(["check", str(bad)]) == 2
    assert cli.main(["check", str(tmp_path / "missing.json")]) == 2


def test_cli_github_mode_writes_annotations_and_summary(tmp_path, capsys, monkeypatch):
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)
    code = cli.main(["check", str(PLAN), "--github", "--fail-on", "never"])
    assert code == 0
    assert "::error file=tests/audit/fixtures/guardrail/main.tf" in capsys.readouterr().out
    assert summary.read_text().startswith(MARKER)


def test_cli_writes_sarif(tmp_path, capsys):
    out = tmp_path / "r.sarif"
    code = cli.main(["check", str(PLAN), "--sarif-out", str(out), "--fail-on", "never"])
    assert code == 0
    assert json.loads(out.read_text())["runs"][0]["tool"]["driver"]["name"] == "cra-guardrail"
    capsys.readouterr()
    assert cli.main(["check", str(PLAN), "--format", "sarif", "--fail-on", "never"]) == 0
    assert json.loads(capsys.readouterr().out)["version"] == "2.1.0"
