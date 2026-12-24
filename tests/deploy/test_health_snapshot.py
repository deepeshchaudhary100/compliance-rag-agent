# ruff: noqa: E501 - fake command output is kept verbatim
"""deploy/health-snapshot.py (data/ops/health.json for /admin/usage) against fake
systemctl, journalctl and docker commands."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path("deploy/health-snapshot.py").resolve()
# The VM runs the script with its system python3 (3.9 on Oracle Linux 9). CI runs it with
# the project's Python; SNAPSHOT_PYTHON=python3.9 runs these tests on the oldest one.
PYTHON = os.environ.get("SNAPSHOT_PYTHON", sys.executable)

FAKE_SYSTEMCTL = r"""#!/usr/bin/env bash
unit=$2
case $unit in
  cra-a1-retry.*|cra-boot.timer) echo LoadState=not-found ;;
  cra-update.timer) printf 'LoadState=loaded\nNextElapseUSecRealtime=\nNextElapseUSecMonotonic=2h 30s\n' ;;
  *.timer) printf 'LoadState=loaded\nLastTriggerUSec=Wed 2026-12-23 23:00:00 UTC\nNextElapseUSecRealtime=Thu 2026-12-24 00:00:00 UTC\n' ;;
  cra-backup.service) printf 'LoadState=loaded\nActiveState=failed\nResult=exit-code\nExecMainStatus=1\nExecMainExitTimestamp=Wed 2026-12-23 21:00:05 UTC\nInvocationID=abc123\n' ;;
  cra-eval.service) printf 'LoadState=loaded\nActiveState=inactive\nResult=success\nExecMainStatus=0\nExecMainExitTimestamp=Wed 2026-12-23 23:54:26 UTC\n' ;;
  cra-discover.service) printf 'LoadState=loaded\nActiveState=failed\nResult=exit-code\nExecMainStatus=1\nExecMainExitTimestamp=Wed 2026-12-23 22:51:00 UTC\nInvocationID=\n' ;;
  *) printf 'LoadState=loaded\nActiveState=inactive\nResult=success\nExecMainStatus=0\nExecMainExitTimestamp=Wed 2026-12-23 23:54:26 UTC\n' ;;
esac
"""

FAKE_JOURNALCTL = r"""#!/usr/bin/env bash
if [[ $1 == _SYSTEMD_INVOCATION_ID=abc123 ]]; then
  printf 'cra-ops: uploading\nServiceError: NotAuthorized\n'; exit 0
fi
if [[ $1 == _SYSTEMD_INVOCATION_ID=* ]]; then echo '-- No entries --'; exit 0; fi
if [[ $1 == --unit=cra-discover.service ]]; then
  printf 'Traceback (most recent call last):\nPermissionError: report.json\n'; exit 0
fi
echo "$*" >> "$FAKE/.journal-calls"
cat <<'EOF'
{"MESSAGE": "cra-ops: health_up=1", "PRIORITY": "6", "_SYSTEMD_UNIT": "cra-health.service", "__REALTIME_TIMESTAMP": "1766534400000000"}
{"MESSAGE": "cra-backup.service: Failed with result 'exit-code'.", "PRIORITY": "4", "UNIT": "cra-backup.service", "__REALTIME_TIMESTAMP": "1766523605000000"}
{"MESSAGE": "[fail] rbi-master-direction: HTTP 403", "PRIORITY": "6", "_SYSTEMD_UNIT": "cra-discover.service", "__REALTIME_TIMESTAMP": "1766520000000000"}
{"MESSAGE": "[fail] rbi-master-direction: HTTP 404", "PRIORITY": "6", "_SYSTEMD_UNIT": "cra-discover.service", "__REALTIME_TIMESTAMP": "1766521000000000"}
{"MESSAGE": "cra-failure@cra-backup.service.service: Deactivated successfully.", "PRIORITY": "6", "UNIT": "cra-failure@cra-backup.service.service", "__REALTIME_TIMESTAMP": "1766523606000000"}
EOF
"""

FAKE_DOCKER = r"""#!/usr/bin/env bash
case "$*" in
  *"ps -q app"*) echo abc123 ;;
  "inspect abc123") cat <<'EOF'
[{"Name": "/cra-app-1", "Image": "sha256:1111222233334444555566667777", "RestartCount": 0,
  "Config": {"Image": "ghcr.io/x/cra:latest"},
  "State": {"Status": "running", "Health": {"Status": "healthy"}, "StartedAt": "2026-12-17T10:00:00.123Z"}}]
EOF
  ;;
  "image inspect"*) echo '[{"Created": "2026-12-17T09:55:00Z", "RepoDigests": ["ghcr.io/x/cra@sha256:abcdef0123456789abcdef"]}]' ;;
  logs*)
    echo '{"event": "dense_search_unavailable", "level": "warning", "timestamp": "2026-12-23T10:00:00Z"}'
    echo '{"event": "chat answered", "level": "info", "timestamp": "2026-12-23T10:00:01Z"}'
    echo 'INFO:     1.2.3.4:0 - "POST /api/chat HTTP/1.1" 503 Service Unavailable' >&2
    echo 'INFO:     1.2.3.4:0 - "GET / HTTP/1.1" 200 OK' >&2 ;;
  *) exit 3 ;;
esac
"""


@pytest.fixture
def env(tmp_path):
    app = tmp_path / "app"
    (app / "data").mkdir(parents=True)
    state, a1, bindir = tmp_path / "state", tmp_path / "a1", tmp_path / "bin"
    for d in (state, a1, bindir):
        d.mkdir()
    (state / "bad-images").write_text("sha256:bad\n")
    (state / "last-backup.json").write_text('{"at": "2026-12-22T21:00:00Z", "size_bytes": 5}')
    (a1 / "attempt").write_text("412\n")
    (a1 / "last").write_text("2026-12-24T09:00:00Z Out of host capacity\n")
    for name, body in {
        "systemctl": FAKE_SYSTEMCTL,
        "journalctl": FAKE_JOURNALCTL,
        "docker": FAKE_DOCKER,
    }.items():
        (bindir / name).write_text(body)
        (bindir / name).chmod(0o755)
    return {
        **os.environ,
        "APP_DIR": str(app),
        "STATE": str(state),
        "A1_STATE": str(a1),
        "SYSTEMCTL": str(bindir / "systemctl"),
        "JOURNALCTL": str(bindir / "journalctl"),
        "DOCKER": str(bindir / "docker"),
        "FAKE": str(tmp_path),
    }


def snap(env) -> dict:
    subprocess.run([PYTHON, "-I", str(SCRIPT)], env=env, check=True, timeout=60)
    return json.loads((Path(env["APP_DIR"]) / "data" / "ops" / "health.json").read_text())


def test_snapshot_reports_jobs_resources_container_and_state(env):
    s = snap(env)
    jobs = {j["unit"]: j for j in s["jobs"]}
    assert "cra-a1-retry" not in jobs  # not installed: not shown
    assert jobs["cra-eval"]["result"] == "success"
    assert jobs["cra-eval"]["last_run"] == "2026-12-23T23:54:26+00:00"
    assert jobs["cra-eval"]["next_run"] == "2026-12-24T00:00:00+00:00"
    assert jobs["cra-backup"]["result"] == "exit-code" and jobs["cra-backup"]["exit_status"] == "1"
    assert jobs["cra-boot"]["next_run"] is None
    assert jobs["cra-update"]["next_run"]  # interval timer: time since boot -> wall clock
    assert jobs["cra-backup"]["last_lines"] == ["cra-ops: uploading", "ServiceError: NotAuthorized"]
    assert "last_lines" not in jobs["cra-eval"]  # only failed runs carry their lines
    # No invocation id kept: the unit's own last lines (its last run) instead.
    assert jobs["cra-discover"]["last_lines"][-1] == "PermissionError: report.json"
    assert {d["mount"] for d in s["disk"]} == {"/", "data"}
    assert 0 <= s["disk"][0]["used_pct"] <= 100
    assert s["memory"]["ram_total_mb"] > 0
    c = s["container"]
    assert c["name"] == "cra-app-1" and c["health"] == "healthy" and c["bad_images"] == 1
    assert c["digest"].startswith("sha256:") and c["last_rollback"] is None
    assert s["tls"] == {"error": "no DOMAIN in .env"}
    assert s["a1_retry"]["attempts"] == 412 and "Out of host capacity" in s["a1_retry"]["last"]
    assert s["backup"]["at"] == "2026-12-22T21:00:00Z"


def test_errors_are_deduplicated_with_counts_and_skip_ordinary_lines(env):
    errs = snap(env)["errors"]
    by = {(e["source"], e["message"][:12]): e for e in errs["items"]}
    assert ("cra-health", "cra-ops: hea") not in by
    fetch = by[("cra-discover", "[fail] rbi-m")]
    assert fetch["count"] == 2 and "404" in fetch["message"]  # newest wording kept
    assert ("cra-backup", "cra-backup.s") in by
    assert not any("Deactivated successfully" in e["message"] for e in errs["items"])
    app = [e for e in errs["items"] if e["source"] == "app"]
    assert {a["count"] for a in app} == {1} and len(app) == 2  # 503 + dense fallback
    assert not any("chat answered" in a["message"] or '" 200' in a["message"] for a in app)
    assert errs["total"] == 5 and errs["since_hours"] == 24


def test_error_scan_is_reused_until_it_is_due(env, tmp_path):
    snap(env)
    snap(env)
    assert len((tmp_path / ".journal-calls").read_text().splitlines()) == 1
    snap({**env, "ERRORS_EVERY_MIN": "0"})
    assert len((tmp_path / ".journal-calls").read_text().splitlines()) == 2


def test_a_missing_command_leaves_a_note_not_a_failure(env):
    s = snap({**env, "SYSTEMCTL": "/nonexistent", "DOCKER": "/nonexistent"})
    assert all("error" in j for j in s["jobs"])
    assert "error" in s["container"] and s["errors"]["notes"]


def test_script_avoids_python_311_only_names():
    # datetime.UTC is 3.11+: on the VM's python3.9 the import failed and no snapshot was
    # ever written ("No snapshot from the VM yet" on /admin/usage).
    import ast

    tree = ast.parse(SCRIPT.read_text(), feature_version=(3, 9))
    imported = {
        (n.module, a.name) for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) for a in n.names
    }
    attrs = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    assert ("datetime", "UTC") not in imported and "UTC" not in attrs
