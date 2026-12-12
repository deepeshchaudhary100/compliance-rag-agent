"""The eval runs by itself after the daily quota reset, when one is due. No commands."""

import configparser
import json
import os
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "deploy/run-eval.sh"


def _unit(name):
    cp = configparser.ConfigParser(strict=False, interpolation=None)
    cp.optionxform = str
    cp.read_string((ROOT / "deploy/systemd" / name).read_text())
    return cp


def test_service_runs_the_eval_when_due_and_cleans_up_stale_containers():
    svc = _unit("cra-eval.service")["Service"]
    assert svc["ExecStart"].endswith("run-eval.sh --if-due")
    assert svc["ExecStartPre"].endswith("run-eval.sh --cleanup")  # leftovers of a killed run
    assert svc["ExecStopPost"].endswith("run-eval.sh --cleanup")


def test_timer_fires_after_the_gemini_daily_reset():
    timer = _unit("cra-eval.timer")["Timer"]
    # Gemini free quotas reset at midnight Pacific: 08:00 UTC in winter, 07:00 in summer
    assert timer["OnCalendar"] == "*-*-* 08:20:00 UTC"
    assert timer["Persistent"] == "true"


def test_eval_units_are_synced_and_the_timer_enabled():
    ops = (ROOT / "deploy/ops.sh").read_text()
    assert "deploy/systemd/cra-eval.service:/etc/systemd/system/cra-eval.service" in ops
    assert "deploy/systemd/cra-eval.timer:/etc/systemd/system/cra-eval.timer" in ops
    assert "enable --now cra-eval.timer" in ops
    assert "cra-eval.timer" in (ROOT / "deploy/ops-setup.sh").read_text()


def _due(tmp_path, results=None, age_days=0, requested=False):
    d = tmp_path / "eval"
    d.mkdir(exist_ok=True)
    if results is not None:
        f = d / "results.json"
        f.write_text(json.dumps(results))
        old = time.time() - age_days * 86400
        os.utime(f, (old, old))
    if requested:
        (d / "run-requested").touch()
    out = subprocess.run(
        ["bash", str(SCRIPT), "--check-due", str(d)], capture_output=True, text=True
    )
    return out.returncode == 0, out.stdout


def test_due_when_there_are_no_results(tmp_path):
    assert _due(tmp_path)[0]


def test_due_when_the_last_results_fell_back_to_bm25(tmp_path):
    assert _due(tmp_path, {"dense_fallbacks": 3})[0]


def test_due_when_the_results_are_a_week_old(tmp_path):
    assert _due(tmp_path, {"dense_fallbacks": 0}, age_days=8)[0]


def test_due_when_requested(tmp_path):
    assert _due(tmp_path, {"dense_fallbacks": 0}, requested=True)[0]


def test_not_due_with_fresh_valid_results(tmp_path):
    due, out = _due(tmp_path, {"dense_fallbacks": 0}, age_days=1)
    assert not due and "not due" in out
