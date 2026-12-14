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


def test_timer_checks_every_hour():
    timer = _unit("cra-eval.timer")["Timer"]
    # Hourly, all day: an eval paused on the strong Gemini models' daily quota resumes
    # from its checkpoint as soon as quota is back; nothing due means an instant exit.
    assert timer["OnCalendar"] == "*-*-* *:20:00 UTC"
    assert timer["Persistent"] == "true"


def test_quota_pause_keeps_the_checkpoint():
    script = SCRIPT.read_text()
    assert "75)" in script and "paused" in script


def test_eval_units_are_synced_and_the_timer_enabled():
    ops = (ROOT / "deploy/ops.sh").read_text()
    assert "deploy/systemd/cra-eval.service:/etc/systemd/system/cra-eval.service" in ops
    assert "deploy/systemd/cra-eval.timer:/etc/systemd/system/cra-eval.timer" in ops
    assert "cra-eval.timer" in ops[ops.index("ensure_units() {") :]
    assert 'enable --now "$u"' in ops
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


def test_due_when_results_predate_fallback_tracking(tmp_path):
    # Results written before dense_fallbacks was recorded cannot prove a full search.
    due, out = _due(tmp_path, {"retrieval": {}}, age_days=0)
    assert due and "fallback" in out


def test_due_when_requested(tmp_path):
    assert _due(tmp_path, {"dense_fallbacks": 0}, requested=True)[0]


def test_not_due_with_fresh_valid_results(tmp_path):
    due, out = _due(tmp_path, {"dense_fallbacks": 0, "metric_version": 2}, age_days=1)
    assert not due and "not due" in out


def _examples_due(tmp_path, examples=None, age_days=0):
    data = tmp_path / "data"
    data.mkdir(exist_ok=True)
    if examples is not None:
        f = data / "examples.json"
        f.write_text(json.dumps(examples))
        old = time.time() - age_days * 86400
        os.utime(f, (old, old))
    out = subprocess.run(
        ["bash", str(SCRIPT), "--check-examples-due", str(data), str(ROOT / "docker-compose.yml")],
        capture_output=True,
        text=True,
    )
    return out.returncode == 0, out.stdout


def _ex(model="gemini:gemini-4-hydrogen", cites=2):
    return {"question": "q", "model": model, "citations": [{}] * cites}


def test_examples_due_when_missing(tmp_path):
    assert _examples_due(tmp_path)[0]


def test_examples_due_when_built_by_a_fallback_model(tmp_path):
    assert _examples_due(tmp_path, [_ex()] * 4 + [_ex("gemini:gemini-3.5-flash-lite")], 1)[0]


def test_examples_due_when_one_has_no_citations(tmp_path):
    assert _examples_due(tmp_path, [_ex()] * 4 + [_ex(cites=0)], age_days=1)[0]


def test_examples_due_when_fewer_than_five(tmp_path):
    assert _examples_due(tmp_path, [_ex()] * 3, age_days=1)[0]


def test_examples_rebuilt_at_most_once_a_day(tmp_path):
    # The timer checks hourly: a weak set built 1 hour ago waits for tomorrow's quota
    # instead of spending the top model's small daily quota again every hour.
    due, out = _examples_due(tmp_path, [_ex()] * 4 + [_ex(cites=0)], age_days=1 / 24)
    assert not due and "built today" in out


def test_examples_not_due_when_top_models_answered_with_citations(tmp_path):
    good = [_ex(), _ex("gemini:gemini-3.8-flash")] + [_ex()] * 3
    due, out = _examples_due(tmp_path, good, age_days=2)
    assert not due and "not due" in out


def test_service_builds_examples_before_the_eval():
    raw = (ROOT / "deploy/systemd/cra-eval.service").read_text()
    # examples first: they need the top model's small daily quota while it is fresh
    assert raw.index("--examples-if-due") < raw.index("--if-due\n")


def test_sync_enables_timers_every_run_not_only_when_a_unit_changed():
    """A unit installed by an older cra-ops (or enabled by hand and then disabled) must
    still end up enabled: sync-config checks every run."""
    ops = (ROOT / "deploy/ops.sh").read_text()
    body = ops[ops.index("sync_config() {") : ops.index("reload_caddy() {")]
    tail = body[body.index("ensure_units") :]
    assert "if [[ $units == 1 ]]" not in tail.split("\n")[0]
    assert "ensure_units" in body.split("done", 1)[1]


def test_reindex_runs_first_and_is_triggered_by_the_upload_flag():
    raw = (ROOT / "deploy/systemd/cra-eval.service").read_text()
    assert raw.index("--reindex-if-requested") < raw.index("--examples-if-due")
    path = _unit("cra-reindex.path")
    text = (ROOT / "deploy/systemd/cra-reindex.path").read_text()
    assert "PathExists=/opt/cra/data/raw/reindex-requested" in text
    assert path["Path"]["Unit"] == "cra-eval.service"
    script = SCRIPT.read_text()
    # a rebuilt index invalidates the last eval: one is requested after the rebuild
    body = script[script.index("--reindex-if-requested)") :]
    assert "scripts/reindex.py" in body
    assert "touch data/eval/run-requested" in body
    ops = (ROOT / "deploy/ops.sh").read_text()
    assert "deploy/systemd/cra-reindex.path:/etc/systemd/system/cra-reindex.path" in ops
    assert "cra-reindex.path" in ops[ops.index("ensure_units() {") :]


def test_not_due_while_the_index_is_only_partly_built(tmp_path):
    (tmp_path / "index").mkdir()
    (tmp_path / "index" / "partial.json").write_text("{}")
    due, out = _due(tmp_path, requested=True)
    assert not due and "partly" in out


def test_partial_reindex_is_not_a_failure():
    # rc 4: part of the index embedded, the rest waits for quota; retried next hour.
    assert "4)" in SCRIPT.read_text()


def test_eval_button_wakes_the_service_without_a_loop():
    path = (ROOT / "deploy/systemd/cra-reindex.path").read_text()
    assert "PathExists=/opt/cra/data/eval/start-now" in path
    # The wake-up flag is removed as the run starts, so a paused eval does not restart
    # the service over and over (run-requested stays and only makes it due).
    svc = (ROOT / "deploy/systemd/cra-eval.service").read_text()
    assert "ExecStartPre=/bin/rm -f /opt/cra/data/eval/start-now" in svc
    ops = (ROOT / "deploy/ops.sh").read_text()
    assert "systemctl restart cra-reindex.path" in ops  # a changed path unit applies


def test_due_when_results_predate_the_full_chunk_judge(tmp_path):
    # Faithfulness scored against 300-character quotes is not comparable: rerun once.
    due, out = _due(tmp_path, {"dense_fallbacks": 0})
    assert due and "judge" in out
    assert not _due(tmp_path, {"dense_fallbacks": 0, "metric_version": 2})[0]


def test_eval_saves_answers_and_rejudges_them_when_only_the_metric_changed():
    script = SCRIPT.read_text()
    assert "--answers-out data/eval/answers.jsonl" in script
    assert "--rejudge data/eval/answers-prev.jsonl" in script
    assert '"due: metric changed"*' in script


def test_crosswalk_refresh_runs_before_the_eval_and_retries_at_most_daily():
    raw = (ROOT / "deploy/systemd/cra-eval.service").read_text()
    assert raw.index("--crosswalk-if-due") < raw.index("--if-due\n")
    script = SCRIPT.read_text()
    body = script[script.index("--crosswalk-if-due)") : script.index("--discover)")]
    assert "-mtime -7" in body and "crosswalk.failed -mmin -1440" in body
    assert "scripts/crosswalk.py" in body and "exit 0 ;;" in body
