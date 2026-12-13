"""The A1 launch retry runs often, cheaply, and reaches the VM through sync-config."""

import configparser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_retry_every_two_minutes():
    cp = configparser.ConfigParser(strict=False, interpolation=None)
    cp.optionxform = str
    cp.read_string((ROOT / "deploy/systemd/cra-a1-retry.timer").read_text())
    assert cp["Timer"]["OnUnitActiveSec"] == "2min"


def test_lookups_are_cached_and_a_small_shape_is_tried_too():
    script = (ROOT / "deploy/a1-retry.sh").read_text()
    assert '"1 6"' in script  # easier to get; resized up later
    assert "$STATE_DIR/lookups" in script  # subnet, image, ADs not queried every run


def test_retry_script_and_units_are_synced():
    ops = (ROOT / "deploy/ops.sh").read_text()
    assert "deploy/a1-retry.sh:/usr/local/bin/cra-a1-retry" in ops
    assert "deploy/systemd/cra-a1-retry.timer:/etc/systemd/system/cra-a1-retry.timer" in ops
    # never re-enabled by sync: the script disables it for good once an A1 exists
    assert "cra-a1-retry" not in ops[ops.index("ensure_units() {") :].split("}")[0]
