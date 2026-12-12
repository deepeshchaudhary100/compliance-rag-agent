"""After a reboot /run (RAM) is empty: the app must get its Vault secrets before it runs."""

import configparser
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
UNIT = ROOT / "deploy/systemd/cra-boot.service"


def test_boot_unit_fetches_secrets_then_recreates_the_app():
    cp = configparser.ConfigParser(strict=False, interpolation=None)
    cp.optionxform = str
    cp.read_string(UNIT.read_text())
    assert "docker.service" in cp["Unit"]["After"]
    assert "network-online.target" in cp["Unit"]["After"]
    svc = UNIT.read_text()
    fetch = svc.index("cra-vault-secrets fetch")
    recreate = svc.index("docker compose up -d --force-recreate app")
    assert fetch < recreate  # secrets first, then the app
    assert cp["Install"]["WantedBy"] == "multi-user.target"


def test_boot_unit_is_synced_and_enabled_without_starting_now():
    ops = (ROOT / "deploy/ops.sh").read_text()
    assert "deploy/systemd/cra-boot.service:/etc/systemd/system/cra-boot.service" in ops
    # enabled for the next boot only: starting it from sync-config would restart the app
    assert re.search(r"systemctl enable cra-boot\.service", ops)
    assert "enable --now cra-boot" not in ops
    setup = (ROOT / "deploy/ops-setup.sh").read_text()
    assert "cra-boot.service" in setup
