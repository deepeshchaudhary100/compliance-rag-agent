"""OCI Run Command: the agent's ocarun user may run a few fixed, read-mostly checks as root,
and nothing else. No free-form arguments reach a root shell."""

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SUBCOMMANDS = {"status", "logs", "app-logs", "start-eval", "start-reindex"}


def test_sudoers_allows_only_fixed_cra_run_subcommands():
    rules = [
        line
        for line in (ROOT / "deploy/sudoers-cra-run").read_text().splitlines()
        if line.strip() and not line.startswith("#")
    ]
    assert len(rules) == 1
    rule = rules[0]
    assert rule.startswith("ocarun ALL=(root) NOPASSWD: ")
    cmds = [c.strip() for c in rule.split("NOPASSWD:", 1)[1].split(",")]
    assert {c.removeprefix("/usr/local/bin/cra-run ") for c in cmds} == SUBCOMMANDS
    assert "*" not in rule and "ALL" not in rule.split("NOPASSWD:", 1)[1]


def test_cra_run_has_only_those_subcommands_and_refuses_others():
    script = (ROOT / "deploy/cra-run.sh").read_text()
    cases = set(re.findall(r"^\s+([a-z-]+)\)", script, re.M))
    assert cases == SUBCOMMANDS
    out = subprocess.run(["bash", str(ROOT / "deploy/cra-run.sh"), "rm -rf /"], capture_output=True)
    assert out.returncode == 2


def test_sync_validates_sudoers_before_installing_it():
    ops = (ROOT / "deploy/ops.sh").read_text()
    assert "deploy/sudoers-cra-run:/etc/sudoers.d/cra-run" in ops
    assert "deploy/cra-run.sh:/usr/local/bin/cra-run" in ops
    assert "visudo -cf" in ops  # a broken sudoers file would lock out sudo


def test_policy_lets_only_this_vm_run_commands_sent_to_it():
    tf = (ROOT / "infra/oci/main.tf").read_text()
    assert "instance-agent-command-execution-family" in tf
    assert "request.instance.id = target.instance.id" in tf


def test_status_asks_health_through_caddy_not_the_unpublished_app_port():
    script = (ROOT / "deploy/cra-run.sh").read_text()
    compose = (ROOT / "docker-compose.yml").read_text()
    assert '"8000:8000"' not in compose  # the app is only exposed to Caddy
    assert "127.0.0.1:8000" not in script
    assert '--resolve "$domain:443:127.0.0.1"' in script
