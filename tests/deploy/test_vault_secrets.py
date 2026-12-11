"""deploy/vault-secrets.sh against a fake `oci` CLI backed by a directory."""

import base64
import os
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path("deploy/vault-secrets.sh").resolve()

FAKE_OCI = r"""#!/usr/bin/env bash
# Minimal stand-in for the OCI CLI: secrets live as files in $FAKE_VAULT.
args=("$@"); get() { for ((i=0;i<${#args[@]};i++)); do [[ ${args[i]} == "$1" ]] && echo "${args[i+1]}"; done; }
echo "$*" >> "$FAKE_VAULT/.calls"
case "$*" in
  *get-secret-bundle-by-name*)
    f="$FAKE_VAULT/$(get --secret-name)"; [[ -f $f ]] || exit 1; base64 -w0 < "$f" ;;
  *"vault secret list"*)
    [[ -f "$FAKE_VAULT/$(get --name)" ]] && echo "$(get --name)" || echo null ;;
  *create-base64*|*update-base64*)
    name=$(get --secret-name); [[ -n $name ]] || name=$(get --secret-id)
    json=$(get --from-json); json=${json#file://}
    sed -E 's/.*"secretContentContent": "([^"]*)".*/\1/' "$json" | base64 -d > "$FAKE_VAULT/$name" ;;
  *) exit 3 ;;
esac
"""


@pytest.fixture
def env(tmp_path):
    vault = tmp_path / "vault"
    vault.mkdir()
    app = tmp_path / "app"
    app.mkdir()
    fake = tmp_path / "oci"
    fake.write_text(FAKE_OCI)
    fake.chmod(0o755)
    (app / "vault.env").write_text("VAULT_ID=v1\nKEY_ID=k1\nCOMPARTMENT_ID=c1\n")
    base = {
        **os.environ,
        "APP_DIR": str(app),
        "OUT_DIR": str(tmp_path / "run"),
        "OCI": str(fake),
        "FAKE_VAULT": str(vault),
    }

    def run(*args, **extra):
        return subprocess.run(
            ["bash", str(SCRIPT), *args], env={**base, **extra}, capture_output=True, text=True
        )

    return run, app, vault, tmp_path / "run" / "secrets.env"


def test_no_config_is_a_noop(env):
    run, app, _, out = env
    (app / "vault.env").unlink()
    r = run("fetch")
    assert r.returncode == 0 and not out.exists()


def test_push_then_fetch_round_trip(env):
    run, app, vault, out = env
    (app / ".env").write_text(
        "GEMINI_API_KEY=g=k+/ey\nSESSION_SECRET=abc\nSMTP_PASSWORD=\nCHAT_MODEL=x\n"
    )
    assert run("push").returncode == 0
    assert (vault / "cra-gemini-api-key").read_text() == "g=k+/ey"
    assert not (vault / "cra-smtp-password").exists()  # empty values are skipped
    assert "g=k+/ey" not in (vault / ".calls").read_text()  # never on the command line
    r = run("fetch")
    assert r.returncode == 0, r.stderr
    body = out.read_text()
    assert "GEMINI_API_KEY=g=k+/ey\n" in body and "SESSION_SECRET=abc\n" in body
    assert oct(out.stat().st_mode & 0o777) == "0o600"


def test_push_updates_existing(env):
    run, app, vault, _ = env
    (vault / "cra-session-secret").write_text("old")
    (app / ".env").write_text("SESSION_SECRET=new\n")
    run("push")
    assert (vault / "cra-session-secret").read_text() == "new"


def test_fetch_fails_and_keeps_old_file_when_required_missing(env):
    run, _, vault, out = env
    out.parent.mkdir()
    out.write_text("OLD=1\n")
    os.utime(out, (0, 0))  # stale, so fetch really runs
    (vault / "cra-session-secret").write_text("abc")  # GEMINI_API_KEY missing
    r = run("fetch")
    assert r.returncode == 1
    assert out.read_text() == "OLD=1\n"


def test_fresh_file_skips_cli(env):
    run, _, vault, out = env
    out.parent.mkdir()
    out.write_text("X=1\n")
    assert run("fetch").returncode == 0
    assert not (vault / ".calls").exists()


def test_strip_removes_only_vaulted_secrets(env):
    run, app, vault, _ = env
    (vault / "cra-gemini-api-key").write_text("g")
    (vault / "cra-session-secret").write_text("s")
    (app / ".env").write_text("GEMINI_API_KEY=g\nSESSION_SECRET=s\nSMTP_PASSWORD=p\nCHAT_MODEL=x\n")
    r = run("strip")
    assert r.returncode == 0, r.stderr
    assert (app / ".env").read_text() == "SMTP_PASSWORD=p\nCHAT_MODEL=x\n"


def test_strip_refuses_without_required(env):
    run, app, vault, _ = env
    (vault / "cra-gemini-api-key").write_text("g")
    (app / ".env").write_text("GEMINI_API_KEY=g\nSESSION_SECRET=s\n")
    assert run("strip").returncode == 1
    assert "SESSION_SECRET=s" in (app / ".env").read_text()
