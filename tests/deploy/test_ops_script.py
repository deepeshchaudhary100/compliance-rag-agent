"""deploy/ops.sh (health metric + backups) against a fake `oci` CLI backed by a directory."""

import os
import sqlite3
import subprocess
import tarfile
from pathlib import Path

import pytest

SCRIPT = Path("deploy/ops.sh").resolve()

FAKE_OCI = r"""#!/usr/bin/env bash
args=("$@")
get() { for ((i=0;i<${#args[@]};i++)); do [[ ${args[i]} == "$1" ]] && echo "${args[i+1]}"; done; }
echo "$*" >> "$FAKE_OS/.calls"
case "$*" in
  *"os ns get"*) echo '"testns"' ;;
  *"monitoring metric-data post"*)
    f=$(get --metric-data); cp "${f#file://}" "$FAKE_OS/.metric.json" ;;
  *"os object put"*)
    name=$(get --name); mkdir -p "$FAKE_OS/$(dirname "$name")"
    cp "$(get --file)" "$FAKE_OS/$name" ;;
  *"os object list"*)
    ( cd "$FAKE_OS" && find . -type f ! -name '.*' | sed 's|^\./||' | sort ) ;;
  *"os object get"*)
    cp "$FAKE_OS/$(get --name)" "$(get --file)" ;;
  *) exit 3 ;;
esac
"""

FAKE_CURL = r"""#!/usr/bin/env bash
[[ -f "$FAKE_OS/.healthy" ]] && { echo '{"status":"ok","index_ready":true}'; exit 0; }
exit 7
"""


def make_db(path: Path, value: str):
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE t (v TEXT)")
    db.execute("INSERT INTO t VALUES (?)", (value,))
    db.commit()
    db.close()


@pytest.fixture
def env(tmp_path):
    store = tmp_path / "os"
    store.mkdir()
    app = tmp_path / "app"
    (app / "data" / "index").mkdir(parents=True)
    make_db(app / "data" / "app.db", "users")
    make_db(app / "data" / "docs.db", "docs")
    (app / "data" / "index" / "embed_cache.jsonl").write_text('{"k":"a","v":[0.1]}\n')
    (app / "vault.env").write_text("VAULT_ID=v\nKEY_ID=k\nCOMPARTMENT_ID=ocid1.compartment.c1\n")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name, body in {"oci": FAKE_OCI, "curl": FAKE_CURL}.items():
        (bindir / name).write_text(body)
        (bindir / name).chmod(0o755)
    base = {
        **os.environ,
        "APP_DIR": str(app),
        "OCI": str(bindir / "oci"),
        "CURL": str(bindir / "curl"),
        "FAKE_OS": str(store),
        "WORK_DIR": str(tmp_path / "work"),
    }

    def run(*args):
        return subprocess.run(
            ["bash", str(SCRIPT), *args], env=base, capture_output=True, text=True
        )

    return run, app, store


def test_health_posts_up_and_down(env):
    run, _, store = env
    (store / ".healthy").touch()
    assert run("health").returncode == 0
    metric = (store / ".metric.json").read_text()
    assert '"namespace": "cra_app"' in metric and '"name": "health_up"' in metric
    assert '"value": 1' in metric
    assert '"compartmentId": "ocid1.compartment.c1"' in metric
    (store / ".healthy").unlink()
    assert run("health").returncode == 0  # a down app is reported, not an error
    assert '"value": 0' in (store / ".metric.json").read_text()


def test_backup_uploads_consistent_copies_and_restore_round_trips(env):
    run, app, store = env
    r = run("backup")
    assert r.returncode == 0, r.stderr
    objects = run("list-backups").stdout.split()
    assert len(objects) == 1 and objects[0].startswith("daily/") and objects[0].endswith(".tar.gz")
    with tarfile.open(store / objects[0]) as tar:
        names = set(tar.getnames())
    assert {"app.db", "docs.db", "embed_cache.jsonl"} <= names
    assert not any(n.endswith(("-wal", "-shm")) for n in names)

    make_db(app / "data" / "app.db.new", "changed")
    (app / "data" / "app.db").unlink()
    r = run("restore", objects[0])
    assert r.returncode == 0, r.stderr
    restored = sqlite3.connect(app / "data" / "app.db").execute("SELECT v FROM t").fetchone()
    assert restored == ("users",)
    assert "docker compose" in r.stderr  # tells the operator to restart, does not do it blindly


def test_restore_refuses_names_outside_the_backup_prefix(env):
    run, *_ = env
    r = run("restore", "../../etc/passwd")
    assert r.returncode != 0 and "daily/" in r.stderr


def test_without_config_it_is_a_noop(env):
    run, app, store = env
    (app / "vault.env").unlink()
    assert run("backup").returncode == 0
    assert not (store / ".calls").exists()
