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
  *"certs-mgmt certificate list"*)
    [[ -f "$FAKE_OS/.cert-id" ]] && cat "$FAKE_OS/.cert-id" || echo null ;;
  *"create-by-importing-config"*)
    f=$(get --from-json); cp "${f#file://}" "$FAKE_OS/.cert-create.json"
    echo cert1 > "$FAKE_OS/.cert-id" ;;
  *"ons topic list"*) echo topic1 ;;
  *"ons message publish"*) echo "$(get --title)" >> "$FAKE_OS/.mail" ;;
  *"update-certificate-by-importing-config-details"*)
    f=$(get --from-json); cp "${f#file://}" "$FAKE_OS/.cert-update.json" ;;
  *) exit 3 ;;
esac
"""

FAKE_DOCKER = r"""#!/usr/bin/env bash
cat "$FAKE_OS/.caddy-pem"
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
    (app / ".env").write_text("DOMAIN=rag.example.com\n")
    for name, body in {"oci": FAKE_OCI, "curl": FAKE_CURL, "docker": FAKE_DOCKER}.items():
        (bindir / name).write_text(body)
        (bindir / name).chmod(0o755)
    base = {
        **os.environ,
        "APP_DIR": str(app),
        "OCI": str(bindir / "oci"),
        "CURL": str(bindir / "curl"),
        "DOCKER": str(bindir / "docker"),
        "STATE": str(tmp_path / "state"),
        "FAKE_OS": str(store),
        "WORK_DIR": str(tmp_path / "work"),
    }

    def run(*args, extra=None):
        return subprocess.run(
            ["bash", str(SCRIPT), *args],
            env={**base, **(extra or {})},
            capture_output=True,
            text=True,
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


LEAF = "-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----"
CHAIN = "-----BEGIN CERTIFICATE-----\nCHAIN\n-----END CERTIFICATE-----"
KEY = "-----BEGIN EC PRIVATE KEY-----\nKEY\n-----END EC PRIVATE KEY-----"


def test_sync_cert_imports_then_updates_only_when_changed(env):
    import json

    run, _, store = env
    (store / ".caddy-pem").write_text(f"{LEAF}\n{CHAIN}\n{KEY}\n")
    r = run("sync-cert")
    assert r.returncode == 0, r.stderr
    body = json.loads((store / ".cert-create.json").read_text())
    assert "LEAF" in body["certificatePem"] and "CHAIN" not in body["certificatePem"]
    assert "CHAIN" in body["certChainPem"] and "KEY" in body["privateKeyPem"]
    assert body["name"] == "cra-tls"
    assert "unchanged" in run("sync-cert").stderr  # same certificate: no API call
    assert not (store / ".cert-update.json").exists()
    renewed = LEAF.replace("LEAF", "LEAFX")
    (store / ".caddy-pem").write_text(f"{renewed}\n{CHAIN}\n{KEY}\n")
    run("sync-cert")
    updated = json.loads((store / ".cert-update.json").read_text())
    assert "name" not in updated and "LEAFX" in updated["certificatePem"].replace("\n", "")


# The caddy container's single-file bind mount, modelled with a hard link: it keeps the
# inode it was created with, like Docker does.
FAKE_COMPOSE = r"""#!/usr/bin/env bash
echo "$*" >> "$FAKE_OS/.docker-calls"
case "$*" in
  *"ps --status running --services"*) echo app; echo caddy ;;
  *"up -d --force-recreate caddy"*) ln -f "$APP_DIR/Caddyfile" "$FAKE_OS/.mounted" ;;
  *"exec -T caddy cat /etc/caddy/Caddyfile"*) cat "$FAKE_OS/.mounted" ;;
  *"caddy reload"*) [[ -f "$FAKE_OS/.bad" ]] && exit 1; exit 0 ;;
  *) exit 0 ;;
esac
"""


@pytest.fixture
def caddy(env, tmp_path):
    run, app, store = env
    docker = tmp_path / "bin" / "docker"
    docker.write_text(FAKE_COMPOSE)
    (app / "docker-compose.yml").write_text("services: {}\n")
    (app / "Caddyfile").write_text("old\n")
    os.link(app / "Caddyfile", store / ".mounted")  # container started with this file
    return run, app, store


def test_a_container_holding_a_replaced_caddyfile_is_recreated(caddy):
    run, app, store = caddy
    new = app / "Caddyfile.new"
    new.write_text("new\n")
    new.replace(app / "Caddyfile")  # what `install` did: a new inode
    assert (store / ".mounted").read_text() == "old\n"
    r = run("reload-caddy")
    assert "recreating" in r.stdout + r.stderr
    assert (store / ".mounted").read_text() == "new\n"
    # in step now: the next run does nothing
    calls = (store / ".docker-calls").read_text()
    run("reload-caddy")
    assert (store / ".docker-calls").read_text().count("force-recreate") == calls.count(
        "force-recreate"
    )


def test_an_in_place_change_is_reloaded_without_a_restart(caddy, tmp_path):
    run, app, store = caddy
    (app / "Caddyfile").write_text("new\n")  # same inode, as sync-config now writes it
    (tmp_path / "state").mkdir(exist_ok=True)
    (tmp_path / "state" / "caddy-changed").touch()
    run("reload-caddy")
    calls = (store / ".docker-calls").read_text()
    assert "caddy reload" in calls and "force-recreate" not in calls


def test_a_failed_reload_restores_the_previous_caddyfile_in_place(caddy, tmp_path):
    run, app, store = caddy
    (app / "Caddyfile.prev").write_text("old\n")
    (app / "Caddyfile").write_text("broken\n")
    (tmp_path / "state").mkdir(exist_ok=True)
    (tmp_path / "state" / "caddy-changed").touch()
    (store / ".bad").touch()
    run("reload-caddy")
    assert (app / "Caddyfile").read_text() == "old\n"
    assert (store / ".mounted").read_text() == "old\n"  # same inode: the container sees it


def test_sync_writes_the_caddyfile_in_place():
    body = SCRIPT.read_text()
    sync = body[body.index("sync_config() {") : body.index("ensure_units() {")]
    assert 'cat "$tmp" >"$dst"' in sync and '"$APP_DIR/Caddyfile" && -f $dst' in sync


def test_backup_keeps_owner_decisions_tuning_eval_and_uploaded_pdfs(env):
    run, app, store = env
    data = app / "data"
    (data / "publishers-approved.yaml").write_text("publishers: []\n")
    (data / "tuning.json").write_text('{"pool": 30}')
    (data / "eval").mkdir()
    (data / "eval" / "results.json").write_text('{"run": "r1"}')
    (data / "raw").mkdir()
    (data / "raw" / "pci-dss-v4.pdf").write_bytes(b"%PDF-1.7 pci")  # manual source
    (data / "raw" / "rbi-pa.pdf").write_bytes(b"%PDF-1.7 rbi")  # uploaded on /admin/usage
    (data / "raw" / "nist-800-53r5.pdf").write_bytes(b"%PDF-1.7 nist")  # fetched again freely
    (data / "raw" / ".uploaded").write_text("rbi-pa.pdf\n../../etc/passwd\n")
    r = run("backup")
    assert r.returncode == 0, r.stderr
    (obj,) = run("list-backups").stdout.split()
    with tarfile.open(store / obj) as tar:
        names = set(tar.getnames())
    assert {"publishers-approved.yaml", "tuning.json", "results.json"} <= names
    assert {"raw/pci-dss-v4.pdf", "raw/rbi-pa.pdf"} <= names
    assert "raw/nist-800-53r5.pdf" not in names
    assert not any("passwd" in n for n in names)

    for f in ("publishers-approved.yaml", "tuning.json", "eval/results.json", "raw/rbi-pa.pdf"):
        (data / f).unlink()
    r = run("restore", obj)
    assert r.returncode == 0, r.stderr
    assert (data / "publishers-approved.yaml").read_text() == "publishers: []\n"
    assert (data / "tuning.json").read_text() == '{"pool": 30}'
    assert (data / "eval" / "results.json").read_text() == '{"run": "r1"}'
    assert (data / "raw" / "rbi-pa.pdf").read_bytes() == b"%PDF-1.7 rbi"


def test_failed_unit_emails_once_per_twelve_hours(env):
    run, _, store = env
    r = run("notify-failure", "cra-eval.service")
    assert r.returncode == 0, r.stderr
    assert (store / ".mail").read_text() == "rag.vexibit.com: cra-eval.service failed\n"
    run("notify-failure", "cra-eval.service")  # the next hourly failure: no second email
    run("notify-failure", "cra-backup.service")
    assert (store / ".mail").read_text().count("failed") == 2
    assert run("notify-failure", "sshd.service; rm -rf /").returncode == 2


def test_health_warns_when_the_disk_is_nearly_full(env):
    run, _, store = env
    assert run("health", extra={"DISK_ALERT_PCT": "101"}).returncode == 0
    assert not (store / ".mail").exists()  # below the threshold: no email
    assert run("health", extra={"DISK_ALERT_PCT": "0"}).returncode == 0  # any disk is "full"
    assert "disk" in (store / ".mail").read_text()


def test_every_scheduled_unit_emails_on_failure():
    root = SCRIPT.parents[1]
    for unit in ("backup", "eval", "discover", "selftest", "update", "cert", "boot"):
        text = (root / f"deploy/systemd/cra-{unit}.service").read_text()
        assert "OnFailure=cra-failure@%n.service" in text, unit
    ops = SCRIPT.read_text()
    assert "deploy/systemd/cra-failure@.service:/etc/systemd/system/cra-failure@.service" in ops
