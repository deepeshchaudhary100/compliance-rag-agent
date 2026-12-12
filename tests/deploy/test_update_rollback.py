"""cra-ops update: a new image that does not become healthy is rolled back by itself."""

import os
import subprocess
from pathlib import Path

SCRIPT = Path("deploy/ops.sh").resolve()

# A tiny docker: .img = what the :latest tag points to, .remote = what a pull fetches,
# .running = the app container's image, .health-<id> = that image's health.
FAKE_DOCKER = r"""#!/usr/bin/env bash
d=$FAKE
echo "$*" >> "$d/.calls"
case "$*" in
  *"config --images app"*) echo ghcr.io/x/app:latest ;;
  "image inspect -f {{.Id}} ghcr.io/x/app:latest") cat "$d/.img" ;;
  *"pull --quiet app"*) cp "$d/.remote" "$d/.img" ;;
  *" up -d"*) cp "$d/.img" "$d/.running" ;;
  *"ps -q app"*) echo cid1 ;;
  "inspect -f {{.State.Health.Status}} cid1") cat "$d/.health-$(cat "$d/.running")" ;;
  "tag "*) echo "$2" > "$d/.img" ;;
  *) ;;
esac
"""


def run_update(tmp_path, current, remote, health):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    docker = bin_dir / "docker"
    docker.write_text(FAKE_DOCKER)
    docker.chmod(0o755)
    (tmp_path / ".img").write_text(current)
    (tmp_path / ".running").write_text(current)
    (tmp_path / ".remote").write_text(remote)
    for img, status in health.items():
        (tmp_path / f".health-{img}").write_text(status)
    (tmp_path / "state").mkdir(exist_ok=True)
    env = {
        **os.environ,
        "FAKE": str(tmp_path),
        "DOCKER": str(docker),
        "STATE": str(tmp_path / "state"),
        "APP_DIR": str(tmp_path),
        "HEALTH_TRIES": "2",
        "HEALTH_SLEEP": "0",
    }
    out = subprocess.run(["bash", str(SCRIPT), "update"], env=env, capture_output=True, text=True)
    return out, (tmp_path / ".running").read_text().strip()


def test_healthy_new_image_stays(tmp_path):
    out, running = run_update(tmp_path, "old", "new", {"old": "healthy", "new": "healthy"})
    assert out.returncode == 0, out.stderr
    assert running == "new"


def test_unhealthy_new_image_is_rolled_back_and_remembered(tmp_path):
    out, running = run_update(tmp_path, "old", "bad", {"old": "healthy", "bad": "unhealthy"})
    assert out.returncode == 1
    assert running == "old"
    assert "rolling back" in out.stderr
    assert "bad" in (tmp_path / "state" / "bad-images").read_text()
    # the next timer run does not try the same broken image again
    out2, running2 = run_update(tmp_path, "old", "bad", {"old": "healthy", "bad": "unhealthy"})
    assert out2.returncode == 0 and running2 == "old"
    assert "skipping" in out2.stderr


def test_unchanged_image_is_left_alone(tmp_path):
    out, running = run_update(tmp_path, "same", "same", {"same": "healthy"})
    assert out.returncode == 0 and running == "same"
