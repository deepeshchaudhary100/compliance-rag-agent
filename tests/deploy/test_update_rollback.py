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

# The registry: .digest is the digest of what :latest points to (none: registry unreachable).
FAKE_CURL = r"""#!/usr/bin/env bash
echo "curl $*" >> "$FAKE/.calls"
case "$*" in
  *"ghcr.io/token"*) echo '{"token":"anon"}' ;;
  *"/manifests/latest"*)
    [[ -f "$FAKE/.digest" ]] || exit 22
    printf 'HTTP/2 200\r\ndocker-content-digest: %s\r\n\r\n' "$(cat "$FAKE/.digest")" ;;
  *) exit 22 ;;
esac
"""


def run_update(tmp_path, current, remote, health, digest=None):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    docker = bin_dir / "docker"
    docker.write_text(FAKE_DOCKER)
    docker.chmod(0o755)
    curl = bin_dir / "curl"
    curl.write_text(FAKE_CURL)
    curl.chmod(0o755)
    if digest is not None:
        (tmp_path / ".digest").write_text(digest)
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
        "CURL": str(curl),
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


def test_bad_image_is_not_downloaded_again_every_five_minutes(tmp_path):
    out, running = run_update(
        tmp_path, "old", "bad", {"old": "healthy", "bad": "unhealthy"}, digest="sha256:bad1"
    )
    assert out.returncode == 1 and running == "old"
    assert "sha256:bad1" in (tmp_path / "state" / "bad-digests").read_text()
    (tmp_path / ".calls").unlink()
    out2, running2 = run_update(
        tmp_path, "old", "bad", {"old": "healthy", "bad": "unhealthy"}, digest="sha256:bad1"
    )
    assert out2.returncode == 0 and running2 == "old"
    assert "not downloaded again" in out2.stderr
    assert "pull --quiet" not in (tmp_path / ".calls").read_text()
    # A fixed build has a new digest: it is pulled and deployed.
    out3, running3 = run_update(
        tmp_path, "old", "fixed", {"old": "healthy", "fixed": "healthy"}, digest="sha256:fix2"
    )
    assert out3.returncode == 0 and running3 == "fixed"


def test_registry_unreachable_still_updates(tmp_path):
    out, running = run_update(tmp_path, "old", "new", {"old": "healthy", "new": "healthy"})
    assert out.returncode == 0, out.stderr
    assert running == "new"
