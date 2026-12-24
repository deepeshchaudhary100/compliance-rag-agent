#!/usr/bin/env python3
"""Write data/ops/health.json: what the VM looks like right now, for /admin/usage.

Run by `cra-ops health` (cra-health.timer, every 5 minutes) as root on the host, so the
app can show systemd jobs, disk, memory, the container, TLS, the A1 retry, backups and
recent errors without anyone opening an SSH session. Standard library only, one short
process: the VM has 1 GB of RAM. The error scan (journal + container logs, last 24 h)
is the only heavy part and is refreshed at most every ERRORS_EVERY_MIN minutes.

  cra-health-snapshot            write $APP_DIR/data/ops/health.json
  cra-health-snapshot --stdout   print it instead

Every part is best effort: a command that is missing or fails leaves that part with an
"error" note, never the whole file missing.

Runs on the host's own python3, which can be as old as 3.9 (Oracle Linux 9): no
datetime.UTC, match statements or other 3.10+ features.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

_UTC = timezone.utc  # not datetime.UTC: that is Python 3.11+ (ruff UP017 would suggest it)
APP_DIR = Path(os.environ.get("APP_DIR", "/opt/cra"))
DATA = APP_DIR / "data"
STATE = Path(os.environ.get("STATE", "/var/lib/cra-ops"))
A1_STATE = Path(os.environ.get("A1_STATE", "/var/lib/cra-a1"))
SYSTEMCTL = os.environ.get("SYSTEMCTL", "systemctl")
JOURNALCTL = os.environ.get("JOURNALCTL", "journalctl")
DOCKER = os.environ.get("DOCKER", "docker")
TLS_ADDR = os.environ.get("TLS_ADDR", "127.0.0.1")
ERRORS_EVERY_MIN = int(os.environ.get("ERRORS_EVERY_MIN", "30"))
OUT = DATA / "ops" / "health.json"

# Jobs shown on the page: every cra-* service a timer or path unit starts.
UNITS = (
    "cra-eval",
    "cra-discover",
    "cra-selftest",
    "cra-update",
    "cra-backup",
    "cra-cert",
    "cra-health",
    "cra-a1-retry",
    "cra-boot",
)
WINDOW_H = 24
MAX_LINES = 20000
# A line worth showing: an error or warning level, a failed fetch, a failed unit, or an
# HTTP status that means the user saw an error (413 too large, 429 limited, 5xx).
NOTEWORTHY = re.compile(
    r"\b(error|errors|failed|failure|traceback|exception|warning|denied|not healthy|"
    r"rolling back|could not|unavailable|timed? ?out)\b|\[fail\]|\"(?:GET|POST)[^\"]*\" "
    r"(?:413|429|5\d\d)\b",
    re.I,
)
# Lines that name a failure without being one (systemd's own bookkeeping).
ROUTINE = re.compile(r"Deactivated successfully|Consumed .* CPU time|^Finished |^Started ", re.I)
LAST_LINES = 15  # journal lines kept for a failed job: enough to see why, small enough
_SPAN_UNITS = {"us": 1e-6, "ms": 1e-3, "s": 1, "min": 60, "h": 3600, "d": 86400, "w": 604800}


def now() -> datetime:
    return datetime.now(_UTC)


def iso(ts: float | None) -> str | None:
    return None if ts is None else datetime.fromtimestamp(ts, _UTC).isoformat(timespec="seconds")


def run(cmd: list[str], timeout: int = 20) -> str:
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    if out.returncode != 0 and not out.stdout:
        raise RuntimeError((out.stderr or f"exit {out.returncode}").strip()[:200])
    return out.stdout


def systemd_time(value: str) -> str | None:
    """'Wed 2026-12-23 23:54:26 UTC' (systemctl show --timestamp=utc) -> ISO, else None."""
    value = (value or "").strip()
    if not value or value in {"n/a", "0"}:
        return None
    for fmt in ("%a %Y-%m-%d %H:%M:%S %Z", "%Y-%m-%d %H:%M:%S %Z"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=_UTC).isoformat(timespec="seconds")
        except ValueError:
            continue
    return value


def timespan_s(value: str) -> float | None:
    """'1h 2min 3.5s' (a systemd timespan) -> seconds, else None."""
    total, found = 0.0, False
    for num, unit in re.findall(r"([\d.]+)\s*(us|ms|min|s|h|d|w)\b", value or ""):
        total += float(num) * _SPAN_UNITS[unit]
        found = True
    return total if found else None


def monotonic_to_iso(value: str) -> str | None:
    """A monotonic timer's next elapse (time since boot) -> wall clock ISO."""
    since_boot = timespan_s(value)
    if not since_boot:
        return None
    return iso(time.time() + since_boot - time.monotonic())


def show(unit: str, props: list[str]) -> dict[str, str]:
    args = [SYSTEMCTL, "show", unit, "--timestamp=utc"] + [f"-p{p}" for p in props]
    out = run(args)
    return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)


def jobs() -> list[dict]:
    rows = []
    for name in UNITS:
        try:
            svc = show(
                f"{name}.service",
                [
                    "LoadState",
                    "ActiveState",
                    "Result",
                    "ExecMainStatus",
                    "ExecMainExitTimestamp",
                    "InvocationID",
                ],
            )
        except Exception as e:  # noqa: BLE001
            rows.append({"unit": name, "error": str(e)[:200]})
            continue
        if svc.get("LoadState") == "not-found":
            continue  # not installed on this VM (cra-a1-retry once an A1 exists)
        row = {
            "unit": name,
            "active": svc.get("ActiveState"),
            "result": svc.get("Result"),
            "exit_status": svc.get("ExecMainStatus"),
            "last_run": systemd_time(svc.get("ExecMainExitTimestamp", "")),
            "next_run": None,
        }
        try:
            timer = show(
                f"{name}.timer",
                [
                    "LoadState",
                    "LastTriggerUSec",
                    "NextElapseUSecRealtime",
                    "NextElapseUSecMonotonic",
                ],
            )
            if timer.get("LoadState") == "loaded":
                # Calendar timers (OnCalendar=) have a wall-clock next run; interval timers
                # (OnUnitActiveSec=, every 5 min) only a time since boot.
                row["next_run"] = systemd_time(
                    timer.get("NextElapseUSecRealtime", "")
                ) or monotonic_to_iso(timer.get("NextElapseUSecMonotonic", ""))
                row["last_run"] = row["last_run"] or systemd_time(timer.get("LastTriggerUSec", ""))
        except Exception:  # noqa: BLE001 - a path unit or no timer: no next run
            pass
        if row["result"] not in (None, "success"):
            row["last_lines"] = last_lines(name, svc.get("InvocationID", ""))
        rows.append(row)
    return rows


def last_lines(name: str, invocation: str) -> list[str]:
    """The failed run's own last journal lines, so the page shows why without SSH. By
    invocation id when systemd kept one, else the unit's last lines (its last run)."""
    matches = [f"_SYSTEMD_INVOCATION_ID={invocation}"] if invocation else []
    matches.append(f"--unit={name}.service")
    note = ""
    for match in matches:
        try:
            out = run(
                [JOURNALCTL, match, "-o", "cat", "--no-pager", "-n", str(LAST_LINES)], timeout=20
            )
        except Exception as e:  # noqa: BLE001
            note = f"(journal: {str(e)[:150]})"
            continue
        lines = [x[:300] for x in out.splitlines() if x.strip() and not x.startswith("-- ")]
        if lines:
            return lines[-LAST_LINES:]
    return [note] if note else []


def disks() -> list[dict]:
    rows = []
    for label, path in (("/", Path("/")), ("data", DATA)):
        try:
            u = shutil.disk_usage(path)
        except OSError as e:
            rows.append({"mount": label, "error": str(e)[:200]})
            continue
        rows.append(
            {
                "mount": label,
                "path": str(path),
                "used_pct": round(100 * (u.total - u.free) / u.total, 1) if u.total else None,
                "size_gb": round(u.total / 2**30, 1),
                "free_gb": round(u.free / 2**30, 1),
            }
        )
    return rows


def memory() -> dict:
    try:
        info = {
            k: int(v.split()[0])
            for k, v in (
                line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines()
            )
        }
    except (OSError, ValueError) as e:
        return {"error": str(e)[:200]}
    ram, avail = info.get("MemTotal", 0), info.get("MemAvailable", 0)
    swap, swap_free = info.get("SwapTotal", 0), info.get("SwapFree", 0)
    try:
        load = os.getloadavg()[0]
    except OSError:
        load = None
    return {
        "ram_total_mb": ram // 1024,
        "ram_used_pct": round(100 * (ram - avail) / ram, 1) if ram else None,
        "swap_total_mb": swap // 1024,
        "swap_used_pct": round(100 * (swap - swap_free) / swap, 1) if swap else None,
        "load_1m": None if load is None else round(load, 2),
    }


def _json_file(path: Path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def container() -> dict:
    compose = [DOCKER, "compose", "-f", str(APP_DIR / "docker-compose.yml")]
    info: dict = {}
    try:
        cid = run(compose + ["ps", "-q", "app"]).strip().splitlines()
        if not cid:
            info["error"] = "the app container is not running"
        else:
            c = json.loads(run([DOCKER, "inspect", cid[0]]))[0]
            state = c.get("State", {})
            img = json.loads(run([DOCKER, "image", "inspect", c.get("Image", "")]))[0]
            digests = img.get("RepoDigests") or []
            info.update(
                {
                    "name": c.get("Name", "").lstrip("/"),
                    "image": c.get("Config", {}).get("Image"),
                    "image_id": (c.get("Image") or "")[:19],
                    "digest": digests[0].split("@", 1)[-1][:19] if digests else None,
                    "image_created": (img.get("Created") or "")[:19] or None,
                    "status": state.get("Status"),
                    "health": (state.get("Health") or {}).get("Status"),
                    "started_at": (state.get("StartedAt") or "")[:19] or None,
                    "restarts": c.get("RestartCount"),
                }
            )
    except Exception as e:  # noqa: BLE001
        info["error"] = str(e)[:200]
    try:
        info["bad_images"] = sum(
            1 for line in (STATE / "bad-images").read_text().splitlines() if line.strip()
        )
    except OSError:
        info["bad_images"] = 0
    info["last_rollback"] = _json_file(STATE / "last-rollback.json")
    return info


def domain() -> str:
    try:
        for line in (APP_DIR / ".env").read_text().splitlines():
            if line.startswith("DOMAIN="):
                return line.split("=", 1)[1].strip().strip("'\"")
    except OSError:
        pass
    return ""


def tls() -> dict:
    name = domain()
    if not name:
        return {"error": "no DOMAIN in .env"}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((TLS_ADDR, 443), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=name) as s:
                cert = s.getpeercert()
        end = ssl.cert_time_to_seconds(cert["notAfter"])
        issuer = dict(x[0] for x in cert.get("issuer", ()))
        return {
            "domain": name,
            "not_after": iso(end),
            "days_left": int((end - time.time()) // 86400),
            "issuer": issuer.get("organizationName") or issuer.get("commonName"),
        }
    except Exception as e:  # noqa: BLE001 - an expired or wrong certificate lands here
        return {"domain": name, "error": str(e)[:200]}


def a1_retry() -> dict | None:
    if not A1_STATE.exists():
        return None

    def read(n: str) -> str | None:
        try:
            return (A1_STATE / n).read_text().strip() or None
        except OSError:
            return None

    attempts = read("attempt")
    return {
        "attempts": int(attempts) if attempts and attempts.isdigit() else 0,
        "last": read("last"),
        "done": read("done"),
    }


def backup() -> dict | None:
    return _json_file(STATE / "last-backup.json")


_NORMALIZE = [
    (re.compile(r"\b[0-9a-f]{12,}\b"), "<id>"),
    (re.compile(r"\d+(?:\.\d+)*"), "<n>"),
    (re.compile(r"\s+"), " "),
]


def _key(message: str) -> str:
    for rx, sub in _NORMALIZE:
        message = rx.sub(sub, message)
    return message.strip()[:160]


def _app_line(line: str) -> tuple[str, str | None] | None:
    """(message, timestamp) for a noteworthy app log line, else None."""
    line = line.strip()
    if not line:
        return None
    if line.startswith("{"):
        try:
            rec = json.loads(line)
        except ValueError:
            rec = None
        if isinstance(rec, dict):
            level = str(rec.get("level", "")).lower()
            msg = " ".join(
                str(rec[k]) for k in ("event", "error", "reason", "status") if rec.get(k)
            )
            if level in {"warning", "error", "critical"} or NOTEWORTHY.search(msg):
                return f"{level or 'log'}: {msg}", rec.get("timestamp")
            return None
    return (line, None) if NOTEWORTHY.search(line) else None


def errors(previous: dict | None) -> dict:
    prev = (previous or {}).get("errors") or {}
    try:
        age = time.time() - datetime.fromisoformat(prev["refreshed_at"]).timestamp()
        if age < ERRORS_EVERY_MIN * 60:
            return prev
    except (KeyError, TypeError, ValueError):
        pass
    found: dict[tuple[str, str], dict] = {}
    notes = []

    def add(source: str, message: str, seen: str | None) -> None:
        k = (source, _key(message))
        row = found.setdefault(
            k, {"source": source, "message": message.strip()[:240], "count": 0, "last_seen": None}
        )
        row["count"] += 1
        if seen and (row["last_seen"] is None or seen > row["last_seen"]):
            row["last_seen"] = seen
            row["message"] = message.strip()[:240]

    try:
        out = run(
            [JOURNALCTL, "-u", "cra-*", "--since", f"-{WINDOW_H}h", "-o", "json"]
            + ["--no-pager", "-n", str(MAX_LINES)],
            timeout=60,
        )
        for line in out.splitlines():
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            msg = rec.get("MESSAGE")
            if not isinstance(msg, str):
                continue
            prio = int(rec.get("PRIORITY", 6))
            if ROUTINE.search(msg):
                continue
            if prio <= 4 or NOTEWORTHY.search(msg):
                unit = rec.get("_SYSTEMD_UNIT") or rec.get("UNIT") or "systemd"
                seen = iso(int(rec.get("__REALTIME_TIMESTAMP", 0)) / 1e6) or None
                add(unit.removesuffix(".service"), msg, seen)
    except Exception as e:  # noqa: BLE001
        notes.append(f"journal: {str(e)[:150]}")
    try:
        compose = [DOCKER, "compose", "-f", str(APP_DIR / "docker-compose.yml")]
        cid = run(compose + ["ps", "-q", "app"]).strip().splitlines()
        if cid:
            proc = subprocess.run(
                [DOCKER, "logs", "--since", f"{WINDOW_H}h", "--tail", str(MAX_LINES), cid[0]],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            for line in (proc.stdout + proc.stderr).splitlines():
                hit = _app_line(line)
                if hit:
                    add("app", hit[0], hit[1])
    except Exception as e:  # noqa: BLE001
        notes.append(f"app logs: {str(e)[:150]}")
    items = sorted(found.values(), key=lambda r: (r["last_seen"] or "", r["count"]), reverse=True)
    return {
        "since_hours": WINDOW_H,
        "refreshed_at": now().isoformat(timespec="seconds"),
        "total": sum(r["count"] for r in items),
        "items": items[:25],
        "notes": notes,
    }


def snapshot(previous: dict | None = None) -> dict:
    return {
        "generated_at": now().isoformat(timespec="seconds"),
        "host": socket.gethostname(),
        "jobs": jobs(),
        "disk": disks(),
        "memory": memory(),
        "container": container(),
        "tls": tls(),
        "a1_retry": a1_retry(),
        "backup": backup(),
        "errors": errors(previous),
    }


def main(argv: list[str]) -> int:
    snap = snapshot(_json_file(OUT))
    text = json.dumps(snap, indent=1, default=str)
    if "--stdout" in argv:
        print(text)
        return 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    tmp = OUT.with_suffix(".tmp")
    tmp.write_text(text + "\n")
    tmp.chmod(0o644)
    try:  # the app runs as the owner of data/: keep its files its own
        st = DATA.stat()
        os.chown(tmp, st.st_uid, st.st_gid)
        os.chown(OUT.parent, st.st_uid, st.st_gid)
    except OSError:
        pass
    tmp.replace(OUT)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
