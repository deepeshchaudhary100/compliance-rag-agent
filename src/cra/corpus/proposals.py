"""New publishers: proposed to the owner by email, added only by the owner's click.

Discovery notes links from trusted documents to other sites. An official site (a
government or standards-body domain) referenced from at least MIN_REFS different pages
is proposed once, with signed Approve / Reject links. Approving adds it to
data/publishers-approved.yaml: discovery then fetches the referenced documents (only
those, on that domain). Rejected sites are never proposed again.
"""

import json
import re
from datetime import UTC, datetime
from pathlib import Path

import yaml
from itsdangerous import BadData, URLSafeTimedSerializer

MIN_REFS = 3
MAX_AGE = 30 * 86400  # proposal links work for 30 days
_SALT = "publisher-decision"
OFFICIAL_SUFFIXES = (
    ".gov",
    ".gov.in",
    ".nic.in",
    ".europa.eu",
    ".int",
    ".gov.uk",
    ".gc.ca",
    ".gov.au",
    ".gov.sg",
)
OFFICIAL_HOSTS = {
    "www.iso.org",
    "www.cisecurity.org",
    "cloudsecurityalliance.org",
    "owasp.org",
    "www.ietf.org",
    "www.rfc-editor.org",
    "www.cert-in.org.in",
    "www.rbi.org.in",
    "rbidocs.rbi.org.in",
    "www.sebi.gov.in",
    "www.pcisecuritystandards.org",
}


def is_official(host: str) -> bool:
    host = host.lower().rstrip(".")
    return host in OFFICIAL_HOSTS or any(host.endswith(s) for s in OFFICIAL_SUFFIXES)


def _load(path: Path) -> dict:
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return {}


def _save(path: Path, data: dict) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=1))
    tmp.replace(path)


def update_proposals(
    state_path: Path, outbound: dict[str, set[tuple[str, str]]], known_hosts: set[str]
) -> list[dict]:
    """Record references; return the sites to propose now (each only once, ever)."""
    state = _load(state_path)
    new = []
    for host, refs in outbound.items():
        if host in known_hosts or not is_official(host):
            continue
        row = state.setdefault(host, {"status": "seen", "pages": [], "links": []})
        for page, link in refs:
            if page not in row["pages"]:
                row["pages"].append(page)
            if link not in row["links"] and len(row["links"]) < 20:
                row["links"].append(link)
        if row["status"] == "seen" and len(row["pages"]) >= MIN_REFS:
            row["status"] = "proposed"
            row["proposed_at"] = datetime.now(UTC).isoformat(timespec="seconds")
            new.append({"host": host, **row})
    _save(state_path, state)
    return new


def make_decision_token(secret: str, host: str, action: str) -> str:
    return URLSafeTimedSerializer(secret, salt=_SALT).dumps({"h": host, "a": action})


def read_decision_token(secret: str, token: str) -> tuple[str, str] | None:
    try:
        data = URLSafeTimedSerializer(secret, salt=_SALT).loads(token, max_age=MAX_AGE)
    except BadData:
        return None
    if data.get("a") not in ("approve", "reject") or not isinstance(data.get("h"), str):
        return None
    return data["h"], data["a"]


def decide(state_path: Path, approved_path: Path, host: str, action: str) -> str:
    state = _load(state_path)
    row = state.get(host)
    if row is None or row.get("status") != "proposed":
        return "already decided" if row else "unknown site"
    row["status"] = "approved" if action == "approve" else "rejected"
    row["decided_at"] = datetime.now(UTC).isoformat(timespec="seconds")
    if action == "approve":
        approved_path = Path(approved_path)
        data = {"publishers": []}
        if approved_path.exists():
            data = yaml.safe_load(approved_path.read_text()) or {"publishers": []}
        pid = re.sub(r"[^a-z0-9]+", "-", host.lower().removeprefix("www."))[:30].strip("-")
        links = [u for u in row["links"] if u.startswith(f"https://{host}/")][:10]
        data["publishers"].append(
            {
                "id": pid,
                "name": f"{host} (approved by the owner)",
                "domains": [host],
                "licence": "open",
                "licence_note": f"Approved by the owner on {row['decided_at'][:10]}",
                # Only the documents trusted publishers link to, nothing else on the site.
                "crawl": {
                    "seeds": links,
                    "include_seeds": True,
                    "documents": "^https://" + re.escape(host) + "/.+",
                    "depth": 0,
                },
                "max_new_per_run": 2,
            }
        )
        tmp = approved_path.with_suffix(".tmp")
        tmp.write_text(yaml.safe_dump(data, sort_keys=False))
        tmp.replace(approved_path)
    _save(state_path, state)
    return row["status"]
