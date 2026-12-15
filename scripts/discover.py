"""Daily: find new and changed documents from the trusted publishers in publishers.yaml.

New open documents land in data/raw/ (+ data/raw/sources-auto.yaml) and are indexed by
the next hourly run; licensed documents are watched and a new version is emailed.
Then re-checks the PDFs of sources.yaml (amended in place or behind a new link).
Writes data/discovery/report.json (kept for the weekly learning report).
"""

import json
import sys
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cra.access.mailer import build_mailer  # noqa: E402
from cra.config import get_settings  # noqa: E402
from cra.corpus.discover import Discoverer  # noqa: E402
from cra.corpus.models import load_sources  # noqa: E402
from cra.corpus.proposals import make_decision_token, update_proposals  # noqa: E402
from cra.corpus.publishers import load_publishers  # noqa: E402
from cra.corpus.refresh import new_failures, refresh_sources  # noqa: E402

UA = "compliance-rag-agent/0.1 (+https://rag.vexibit.com; weekly document check)"


def main() -> int:
    settings = get_settings()
    publishers = load_publishers(
        Path("publishers.yaml"), extra=settings.data_dir / "publishers-approved.yaml"
    )
    hosts = {d for p in publishers for d in p.domains}
    client = httpx.Client(headers={"User-Agent": UA}, follow_redirects=True, timeout=60)

    def get(url: str):
        try:
            resp = client.get(url)
        except httpx.HTTPError:
            return 0, {}, b""
        if resp.url.host not in hosts:  # a redirect off the allow-list is not followed
            return 0, {}, b""
        return resp.status_code, dict(resp.headers), resp.content

    known = []
    for s in load_sources(Path("sources.yaml")):
        known += [s.url, *s.extra_urls]
    # The 1 GB VM keeps BM25 and the chunk list in memory: past the limit, no new
    # documents (changed ones still update).
    chunks_file = settings.index_dir / "chunks.jsonl"
    indexed = sum(1 for _ in chunks_file.open()) if chunks_file.exists() else 0
    allow_new = indexed < settings.max_index_chunks
    discoverer = Discoverer(settings.raw_dir, get)
    report = discoverer.run(publishers, known, allow_new=allow_new)
    report["indexed_chunks"], report["max_index_chunks"] = indexed, settings.max_index_chunks
    out = settings.data_dir / "discovery"
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(report, indent=2))
    history = out / "history.jsonl"
    with history.open("a") as f:
        f.write(json.dumps(report) + "\n")
    print(json.dumps(report, indent=2))

    news = [
        f"- {p.name}: version {report['publishers'][p.id]['latest_version']} is out. "
        f"{p.licence_note}. Download it and upload it on /admin/usage to index it."
        for p in publishers
        if report["publishers"].get(p.id, {}).get("new_version")
    ]
    to = settings.report_email or settings.owner_email
    if news and to:
        build_mailer(settings).send(
            to, "rag.vexibit.com: new version of a licensed standard", "\n".join(news)
        )

    # Indexed PDFs amended in place, or moved behind a new link on their page.
    report["sources_refresh"] = refresh(settings, out, to)
    (out / "report.json").write_text(json.dumps(report, indent=2))

    # Official sites that trusted documents keep linking to: proposed once, by email.
    proposals = update_proposals(out / "proposals.json", discoverer.outbound, known_hosts=hosts)
    report["proposed_publishers"] = [p["host"] for p in proposals]
    (out / "report.json").write_text(json.dumps(report, indent=2))
    base = (settings.public_url or "").rstrip("/")
    secret = settings.session_secret
    if proposals and to and base and secret:
        lines = []
        for p in proposals:
            ok = make_decision_token(secret, p["host"], "approve")
            no = make_decision_token(secret, p["host"], "reject")
            lines.append(
                f"{p['host']} is linked from {len(p['pages'])} pages of trusted publishers, "
                f"e.g. {p['links'][0]}\n"
                f"Approve: {base}/admin/publisher?token={ok}\n"
                f"Reject:  {base}/admin/publisher?token={no}\n"
            )
        build_mailer(settings).send(
            to,
            "rag.vexibit.com: new trusted source proposed",
            "Discovery found official sites that trusted documents often cite. Approve one "
            "only if its terms allow indexing its public documents; then the linked "
            "documents (only those) are indexed automatically. Links expire in 30 days.\n\n"
            + "\n".join(lines),
        )
    return 0


def refresh(settings, out: Path, to: str | None) -> list[dict]:
    sources = load_sources(Path("sources.yaml"))
    hosts = set()
    for s in sources:
        for u in [s.url, *s.extra_urls, s.page]:
            if u:
                hosts.add(httpx.URL(u).host)
    client = httpx.Client(headers={"User-Agent": UA}, follow_redirects=True, timeout=120)

    def get(url: str, headers: dict):
        try:
            resp = client.get(url, headers=headers)
        except httpx.HTTPError as exc:
            return 0, {}, str(exc).encode()
        if resp.url.host not in hosts:  # never follow a redirect to another site
            return 0, {}, b""
        return resp.status_code, dict(resp.headers), resp.content

    state_file = out / "refresh-state.json"
    try:
        state = json.loads(state_file.read_text())
    except (OSError, ValueError):
        state = {}
    rows = refresh_sources(sources, settings.raw_dir, get, state)
    started, recovered = new_failures(rows, state)
    state_file.write_text(json.dumps(state, indent=2))
    lines = refresh_email_lines(rows, started, recovered)
    if lines and to:
        if any(r["status"] == "updated" for r in rows):
            subject = "rag.vexibit.com: an indexed document was amended"
        elif started:
            subject = "rag.vexibit.com: an indexed document could not be checked"
        else:
            subject = "rag.vexibit.com: document checks are working again"
        build_mailer(settings).send(to, subject, "\n".join(lines))
    return rows


def refresh_email_lines(rows: list[dict], started: list[dict], recovered: list[dict]) -> list[str]:
    """The refresh email: amended files, and checks that started failing (sent once)."""
    lines = []
    for r in rows:
        if r["status"] != "updated":
            continue
        line = f"- {r['source']}: {r['file']} was amended ({r['detail']}); re-indexed next hour."
        if r["new_link"]:
            line += (
                f"\n  New link on its page: {r['url']}\n  Update `url:` for "
                f"{r['source']} in sources.yaml so a fresh install fetches it."
            )
        lines.append(line)
    if started:
        lines.append(
            "Could not check (the stored copy stays in the index; not retried any other way):"
        )
        for r in started:
            what = r.get("file") or "its Master Direction page"
            lines.append(f"- {r['source']} {what}: {r['status']} - {r['detail']} ({r['url']})")
        lines.append(
            "You get this once; the daily runs keep trying and the weekly report lists it."
        )
    if recovered:
        lines.append("Checking again: " + ", ".join(sorted({r["source"] for r in recovered})))
    return lines


if __name__ == "__main__":
    raise SystemExit(main())
