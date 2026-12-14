"""Weekly: find new and changed documents from the trusted publishers in publishers.yaml.

New open documents land in data/raw/ (+ data/raw/sources-auto.yaml) and are indexed by
the next hourly run; licensed documents are watched and a new version is emailed.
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
from cra.corpus.publishers import load_publishers  # noqa: E402

UA = "compliance-rag-agent/0.1 (+https://rag.vexibit.com; weekly document check)"


def main() -> int:
    settings = get_settings()
    publishers = load_publishers(Path("publishers.yaml"))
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
    report = Discoverer(settings.raw_dir, get).run(publishers, known, allow_new=allow_new)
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
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
