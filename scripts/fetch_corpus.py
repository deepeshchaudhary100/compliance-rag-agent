"""Download the public sources listed in sources.yaml into data/raw/."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cra.config import get_settings  # noqa: E402
from cra.corpus.fetch import fetch_source  # noqa: E402
from cra.corpus.http import FetchRefused, GuardedGet  # noqa: E402
from cra.corpus.models import load_sources  # noqa: E402

UA = "compliance-rag-agent/0.1 (portfolio project; contact via GitHub)"


def main() -> int:
    raw = get_settings().raw_dir
    raw.mkdir(parents=True, exist_ok=True)
    sources = load_sources(Path("sources.yaml"))
    # Redirects may lead to another public host (a CDN), never to a private address.
    guarded = GuardedGet(None, UA, timeout=60)

    def get(url: str) -> bytes:
        status, _, body = guarded.fetch(url)
        if status != 200:
            raise FetchRefused(f"{url} answered {status}")
        return body

    failed = False
    report = {}
    for source in sources:
        try:
            lines = fetch_source(source, raw, get)
        except Exception as exc:  # one unreachable source never stops the others
            lines = [f"[fail] {source.id}: {type(exc).__name__}: {str(exc)[:200]}"]
        for line in lines:
            print(line)
            failed |= line.startswith("[fail]")
        fails = [line for line in lines if line.startswith("[fail]")]
        if fails:
            report[source.id] = fails
    # Read by /admin/usage, so the owner sees why a file is missing without the logs.
    # Hidden: not part of the reindex stamp.
    (raw / ".fetch-report.json").write_text(json.dumps(report, indent=2))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
