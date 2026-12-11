"""Download the public sources listed in sources.yaml into data/raw/."""

import sys
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cra.config import get_settings  # noqa: E402
from cra.corpus.fetch import fetch_source  # noqa: E402
from cra.corpus.models import load_sources  # noqa: E402

UA = {"User-Agent": "compliance-rag-agent/0.1 (portfolio project; contact via GitHub)"}


def _get(url: str) -> bytes:
    resp = httpx.get(url, headers=UA, follow_redirects=True, timeout=60)
    resp.raise_for_status()
    return resp.content


def main() -> int:
    raw = get_settings().raw_dir
    raw.mkdir(parents=True, exist_ok=True)
    failed = False
    for source in load_sources(Path("sources.yaml")):
        for line in fetch_source(source, raw, _get):
            print(line)
            failed |= line.startswith("[fail]")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
