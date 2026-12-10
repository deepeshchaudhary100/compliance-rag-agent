"""Download the public sources listed in sources.yaml into data/raw/."""

import sys
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cra.config import get_settings  # noqa: E402
from cra.corpus.models import Source, load_sources  # noqa: E402

UA = {"User-Agent": "compliance-rag-agent/0.1 (portfolio project; contact via GitHub)"}


def target_path(raw: Path, source: Source, index: int = 0) -> Path:
    suffix = ".pdf" if source.url.lower().endswith(".pdf") else ".html"
    return raw / (f"{source.id}{suffix}" if index == 0 else f"{source.id}-{index}{suffix}")


def main() -> int:
    raw = get_settings().raw_dir
    raw.mkdir(parents=True, exist_ok=True)
    for source in load_sources(Path("sources.yaml")):
        if source.fetch == "manual":
            dest = raw / f"{source.id}.pdf"
            state = "found" if dest.exists() else "MISSING"
            print(f"[manual] {source.id}: {state}. Download from {source.url} -> {dest}")
            continue
        for i, url in enumerate([source.url, *source.extra_urls]):
            dest = target_path(raw, source, i)
            if dest.exists():
                print(f"[skip] {dest.name} already present")
                continue
            resp = httpx.get(url, headers=UA, follow_redirects=True, timeout=60)
            resp.raise_for_status()
            dest.write_bytes(resp.content)
            print(f"[ok] {dest.name} ({len(resp.content) // 1024} KB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
