"""Download public sources, refusing pages that are not what they claim to be."""

from collections.abc import Callable
from pathlib import Path

from cra.corpus.models import Source, source_files


def looks_like_pdf(content: bytes) -> bool:
    return content.lstrip()[:5] == b"%PDF-"


def fetch_source(source: Source, raw_dir: Path, get: Callable[[str], bytes]) -> list[str]:
    """Fetch one source's files into raw_dir. Returns human-readable status lines."""
    messages = []
    for dest, url in source_files(raw_dir, source):
        if dest.exists():
            if dest.suffix == ".pdf" and not looks_like_pdf(dest.read_bytes()[:1024]):
                # An earlier fetch saved a web page (bot check, moved document): refetch.
                dest.unlink()
                messages.append(f"[refetch] {dest.name} was a web page, not a PDF")
            else:
                messages.append(f"[skip] {dest.name} already present")
                continue
        if source.fetch == "manual":
            messages.append(f"[manual] {source.id}: download from {url} and save as {dest}")
            continue
        content = get(url)
        if dest.suffix == ".pdf" and not looks_like_pdf(content):
            messages.append(
                f"[fail] {dest.name}: the server returned a web page, not a PDF (often a "
                f"bot-protection page). Download {url} in a browser and save it as {dest}"
            )
            continue
        dest.write_bytes(content)
        messages.append(f"[ok] {dest.name} ({len(content) // 1024} KB)")
    return messages
