"""Keep the PDFs listed in sources.yaml current.

A file is downloaded once and then kept, so a document amended at the same URL (RBI
updates Master Directions in place) or moved behind a new link (named on its Master
Direction page) would never reach the index. Checked daily by discovery:

- each PDF is asked for again with its ETag / Last-Modified; a changed one (by SHA-256)
  replaces the stored file, and the hourly check then rebuilds the index;
- a source with `page` + `page_link` has that page read for the current link; a new link
  is downloaded and remembered.

Only PDFs: HTML pages change their markup daily and would rebuild the index for nothing.
A web page served in place of a PDF (bot protection, moved document) never replaces a
file. This updates data, not code: a new link is also emailed so sources.yaml follows.
"""

import hashlib
import re
import time
from collections.abc import Callable
from pathlib import Path

from cra.corpus.fetch import looks_like_pdf
from cra.corpus.models import Source, source_files

# get(url, request_headers) -> (status, response_headers, body)
Get = Callable[[str, dict], tuple[int, dict, bytes]]
SPACING_S = 1.0


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _header(headers: dict, name: str) -> str | None:
    for k, v in headers.items():
        if k.lower() == name.lower():
            return v
    return None


def _current_link(source: Source, get: Get) -> tuple[str | None, str]:
    status, _, body = get(source.page, {})
    if status != 200:
        return None, f"page answered {status}"
    m = re.search(source.page_link, body.decode("utf-8", "replace"))
    return (m.group(0), "") if m else (None, "no document link found on the page")


def refresh_sources(
    sources: list[Source],
    raw_dir: Path,
    get: Get,
    state: dict,
    sleep: Callable[[float], None] = time.sleep,
) -> list[dict]:
    """Refresh the auto-fetched PDFs. state (kept between runs) is updated in place."""
    files_state = state.setdefault("files", {})
    links = state.setdefault("links", {})
    rows: list[dict] = []
    first = True

    def pause():
        nonlocal first
        if not first:
            sleep(SPACING_S)
        first = False

    for source in sources:
        if source.fetch != "auto":
            continue
        pairs = [(d, u) for d, u in source_files(raw_dir, source) if d.suffix == ".pdf"]
        if not pairs:
            continue
        new_link = False
        if source.page and source.page_link:
            pause()
            link, why = _current_link(source, get)
            known = links.get(source.id, source.url)
            if link and link != known:
                new_link = True
            if link:
                pairs[0] = (
                    (pairs[0][0], link) if pairs[0][0].name == f"{source.id}.pdf" else pairs[0]
                )
            elif why:
                rows.append(
                    {
                        "source": source.id,
                        "file": "",
                        "url": source.page,
                        "status": "error",
                        "detail": why,
                        "new_link": False,
                    }
                )
        for i, (dest, url) in enumerate(pairs):
            pause()
            row = {
                "source": source.id,
                "file": dest.name,
                "url": url,
                "new_link": new_link and i == 0,
            }
            known = files_state.get(url, {})
            headers = {}
            if dest.exists() and known.get("etag"):
                headers["If-None-Match"] = known["etag"]
            if dest.exists() and known.get("last_modified"):
                headers["If-Modified-Since"] = known["last_modified"]
            status, resp_headers, body = get(url, headers)
            if status == 304:
                row |= {"status": "unchanged", "detail": "not modified"}
            elif status != 200:
                row |= {"status": "error", "detail": f"answered {status}"}
            elif not looks_like_pdf(body):
                row |= {"status": "blocked", "detail": "a web page came back, not the PDF"}
            else:
                sha = _sha(body)
                old = _sha(dest.read_bytes()) if dest.exists() else None
                if sha != old:
                    tmp = dest.with_suffix(".part")
                    tmp.write_bytes(body)
                    tmp.replace(dest)
                    row |= {"status": "updated", "detail": f"{len(body) // 1024} KB"}
                else:
                    row |= {"status": "unchanged", "detail": "same content"}
                files_state[url] = {
                    "sha256": sha,
                    "etag": _header(resp_headers, "ETag"),
                    "last_modified": _header(resp_headers, "Last-Modified"),
                }
                if i == 0 and source.page and source.page_link:
                    links[source.id] = url
            rows.append(row)
    return rows


FAILED = ("error", "blocked")


def new_failures(rows: list[dict], state: dict) -> tuple[list[dict], list[dict]]:
    """Rows that started failing since the last run, and ones that recovered.

    A blocked or erroring source is alerted once, not every day: state["failing"] keeps
    what failed last time. Nothing here retries differently or works around a block (bot
    protection is the site's decision); the owner reads the alert and decides.
    """
    before = set(state.get("failing", []))
    now: set[str] = set()
    started = []
    for r in rows:
        key = f"{r['source']}|{r.get('file') or r.get('url', '')}"
        if r.get("status") in FAILED:
            now.add(key)
            if key not in before:
                started.append(r)
    checked = {f"{r['source']}|{r.get('file') or r.get('url', '')}" for r in rows}
    recovered_keys = (before - now) & checked
    recovered = [
        r for r in rows if f"{r['source']}|{r.get('file') or r.get('url', '')}" in recovered_keys
    ]
    # A source not checked this run (removed, or its file missing) keeps its old mark.
    state["failing"] = sorted(now | (before - checked))
    return started, recovered
