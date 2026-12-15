"""Find new and changed documents on trusted publishers' sites (weekly).

Only https URLs on a publisher's own domains are fetched, robots.txt is respected, and
requests are spaced out. Open documents are downloaded into data/raw/ and listed in
data/raw/sources-auto.yaml, so the next hourly run indexes them (the raw files are part
of the reindex stamp). Licensed documents are only watched: a new version is reported,
never downloaded. Every publisher's result (and any error) goes into the report.
"""

import hashlib
import json
import re
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urljoin, urlparse
from urllib.robotparser import RobotFileParser

import yaml
from bs4 import BeautifulSoup

from cra.corpus.fetch import looks_like_pdf
from cra.corpus.publishers import Publisher

AUTO_SOURCES = "sources-auto.yaml"
STATE = ".discovery-state.json"  # hidden: not part of the reindex stamp
MAX_BYTES = 40 * 1024 * 1024
MAX_PAGES = 60  # pages opened per publisher per run
# A publisher that moved its documents to a new host (same paths): a document found on the
# new host is the one already indexed from the old host, updated in place, not a new one.
HOST_MOVES = {"docs.cloud.google.com": "cloud.google.com"}


def moved_from(url: str) -> str | None:
    u = urlparse(url)
    old = HOST_MOVES.get(u.netloc)
    return u._replace(netloc=old).geturl() if old else None


Get = Callable[[str], tuple[int, dict, bytes]]


def slug_for(publisher_id: str, url: str) -> str:
    stem = Path(urlparse(url).path).name or "index"
    stem = re.sub(r"\.(pdf|html?)$", "", stem, flags=re.I)
    if stem == "index" or len(stem) < 3:
        stem = urlparse(url).path.strip("/").replace("/", "-") or "index"
    slug = re.sub(r"[^a-z0-9]+", "-", stem.lower()).strip("-")[:60]
    return f"{publisher_id}-{slug}"


class Discoverer:
    def __init__(self, raw_dir: Path, get: Get, sleep: Callable[[float], None] = time.sleep):
        self.raw = Path(raw_dir)
        self.get = get
        self.sleep = sleep
        self._robots: dict[str, RobotFileParser] = {}
        # Links from trusted pages to other sites (never fetched): host -> (page, link).
        self.outbound: dict[str, set[tuple[str, str]]] = {}
        self.raw.mkdir(parents=True, exist_ok=True)
        try:
            self.state = json.loads((self.raw / STATE).read_text())
        except (OSError, ValueError):
            self.state = {}

    # --- fetching --------------------------------------------------------------

    def _allowed(self, url: str, pub: Publisher) -> bool:
        u = urlparse(url)
        if u.scheme != "https" or u.hostname not in pub.domains:
            return False
        host = u.hostname
        if host not in self._robots:
            rp = RobotFileParser()
            status, _, body = self.get(f"https://{host}/robots.txt")
            rp.parse(body.decode("utf-8", "replace").splitlines() if status == 200 else [])
            self._robots[host] = rp
        return self._robots[host].can_fetch("compliance-rag-agent", url)

    def _fetch(self, url: str, pub: Publisher) -> bytes | None:
        if not self._allowed(url, pub):
            return None
        self.sleep(1.0)  # be gentle with public sites
        status, _, body = self.get(url)
        if status != 200 or len(body) > MAX_BYTES:
            return None
        return body

    def _links(self, page_url: str, body: bytes) -> list[str]:
        soup = BeautifulSoup(body, "html.parser")
        out = []
        for a in soup.find_all("a", href=True):
            href = urljoin(page_url, a["href"]).split("#")[0]
            if href not in out:
                out.append(href)
        return out

    # --- per publisher ---------------------------------------------------------

    def _crawl(self, pub: Publisher) -> tuple[list[str], list[str]]:
        c = pub.crawl
        follow, docs_re = re.compile(c.follow), re.compile(c.documents)
        seen, docs, errors = set(), [], []
        frontier = []
        for u in c.seeds:
            if c.include_seeds and docs_re.search(u) and self._allowed_scheme_host(u, pub):
                docs.append(u)
            else:
                frontier.append((u, 0))
        pages = 0
        while frontier and pages < MAX_PAGES:
            url, depth = frontier.pop(0)
            if url in seen:
                continue
            seen.add(url)
            body = self._fetch(url, pub)
            pages += 1
            if body is None:
                if depth == 0:
                    errors.append(f"could not read {url}")
                continue
            for link in self._links(url, body):
                if not self._allowed_scheme_host(link, pub):
                    host = urlparse(link).hostname
                    if urlparse(link).scheme == "https" and host:
                        self.outbound.setdefault(host, set()).add((url, link))
                    continue
                if docs_re.search(link) and link not in docs:
                    docs.append(link)
                elif depth < c.depth and follow.search(link) and link not in seen:
                    frontier.append((link, depth + 1))
        return docs, errors

    @staticmethod
    def _allowed_scheme_host(url: str, pub: Publisher) -> bool:
        u = urlparse(url)
        return u.scheme == "https" and u.hostname in pub.domains

    def _watch(self, pub: Publisher, row: dict) -> None:
        body = self._fetch(pub.watch.url, pub)
        if body is None:
            row["errors"].append(f"could not read {pub.watch.url}")
            return
        found = re.findall(pub.watch.version, body.decode("utf-8", "replace"))
        if not found:
            row["errors"].append("no version found on the watched page")
            return
        latest = max(found, key=lambda v: [int(x) for x in re.findall(r"\d+", v)])
        key = f"watch:{pub.id}"
        row["latest_version"] = latest
        row["new_version"] = self.state.get(key) != latest
        self.state[key] = latest

    def run(self, publishers: list[Publisher], known: list[str], allow_new: bool = True) -> dict:
        """allow_new False: the index is at its size limit, only changed documents update."""
        auto_path = self.raw / AUTO_SOURCES
        try:
            auto = (yaml.safe_load(auto_path.read_text()) or {}).get("sources", [])
        except OSError:
            auto = []
        by_url = {s["url"]: s for s in auto}
        report = {"run": datetime.now(UTC).isoformat(timespec="seconds"), "publishers": {}}
        for pub in publishers:
            row = {
                "new": 0,
                "updated": 0,
                "skipped_cap": 0,
                "skipped_full": 0,
                "errors": [],
                "added": [],
            }
            report["publishers"][pub.id] = row
            try:
                if pub.watch is not None:
                    self._watch(pub, row)
                if pub.crawl is None or pub.licence != "open":
                    continue
                docs, errors = self._crawl(pub)
                row["errors"] += errors
                for url in docs:
                    old = moved_from(url)
                    if url in known or (old and old in known):
                        continue
                    if old and old in by_url and url not in by_url:
                        by_url[url] = {**by_url.pop(old), "url": url}
                    is_new = url not in by_url
                    if is_new and not allow_new:
                        row["skipped_full"] += 1
                        continue
                    if is_new and row["new"] >= pub.max_new_per_run:
                        row["skipped_cap"] += 1
                        continue
                    body = self._fetch(url, pub)
                    if body is None:
                        row["errors"].append(f"could not download {url}")
                        continue
                    pdf = urlparse(url).path.lower().endswith(".pdf")
                    if pdf and not looks_like_pdf(body):
                        row["errors"].append(f"{url}: not a PDF (a web page was returned)")
                        continue
                    sid = by_url[url]["id"] if url in by_url else slug_for(pub.id, url)
                    dest = self.raw / f"{sid}{'.pdf' if pdf else '.html'}"
                    digest = hashlib.sha256(body).hexdigest()
                    if not is_new and self.state.get(f"sha:{url}") == digest and dest.exists():
                        continue
                    tmp = dest.with_name(f".{dest.name}.tmp")
                    tmp.write_bytes(body)
                    tmp.replace(dest)
                    self.state[f"sha:{url}"] = digest
                    if is_new:
                        by_url[url] = {
                            "id": sid,
                            "name": f"{pub.name}: {Path(urlparse(url).path).name or url}",
                            "url": url,
                            "licence": pub.licence_note or pub.licence,
                            "fetch": "auto",
                            "id_pattern": "",
                        }
                        row["new"] += 1
                        row["added"].append(url)
                    else:
                        row["updated"] += 1
            except Exception as exc:  # one broken site never stops the others
                row["errors"].append(f"{type(exc).__name__}: {str(exc)[:200]}")
        tmp = auto_path.with_name(f".{auto_path.name}.tmp")
        tmp.write_text(yaml.safe_dump({"sources": list(by_url.values())}, sort_keys=False))
        tmp.replace(auto_path)
        (self.raw / STATE).write_text(json.dumps(self.state, indent=1))
        return report
