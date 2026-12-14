"""NIST-published crosswalks from SP 800-53 Rev. 5 to CSF 2.0 and ISO/IEC 27001:2022.

Built from two NIST files (US government works, free to use):
- the CSF 2.0 Core with Informative References, from the Cybersecurity and Privacy
  Reference Tool (an XLSX). Only its SP 800-53 references are kept: the other references
  in that file come from other publishers, some under licences that do not allow reuse.
- NIST's "800-53 Rev. 5 to ISO/IEC 27001:2022" informative reference (an XLSX in the OLIR
  template, one sheet per control family). Only identifiers are kept; no ISO text.

NIST moves files: each run tries the URL that worked last time, then the known URL, then
links found on NIST's index pages; a file is only used when it parses into a full
mapping. XLSX files are zipped XML, read with the standard library.
"""

import io
import json
import re
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urljoin, urlparse
from xml.etree import ElementTree as ET

CSF_URL = "https://csrc.nist.gov/extensions/nudp/services/json/csf/download?olirids=all"
ISO_URL = (
    "https://csrc.nist.gov/csrc/media/Projects/olir/documents/submissions/"
    "sp800-53r5-to-iso-27001-mapping-2022-OLIR-2023-10-12-UPDATED.xlsx"
)
MAIN = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
MAX_ZIP_MEMBER = 50 * 1024 * 1024

_CONTROL = re.compile(r"^\s*([A-Za-z]{2})-0*(\d{1,2})\s*(?:\(\s*0*(\d{1,2})\s*\))?\s*$")
_SUBCATEGORY = re.compile(r"^\s*([A-Z]{2}\.[A-Z]{2}-\d{1,2})\s*:")
_CATEGORY = re.compile(r"\(([A-Z]{2}(?:\.[A-Z]{2})?)\)\s*:")
_SP80053 = re.compile(r"^\s*SP 800-53\b[^:]*:\s*(.+)$")
_ANNEX = re.compile(r"^A\.\d+\.\d+$")
_CLAUSE = re.compile(r"^\d+(?:\.\d+){1,2}$")


def normalize(control: str) -> str | None:
    """'AC-06' -> 'AC-6', 'ac-2(01)' -> 'AC-2(1)'; None for anything not an 800-53 id."""
    m = _CONTROL.match(control or "")
    if not m:
        return None
    family, number, enh = m.groups()
    return f"{family.upper()}-{int(number)}" + (f"({int(enh)})" if enh else "")


def _read(zf: zipfile.ZipFile, name: str) -> bytes:
    if zf.getinfo(name).file_size > MAX_ZIP_MEMBER:
        raise ValueError(f"{name} is too large")
    return zf.read(name)


def _text(el: ET.Element, tag: str) -> str:
    # Every <t> run, untrimmed: bold identifiers split one string into several runs.
    return "".join(t.text or "" for t in el.iter(tag))


def _xlsx_rows(data: bytes) -> list[list[str]]:
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        names = zf.namelist()
        shared = []
        if "xl/sharedStrings.xml" in names:
            root = ET.fromstring(_read(zf, "xl/sharedStrings.xml"))
            shared = [_text(si, f"{MAIN}t") for si in root.iter(f"{MAIN}si")]
        rows: list[list[str]] = []
        for name in sorted(n for n in names if re.match(r"xl/worksheets/sheet\d+\.xml$", n)):
            root = ET.fromstring(_read(zf, name))
            for row in root.iter(f"{MAIN}row"):
                cells: dict[int, str] = {}
                for c in row.iter(f"{MAIN}c"):
                    col = re.match(r"[A-Z]+", c.get("r", "A"))
                    idx = sum((ord(ch) - 64) * 26**i for i, ch in enumerate(reversed(col.group())))
                    kind, v = c.get("t"), c.find(f"{MAIN}v")
                    if kind == "s" and v is not None:
                        cells[idx] = shared[int(v.text)]
                    elif kind == "inlineStr":
                        cells[idx] = _text(c, f"{MAIN}t")
                    elif v is not None and v.text:
                        cells[idx] = v.text
                rows.append([cells.get(i, "") for i in range(1, max(cells, default=0) + 1)])
        return rows


def parse_csf_xlsx(data: bytes) -> dict[str, set[str]]:
    """800-53 control -> CSF 2.0 subcategories that list it as an informative reference."""
    out: dict[str, set[str]] = {}
    current: str | None = None
    for row in _xlsx_rows(data):
        for cell in row:
            sub = _SUBCATEGORY.match(cell)
            if sub:
                current = None if "[Withdrawn" in cell else sub.group(1)
            elif _CATEGORY.search(cell.split("\n", 1)[0]):
                current = None  # a new Function or Category starts
        if current is None:
            continue
        for cell in row:
            for line in cell.split("\n"):
                m = _SP80053.match(line)
                if not m:
                    continue
                for part in m.group(1).split(","):
                    control = normalize(part)
                    if control:
                        out.setdefault(control, set()).add(current)
    return out


def _iso_item(raw: str) -> str | None:
    """'A.5.16' -> 'A.5.16'; '7.5.1' -> 'clause 7.5.1'. Clause numbers stored as numbers come
    back as floats ('10.199999999999999' is clause 10.2; no clause has a two-digit part)."""
    raw = raw.strip()
    if _ANNEX.match(raw):
        return raw
    if re.match(r"^\d+\.\d{4,}$", raw):
        raw = f"{round(float(raw), 3):g}"
    return f"clause {raw}" if _CLAUSE.match(raw) else None


def parse_iso_xlsx(data: bytes) -> dict[str, list[str]]:
    """800-53 control -> ISO/IEC 27001:2022 clauses and Annex A controls, from NIST's OLIR
    workbook (header row: 'Focal Document Element' ... 'Reference Document Element').
    Rows whose comment says 'not related' are skipped."""
    out: dict[str, list[dict]] = {}
    cols: dict[str, int] | None = None
    for row in _xlsx_rows(data):
        heads = [" ".join(c.split()).lower() for c in row]
        if "focal document element" in heads and "reference document element" in heads:
            cols = {
                "focal": heads.index("focal document element"),
                "ref": heads.index("reference document element"),
                "comment": next((i for i, h in enumerate(heads) if h.startswith("comments")), -1),
            }
            continue
        if cols is None or len(row) <= max(cols["focal"], cols["ref"]):
            continue
        control = normalize(row[cols["focal"]])
        item = _iso_item(row[cols["ref"]])
        comment = row[cols["comment"]].lower() if 0 <= cols["comment"] < len(row) else ""
        if control and item and "not related" not in comment:
            items = out.setdefault(control, [])
            if item not in items:
                items.append(item)
    return out


def build(
    csf_xlsx: bytes, iso_xlsx: bytes, generated: str, sources: dict[str, str] | None = None
) -> dict:
    csf = parse_csf_xlsx(csf_xlsx)
    iso = parse_iso_xlsx(iso_xlsx)
    controls = {}
    for control in sorted(set(csf) | set(iso)):
        controls[control] = {"csf": sorted(csf.get(control, ())), "iso": iso.get(control, [])}
    return {
        "version": 1,
        "generated": generated,
        "sources": sources or {"csf_2_0": CSF_URL, "iso_27001_2022": ISO_URL},
        "controls": controls,
    }


class Crosswalk:
    """Reads data/crosswalk.json; reloads when the weekly refresh replaces it."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self._mtime: float | None = None
        self._controls: dict[str, dict] = {}

    def _load(self) -> dict[str, dict]:
        try:
            mtime = self.path.stat().st_mtime
        except OSError:
            self._mtime, self._controls = None, {}
            return self._controls
        if mtime != self._mtime:
            try:
                self._controls = json.loads(self.path.read_text()).get("controls", {})
            except (OSError, ValueError):
                self._controls = {}
            self._mtime = mtime
        return self._controls

    def size(self) -> int:
        """How many SP 800-53 controls have a NIST mapping."""
        return len(self._load())

    def available(self) -> bool:
        return bool(self._load())

    def lookup(self, control: str) -> dict | None:
        """CSF subcategories and ISO items for a control. An enhancement without its own
        ISO (or any) mapping borrows its base control's; 'via' names the base then."""
        controls = self._load()
        key = normalize(control)
        if not key:
            return None
        own = controls.get(key)
        base_key = key.split("(", 1)[0]
        base = controls.get(base_key) if base_key != key else None
        if own is None and base is None:
            return None
        csf = (own or {}).get("csf") or (base or {}).get("csf", [])
        iso = (own or {}).get("iso") or (base or {}).get("iso", [])
        borrowed = base is not None and (
            own is None or (not own.get("iso") and iso) or (not own.get("csf") and csf)
        )
        return {
            "control": key,
            "csf": list(csf),
            "iso": list(iso),
            "via": base_key if borrowed else None,
        }

    def many(self, controls) -> dict[str, dict]:
        out = {}
        for c in controls:
            entry = self.lookup(c) if c else None
            if entry:
                out[c] = entry
        return out


MIN_CONTROLS = 100  # the real files map several hundred controls each


@dataclass(frozen=True)
class Feed:
    key: str
    known_url: str
    index_pages: tuple[str, ...]  # NIST pages that link to the file (or to a page that does)
    link: re.Pattern  # what a link to the file looks like
    parse: Callable[[bytes], dict]


FEEDS = (
    Feed(
        "csf_2_0",
        CSF_URL,
        (
            "https://www.nist.gov/informative-references",
            "https://www.nist.gov/cyberframework/informative-references",
        ),
        re.compile(r"csf/download|informative[^\"'<>]*\.xlsx", re.I),
        parse_csf_xlsx,
    ),
    Feed(
        "iso_27001_2022",
        ISO_URL,
        ("https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final",),
        re.compile(r"27001[^\"'<>]*\.xlsx", re.I),
        parse_iso_xlsx,
    ),
)
_HREF = re.compile(r"""href=["']([^"'<>\s]+)["']""", re.I)
_OLIR_DETAILS = re.compile(r"informative-reference-catalog/details\?referenceId=\d+", re.I)


def _is_nist(url: str) -> bool:
    u = urlparse(url)
    return u.scheme == "https" and (u.hostname or "").endswith("nist.gov")


def discover_links(feed: Feed, get_text: Callable[[str], str]) -> list[str]:
    """Links to the feed's file on its index pages, and on OLIR detail pages they link to."""
    found: list[str] = []
    pages, seen = list(feed.index_pages), set()
    while pages and len(seen) < 6:
        page = pages.pop(0)
        if page in seen:
            continue
        seen.add(page)
        try:
            html = get_text(page)
        except Exception:  # noqa: BLE001 - one unreachable page must not stop the others
            continue
        for href in _HREF.findall(html):
            url = urljoin(page, href.replace("&amp;", "&"))
            if not _is_nist(url):
                continue
            if feed.link.search(url) and url not in found:
                found.append(url)
            elif _OLIR_DETAILS.search(url) and "27001" in html:
                pages.append(url)
    return found


def _fetch_feed(feed: Feed, last: str | None, get, get_text, tried: list[str]):
    candidates = list(dict.fromkeys(u for u in (last, feed.known_url) if u))
    discovered = False
    while candidates:
        url = candidates.pop(0)
        tried.append(url)
        try:
            data = get(url)
            if len(feed.parse(data)) >= MIN_CONTROLS:
                return url, data
        except Exception:  # noqa: BLE001 - try the next candidate
            pass
        if not candidates and not discovered:
            discovered = True
            candidates = [u for u in discover_links(feed, get_text) if u not in tried]
    return None, None


def refresh(path: Path, get, generated: str, get_text=None) -> dict:
    """Download both NIST files and replace path atomically. get(url) -> bytes,
    get_text(url) -> str (for finding moved files). Raises ValueError, keeping the old file,
    when a file cannot be found or looks incomplete."""
    get_text = get_text or (lambda url: get(url).decode("utf-8", "replace"))
    path = Path(path)
    try:
        last = json.loads(path.read_text()).get("sources", {})
    except (OSError, ValueError):
        last = {}
    sources, files, tried = {}, {}, []
    for feed in FEEDS:
        url, data = _fetch_feed(feed, last.get(feed.key), get, get_text, tried)
        if url is None:
            raise ValueError(
                f"no usable {feed.key} file found; kept the previous crosswalk. Tried: "
                + ", ".join(tried)
            )
        sources[feed.key], files[feed.key] = url, data
    data = build(files["csf_2_0"], files["iso_27001_2022"], generated, sources)
    with_csf = sum(1 for v in data["controls"].values() if v["csf"])
    with_iso = sum(1 for v in data["controls"].values() if v["iso"])
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=0, sort_keys=True))
    tmp.replace(path)
    return {
        "controls": len(data["controls"]),
        "with_csf": with_csf,
        "with_iso": with_iso,
        "sources": sources,
        "moved": [f.key for f in FEEDS if sources[f.key] != f.known_url],
    }
