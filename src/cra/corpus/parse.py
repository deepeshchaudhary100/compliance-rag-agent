"""Turn downloaded PDF/HTML/text files into plain text."""

from pathlib import Path

from bs4 import BeautifulSoup
from pypdf import PdfReader


def parse_pdf(path: Path) -> tuple[str, list[int]]:
    """A PDF's text (pages joined by newlines, as parse_file gives it) and the offset in
    that text where each page starts, so a chunk can be linked to its page."""
    pages = [page.extract_text() or "" for page in PdfReader(str(path)).pages]
    starts, at = [], 0
    for text in pages:
        starts.append(at)
        at += len(text) + 1
    return "\n".join(pages), starts


def parse_file(path: Path) -> str:
    path = Path(path)
    suffix = path.suffix.lower()
    if suffix == ".pdf":
        return parse_pdf(path)[0]
    if suffix in {".html", ".htm"}:
        return html_to_text(path.read_text(errors="ignore"))
    return path.read_text(errors="ignore")


def html_to_text(html: str) -> str:
    """Keep headings as '# title' lines so chunking can track sections."""
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style", "nav", "header", "footer", "aside"]):
        tag.decompose()
    root = soup.find("article") or soup.find("main") or soup.body or soup
    lines: list[str] = []
    for el in root.find_all(["h1", "h2", "h3", "p", "li", "pre", "td"]):
        text = " ".join(el.get_text(" ").split())
        if not text:
            continue
        lines.append(f"# {text}" if el.name in {"h1", "h2", "h3"} else text)
    return "\n".join(lines)
