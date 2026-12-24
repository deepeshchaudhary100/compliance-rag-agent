"""Deep links for citations: open the cited page of a PDF, or scroll an HTML page to the
cited sentence (a URL text fragment), instead of the top of the document."""

import re
from urllib.parse import quote

_WORDS = 8  # enough words to be unique on a page, few enough to stay inside one element
_EDGE = re.compile(r"^[^\w]+|[^\w]+$")


def _fragment_text(phrase: str) -> str:
    words = [w for w in phrase.split() if w]
    while words and not _EDGE.sub("", words[-1]):
        words.pop()
    text = " ".join(words[:_WORDS])
    text = _EDGE.sub("", text)
    # "-", "&" and "," have meanings inside a text fragment, so they are percent-encoded.
    return quote(text, safe="").replace("-", "%2D")


def source_link(url: str, page: int | None = None, phrase: str | None = None) -> str:
    """url itself when nothing better is known; '' when there is no url (user documents)."""
    if not url or not url.startswith(("https://", "http://")):
        return ""
    base, _, frag = url.partition("#")
    if page:
        return f"{base}#page={page}"
    if base.lower().split("?", 1)[0].endswith(".pdf"):
        return url  # a PDF's page is unknown and PDF viewers ignore text fragments
    if phrase and ":~:" not in frag:
        text = _fragment_text(phrase)
        if text:
            return f"{base}#{frag}:~:text={text}"
    return url
