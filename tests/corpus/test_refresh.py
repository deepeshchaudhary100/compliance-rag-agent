import hashlib

from cra.corpus.models import Source
from cra.corpus.refresh import refresh_sources

PDF_V1 = b"%PDF-1.7 version one"
PDF_V2 = b"%PDF-1.7 version two, amended"
PAGE = "https://www.rbi.org.in/Scripts/BS_ViewMasDirections.aspx?id=1"
LINK = r"https://rbidocs\.rbi\.org\.in/rdocs/notification/PDFs/[A-Za-z0-9]+\.PDF"


def _src(**kw):
    base = dict(
        id="rbi-x",
        name="RBI X",
        url="https://rbidocs.rbi.org.in/rdocs/notification/PDFs/OLD1.PDF",
        licence="public",
        fetch="auto",
    )
    return Source(**{**base, **kw})


class Web:
    def __init__(self, pages):
        self.pages = pages  # url -> (status, headers, body) or callable(headers)
        self.calls = []

    def __call__(self, url, headers):
        self.calls.append((url, dict(headers)))
        r = self.pages.get(url, (404, {}, b""))
        return r(headers) if callable(r) else r


def test_an_unchanged_pdf_is_asked_with_its_etag_and_kept(tmp_path):
    (tmp_path / "rbi-x.pdf").write_bytes(PDF_V1)
    state = {}
    web = Web({_src().url: (200, {"ETag": '"v1"'}, PDF_V1)})
    rows = refresh_sources([_src()], tmp_path, web, state, sleep=lambda s: None)
    assert rows[0]["status"] == "unchanged"
    web.pages[_src().url] = lambda h: (
        (304, {}, b"") if h.get("If-None-Match") == '"v1"' else (200, {}, PDF_V2)
    )
    rows = refresh_sources([_src()], tmp_path, web, state, sleep=lambda s: None)
    assert rows[0]["status"] == "unchanged" and (tmp_path / "rbi-x.pdf").read_bytes() == PDF_V1


def test_a_pdf_amended_at_the_same_url_replaces_the_file(tmp_path):
    (tmp_path / "rbi-x.pdf").write_bytes(PDF_V1)
    rows = refresh_sources(
        [_src()], tmp_path, Web({_src().url: (200, {}, PDF_V2)}), {}, sleep=lambda s: None
    )
    assert rows[0]["status"] == "updated"
    assert (tmp_path / "rbi-x.pdf").read_bytes() == PDF_V2


def test_a_web_page_instead_of_the_pdf_keeps_the_old_file(tmp_path):
    (tmp_path / "rbi-x.pdf").write_bytes(PDF_V1)
    web = Web({_src().url: (200, {}, b"<html>Access denied</html>")})
    rows = refresh_sources([_src()], tmp_path, web, {}, sleep=lambda s: None)
    assert rows[0]["status"] == "blocked" and (tmp_path / "rbi-x.pdf").read_bytes() == PDF_V1


def test_a_new_link_on_the_master_direction_page_is_followed_and_remembered(tmp_path):
    (tmp_path / "rbi-x.pdf").write_bytes(PDF_V1)
    new = "https://rbidocs.rbi.org.in/rdocs/notification/PDFs/NEW2.PDF"
    src = _src(page=PAGE, page_link=LINK)
    html = f'<a href="{new}"><img alt="PDF"></a> <a href="https://rbidocs.rbi.org.in/rdocs/notification/PDFs/OTHER.PDF">'
    web = Web({PAGE: (200, {}, html.encode()), new: (200, {}, PDF_V2)})
    state = {}
    rows = refresh_sources([src], tmp_path, web, state, sleep=lambda s: None)
    assert rows[0]["status"] == "updated" and rows[0]["url"] == new and rows[0]["new_link"]
    assert (tmp_path / "rbi-x.pdf").read_bytes() == PDF_V2
    assert state["links"]["rbi-x"] == new
    # next day: same link, nothing new
    rows = refresh_sources([src], tmp_path, web, state, sleep=lambda s: None)
    assert rows[0]["status"] == "unchanged" and not rows[0]["new_link"]


def test_html_and_manual_sources_are_not_refreshed(tmp_path):
    html = Source(id="gcp", name="g", url="https://cloud.google.com/x", licence="cc", fetch="auto")
    manual = Source(id="pci", name="p", url="https://pci.example/lib", licence="l", fetch="manual")
    web = Web({})
    assert refresh_sources([html, manual], tmp_path, web, {}, sleep=lambda s: None) == []
    assert web.calls == []


def test_extra_pdfs_are_refreshed_too_and_errors_are_reported(tmp_path):
    src = _src(extra_urls=["https://www.npci.org.in/PDF/a.pdf"])
    (tmp_path / "rbi-x.pdf").write_bytes(PDF_V1)
    web = Web({_src().url: (200, {}, PDF_V1)})  # the extra one is a 404
    rows = refresh_sources([src], tmp_path, web, {}, sleep=lambda s: None)
    assert [r["status"] for r in rows] == ["unchanged", "error"]
    assert rows[1]["file"] == "rbi-x-1.pdf" and "404" in rows[1]["detail"]
    state = {}
    refresh_sources(
        [_src()], tmp_path, Web({_src().url: (200, {}, PDF_V1)}), state, sleep=lambda s: None
    )
    assert state["files"][_src().url]["sha256"] == hashlib.sha256(PDF_V1).hexdigest()
