from cra.corpus.fetch import fetch_source, looks_like_pdf
from cra.corpus.ingest import build_chunks
from cra.corpus.models import Source

PDF_SRC = Source(
    id="rbi-itgrcap",
    name="RBI",
    url="https://x.test/rbi.pdf",
    licence="l",
    fetch="auto",
    id_pattern=r"\d{1,2}(?=\.)",
)
HTML_SRC = Source(id="gcp-security", name="GCP", url="https://x.test/fw", licence="l", fetch="auto")


def test_looks_like_pdf():
    assert looks_like_pdf(b"%PDF-1.7\n...")
    assert looks_like_pdf(b"\n  %PDF-1.4")
    assert not looks_like_pdf(b"\r\n<!DOCTYPE html><html>")


def test_fetch_refuses_html_for_pdf(tmp_path):
    msgs = fetch_source(PDF_SRC, tmp_path, get=lambda url: b"\r\n<!DOCTYPE html>blocked")
    assert not (tmp_path / "rbi-itgrcap.pdf").exists()
    assert any("not a PDF" in m and "rbi-itgrcap.pdf" in m for m in msgs)


def test_fetch_saves_real_pdf(tmp_path):
    fetch_source(PDF_SRC, tmp_path, get=lambda url: b"%PDF-1.7 body")
    assert (tmp_path / "rbi-itgrcap.pdf").read_bytes().startswith(b"%PDF")


def test_ingest_skips_broken_file_and_keeps_others(tmp_path):
    (tmp_path / "rbi-itgrcap.pdf").write_bytes(b"\r\n<!DOCTYPE html>not a pdf")
    (tmp_path / "gcp-security.html").write_text("<h1>Firewalls</h1><p>Avoid 0.0.0.0/0 for SSH.</p>")
    chunks, problems = build_chunks(tmp_path, [PDF_SRC, HTML_SRC])
    assert [c.source_id for c in chunks] == ["gcp-security"]
    assert len(problems) == 1 and "rbi-itgrcap.pdf" in problems[0]


def test_ingest_reports_missing_files(tmp_path):
    chunks, problems = build_chunks(tmp_path, [HTML_SRC])
    assert chunks == []
    assert "missing" in problems[0]
