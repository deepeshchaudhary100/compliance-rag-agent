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


def test_parsed_text_is_cached_so_a_reindex_does_not_parse_again(tmp_path, monkeypatch):
    # Parsing the NIST PDF takes ~4 minutes on the VM; a reindex after another source
    # changed should not parse the unchanged files again.
    import cra.corpus.ingest as ingest

    raw, cache = tmp_path / "raw", tmp_path / "cache"
    raw.mkdir()
    page = raw / "gcp-security.html"
    page.write_text("<h1>Firewalls</h1><p>Avoid 0.0.0.0/0 for SSH.</p>")
    calls = []
    real = ingest.parse_file
    monkeypatch.setattr(ingest, "parse_file", lambda p: calls.append(p.name) or real(p))
    first, _ = build_chunks(raw, [HTML_SRC], cache_dir=cache)
    again, _ = build_chunks(raw, [HTML_SRC], cache_dir=cache)
    assert calls == ["gcp-security.html"]  # parsed once
    assert again == first
    page.write_text("<h1>Firewalls</h1><p>Changed: avoid 0.0.0.0/0 for RDP too.</p>")
    changed, _ = build_chunks(raw, [HTML_SRC], cache_dir=cache)
    assert calls == ["gcp-security.html", "gcp-security.html"]  # a changed file is parsed
    assert changed != first


def test_pdf_chunks_know_their_page(tmp_path, monkeypatch):
    import cra.corpus.ingest as ingest

    pages = [
        "Front matter",
        "1. Governance\nThe board approves the IT strategy.",
        "More on governance.\n2. Access\nAccess is reviewed every quarter.",
    ]
    text = "\n".join(pages)
    starts = [0, len(pages[0]) + 1, len(pages[0]) + len(pages[1]) + 2]
    monkeypatch.setattr(ingest, "parse_pdf", lambda p: (text, starts))
    (tmp_path / "rbi-itgrcap.pdf").write_bytes(b"%PDF-1.7")
    chunks, problems = build_chunks(tmp_path, [PDF_SRC])
    assert problems == []
    assert [(c.control_id, c.page) for c in chunks] == [("1", 2), ("2", 3)]


def test_pdf_page_offsets_are_cached_with_the_text(tmp_path, monkeypatch):
    import cra.corpus.ingest as ingest

    raw, cache = tmp_path / "raw", tmp_path / "cache"
    raw.mkdir()
    (raw / "rbi-itgrcap.pdf").write_bytes(b"%PDF-1.7")
    calls = []
    monkeypatch.setattr(ingest, "parse_pdf", lambda p: calls.append(1) or ("x\n1. A\nbody", [0, 2]))
    first, _ = build_chunks(raw, [PDF_SRC], cache_dir=cache)
    again, _ = build_chunks(raw, [PDF_SRC], cache_dir=cache)
    assert calls == [1] and again == first and first[0].page == 2


def test_text_cached_before_page_numbers_is_parsed_again_for_its_pages(tmp_path, monkeypatch):
    import cra.corpus.ingest as ingest

    raw, cache = tmp_path / "raw", tmp_path / "cache"
    raw.mkdir()
    (raw / "rbi-itgrcap.pdf").write_bytes(b"%PDF-1.7")
    text_file, pages_file = ingest._cached(raw / "rbi-itgrcap.pdf", cache)
    cache.mkdir()
    text_file.write_text("x\n1. A\nbody")  # cache from before this change: no .pages.json
    monkeypatch.setattr(ingest, "parse_pdf", lambda p: ("x\n1. A\nbody", [0, 2]))
    chunks, _ = build_chunks(raw, [PDF_SRC], cache_dir=cache)
    assert chunks[0].page == 2 and pages_file.exists()
