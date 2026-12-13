"""A source PDF saved as a web page is fetched again, and the index is rebuilt when its
inputs change (no manual step on the server)."""

import json

from cra.corpus.fetch import fetch_source
from cra.corpus.models import Source
from cra.corpus.reindex import inputs_stamp, needs_rebuild


def _src(tmp_path):
    return Source(id="rbi", name="RBI", url="https://x/doc.PDF", licence="", fetch="auto")


def test_a_web_page_saved_as_pdf_is_fetched_again(tmp_path):
    (tmp_path / "rbi.pdf").write_bytes(b"<!DOCTYPE html><html>")
    lines = fetch_source(_src(tmp_path), tmp_path, lambda url: b"%PDF-1.7 real")
    assert (tmp_path / "rbi.pdf").read_bytes() == b"%PDF-1.7 real"
    assert any(line.startswith("[ok]") for line in lines)


def test_a_valid_pdf_is_kept(tmp_path):
    (tmp_path / "rbi.pdf").write_bytes(b"%PDF-1.7 keep")
    fetch_source(_src(tmp_path), tmp_path, lambda url: b"%PDF-1.7 new")
    assert (tmp_path / "rbi.pdf").read_bytes() == b"%PDF-1.7 keep"


def test_rebuild_needed_without_a_stamp_and_when_inputs_change(tmp_path):
    sources = tmp_path / "sources.yaml"
    sources.write_text("sources: []")
    raw = tmp_path / "raw"
    raw.mkdir()
    stamp = tmp_path / "stamp.json"
    assert needs_rebuild(sources, raw, stamp)
    stamp.write_text(json.dumps(inputs_stamp(sources, raw)))
    assert not needs_rebuild(sources, raw, stamp)
    (raw / "pci.pdf").write_bytes(b"%PDF-1.7")  # owner uploaded a source
    assert needs_rebuild(sources, raw, stamp)
    stamp.write_text(json.dumps(inputs_stamp(sources, raw)))
    sources.write_text("sources: [changed]")  # a source URL changed in the repo
    assert needs_rebuild(sources, raw, stamp)
