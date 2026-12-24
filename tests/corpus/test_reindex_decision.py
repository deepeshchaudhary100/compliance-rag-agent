"""A reindex request on an index that already matches its inputs must not rebuild: a
rebuild invalidates the running eval's checkpoint (it happened on 2026-12-14 when the
button was pressed during a rebuild and the flag outlived it)."""

import json

from cra.corpus.reindex import inputs_stamp, should_rebuild


def _setup(tmp_path):
    sources = tmp_path / "sources.yaml"
    sources.write_text("sources: []\n")
    raw = tmp_path / "raw"
    raw.mkdir()
    (raw / "a.pdf").write_bytes(b"%PDF-1")
    stamp = tmp_path / "index" / "inputs-stamp.json"
    stamp.parent.mkdir()
    return sources, raw, stamp


def test_redundant_request_on_a_complete_index_does_not_rebuild(tmp_path):
    sources, raw, stamp = _setup(tmp_path)
    stamp.write_text(json.dumps(inputs_stamp(sources, raw)))
    (raw / "reindex-requested").touch()
    assert should_rebuild(sources, raw, stamp) is False


def test_changed_inputs_or_no_stamp_rebuild(tmp_path):
    sources, raw, stamp = _setup(tmp_path)
    assert should_rebuild(sources, raw, stamp) is True  # never built / partial build
    stamp.write_text(json.dumps(inputs_stamp(sources, raw)))
    (raw / "b.pdf").write_bytes(b"%PDF-1 uploaded")
    assert should_rebuild(sources, raw, stamp) is True


def test_a_stamp_from_before_page_numbers_rebuilds_once(tmp_path):
    sources, raw, stamp = _setup(tmp_path)
    old = inputs_stamp(sources, raw)
    old.pop("chunk_version")
    stamp.write_text(json.dumps(old))
    assert should_rebuild(sources, raw, stamp) is True
    stamp.write_text(json.dumps(inputs_stamp(sources, raw)))
    assert should_rebuild(sources, raw, stamp) is False
