"""Per-user documents: every read and write is scoped to the owner."""

import io

import pytest
from pypdf import PdfWriter

from cra.llm.fakes import FakeEmbedder
from cra.tenant.docs import DocError, DocLimits, DocStore

POLICY = b"""# Password policy
Passwords must be at least 14 characters and rotated only after compromise.

# Logging policy
Audit logs are retained for 400 days in a locked bucket.
"""


@pytest.fixture
def docs(tmp_path):
    return DocStore(tmp_path / "docs.db", FakeEmbedder())


def test_upload_list_and_search_own_document(docs):
    doc = docs.add(1, "policy.md", POLICY)
    assert doc.chunks == 2
    assert [d.name for d in docs.list(1)] == ["policy.md"]
    hits = docs.search(1, "how long are audit logs retained", k=3)
    assert hits and "400 days" in hits[0].chunk.text
    top = hits[0].chunk
    assert top.source_id == "doc"
    assert top.id.startswith(f"doc:{doc.id}:")
    assert top.section.startswith("policy.md")


def test_other_users_never_see_or_delete_it(docs):
    doc = docs.add(1, "policy.md", POLICY)
    assert docs.search(2, "audit logs retained 400 days", k=5) == []
    assert docs.list(2) == []
    assert docs.delete(2, doc.id) is False
    assert docs.get_chunk(2, f"doc:{doc.id}:0") is None
    assert [d.id for d in docs.list(1)] == [doc.id]


def test_delete_removes_chunks(docs):
    doc = docs.add(1, "policy.md", POLICY)
    assert docs.delete(1, doc.id) is True
    assert docs.list(1) == []
    assert docs.search(1, "audit logs", k=5) == []


def test_rejects_unsupported_type(docs):
    with pytest.raises(DocError, match="PDF, .txt or .md"):
        docs.add(1, "evil.exe", b"MZ")


def test_rejects_large_file(tmp_path):
    docs = DocStore(tmp_path / "d.db", FakeEmbedder(), DocLimits(max_bytes=100))
    with pytest.raises(DocError, match="larger than"):
        docs.add(1, "big.txt", b"x " * 100)


def test_rejects_too_many_documents(tmp_path):
    docs = DocStore(tmp_path / "d.db", FakeEmbedder(), DocLimits(max_docs=1))
    docs.add(1, "a.md", POLICY)
    with pytest.raises(DocError, match="1 documents"):
        docs.add(1, "b.md", POLICY)
    docs.add(2, "a.md", POLICY)  # limits are per user


def test_rejects_too_many_chunks(tmp_path):
    docs = DocStore(tmp_path / "d.db", FakeEmbedder(), DocLimits(max_chunks=1))
    with pytest.raises(DocError, match="too long"):
        docs.add(1, "policy.md", POLICY)
    assert docs.list(1) == []


def test_rejects_pdf_without_text(docs):
    buf = io.BytesIO()
    w = PdfWriter()
    w.add_blank_page(100, 100)
    w.write(buf)
    with pytest.raises(DocError, match="no text"):
        docs.add(1, "scan.pdf", buf.getvalue())


def test_rejects_corrupt_pdf(docs):
    with pytest.raises(DocError, match="could not be read"):
        docs.add(1, "bad.pdf", b"%PDF-1.4 not really")


def test_name_is_sanitised(docs):
    doc = docs.add(1, "../../etc/<script>pw.md", POLICY)
    assert "/" not in doc.name and "<" not in doc.name


def test_user_at_the_document_limit_costs_no_parsing(tmp_path, monkeypatch):
    import cra.tenant.docs as docs_mod

    docs = DocStore(tmp_path / "d.db", FakeEmbedder(), DocLimits(max_docs=1))
    docs.add(1, "a.md", POLICY)
    parsed = []
    monkeypatch.setattr(docs_mod, "extract_text", lambda *a: parsed.append(a) or "text")
    with pytest.raises(DocError, match="up to 1"):
        docs.add(1, "b.pdf", b"%PDF-1.7 big")
    assert parsed == []
