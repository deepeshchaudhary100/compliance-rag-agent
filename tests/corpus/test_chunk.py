from pathlib import Path

from cra.corpus.chunk import chunk_document
from cra.corpus.models import Source, load_sources

FIX = Path(__file__).parent / "fixtures"
NIST = Source(
    id="nist-800-53r5",
    name="NIST SP 800-53 Rev. 5",
    url="https://example.test/nist.pdf",
    licence="public domain",
    fetch="auto",
    id_pattern=r"[A-Z]{2}-\d{1,2}(?:\(\d+\))?",
)
GCP = Source(
    id="gcp-security",
    name="Google Cloud docs",
    url="https://example.test/gcp",
    licence="CC BY 4.0",
    fetch="auto",
    id_pattern="",
)


def test_chunks_keep_control_id():
    chunks = chunk_document(NIST, (FIX / "nist_excerpt.txt").read_text())
    assert {c.control_id for c in chunks} == {"AC-6", "SC-7"}
    sc7 = [c for c in chunks if c.control_id == "SC-7"][0]
    assert "inbound connections" in sc7.text
    assert sc7.url == NIST.url


def test_pci_ids_at_line_start_only():
    pci = Source(
        id="pci-dss-v4",
        name="PCI DSS",
        url="u",
        licence="l",
        fetch="manual",
        id_pattern=r"\d{1,2}\.\d{1,2}(?:\.\d{1,2})?",
    )
    chunks = chunk_document(pci, (FIX / "pci_excerpt.txt").read_text())
    assert {c.control_id for c in chunks} == {"1.3", "1.3.1", "1.3.2", "7.2.1"}


def test_long_control_split_with_overlap():
    body = " ".join(f"word{i}" for i in range(700))  # ~4.5k chars
    chunks = chunk_document(NIST, f"SC-7 BOUNDARY PROTECTION\n{body}")
    assert len(chunks) >= 3
    assert {c.control_id for c in chunks} == {"SC-7"}
    for a, b in zip(chunks, chunks[1:], strict=False):
        tail = a.text[-150:]
        assert tail in b.text


def test_chunk_ids_unique():
    text = (FIX / "nist_excerpt.txt").read_text() * 2
    chunks = chunk_document(NIST, text)
    ids = [c.id for c in chunks]
    assert len(ids) == len(set(ids))
    assert ids[0] == "nist-800-53r5:AC-6:0"


def test_no_id_source():
    chunks = chunk_document(GCP, (FIX / "gcp_excerpt.txt").read_text())
    assert chunks
    assert all(c.control_id is None for c in chunks)
    assert {c.section for c in chunks} == {"Firewall best practices", "Public access prevention"}


def test_load_sources():
    sources = load_sources(Path("sources.yaml"))
    assert len(sources) == 10
    assert [s.id for s in sources if s.fetch == "manual"] == ["pci-dss-v4"]


def test_rbi_paragraph_needs_dot():
    rbi = [s for s in load_sources(Path("sources.yaml")) if s.id == "rbi-itgrcap"][0]
    text = "19. Access Controls\nREs shall grant access on need to know.\n2 wrapped line of text\n"
    chunks = chunk_document(rbi, text)
    assert [c.control_id for c in chunks] == ["19"]
