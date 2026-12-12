import pytest

from cra.corpus.models import Chunk
from cra.index.store import IndexStore
from cra.llm.fakes import FakeEmbedder

ROWS = [
    ("nist-800-53r5", "AC-6", "AC-6 LEAST PRIVILEGE grant only the access needed for tasks"),
    ("nist-800-53r5", "SC-7", "SC-7 BOUNDARY PROTECTION control inbound internet traffic"),
    ("nist-800-53r5", "IA-5", "IA-5 AUTHENTICATOR MANAGEMENT rotate keys on a schedule"),
    ("nist-800-53r5", "AC-17", "AC-17 REMOTE ACCESS authorize and monitor remote access"),
    ("nist-800-53r5", "AU-2", "AU-2 EVENT LOGGING decide which events the system logs"),
    ("pci-dss-v4", "1.3.1", "1.3.1 Inbound traffic to the cardholder environment is restricted"),
    ("pci-dss-v4", "7.2.1", "7.2.1 Access control model grants access by job need"),
    ("gcp-security", None, "Avoid firewall rules that allow SSH from 0.0.0.0/0; use IAP"),
]


@pytest.fixture
def chunks():
    return [
        Chunk(
            id=f"{src}:{cid or 'sec'}:0",
            source_id=src,
            control_id=cid,
            section=text.split(" ")[0],
            text=text,
            url=f"https://example.test/{src}",
        )
        for src, cid, text in ROWS
    ]


@pytest.fixture
def store(tmp_path, chunks):
    s = IndexStore(tmp_path / "index", FakeEmbedder())
    s.build(chunks)
    return s


@pytest.fixture(autouse=True)
def _isolated_data_dir(tmp_path, monkeypatch):
    # Apps built with default settings write ops.db/docs.db under DATA_DIR; keep every
    # test's files in its own temp dir so no state leaks between tests or into ./data.
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
