"""Enterprise-hardening regressions (deferred minors from the final review)."""

import base64
import json
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from cra.api.app import create_app
from cra.audit.fixes import propose_fix
from cra.audit.rules import audit
from cra.audit.snapshot import load_snapshot
from cra.config import Settings
from cra.corpus.models import Chunk
from cra.index.store import IndexStore
from cra.llm.base import LLMUnavailable
from cra.llm.fakes import FakeEmbedder

NOW = datetime(2026, 12, 11, tzinfo=UTC)


def _snap(**data):
    return load_snapshot(json.dumps({"project_id": "p", **data}))


def _open(name, allowed):
    return {"name": name, "source_ranges": ["0.0.0.0/0"], "allowed": allowed}


# --- audit rules -----------------------------------------------------------


@pytest.mark.parametrize("protocol", ["TCP", "6", "ALL"])
def test_protocol_forms_are_normalised(protocol):
    snap = _snap(firewall_rules=[_open("r", [{"protocol": protocol, "ports": ["22"]}])])
    assert "GCP-FW-001" in {f.rule_id for f in audit(snap, now=NOW)}


# --- terraform drafts ------------------------------------------------------


def test_fix_escapes_untrusted_strings():
    name = 'evil"${file("/etc/passwd")}'
    snap = _snap(buckets=[{"name": name, "iam_bindings": [{"role": "r", "members": ["allUsers"]}]}])
    tf = propose_fix(audit(snap, now=NOW)[0], snap).terraform
    assert '\\"' in tf and "$${" in tf
    assert '"evil"${' not in tf


def test_firewall_fix_keeps_other_ports_on_separate_resource():
    snap = _snap(firewall_rules=[_open("web", [{"protocol": "tcp", "ports": ["22", "443"]}])])
    tf = propose_fix(audit(snap, now=NOW)[0], snap).terraform
    ssh_block, rest = tf.split('resource "google_compute_firewall" "web_keep_22"')
    assert '"35.235.240.0/20"' in ssh_block and '"22"' in ssh_block and '"443"' not in ssh_block
    assert '"443"' in rest and '"0.0.0.0/0"' in rest and '"22"' not in rest


def test_fix_resource_labels_are_unique():
    snap = _snap(
        firewall_rules=[_open("both", [{"protocol": "tcp", "ports": ["22", "3389"]}])],
        project_iam=[
            {"role": "roles/owner", "members": ["user:a@x.com"]},
            {"role": "roles/editor", "members": ["user:a@x.com"]},
        ],
    )
    labels = []
    for f in audit(snap, now=NOW):
        for line in propose_fix(f, snap).terraform.splitlines():
            if line.startswith("resource "):
                labels.append(line.split('"')[3])
    assert len(labels) == len(set(labels))


# --- API -------------------------------------------------------------------


class _Store:
    def is_ready(self):
        return True


class _Agent:
    def __init__(self, error=None):
        self.error = error

    def run(self, question, snapshot=None):
        from cra.agent.agent import AgentAnswer

        if self.error:
            raise self.error
        return AgentAnswer(text="x", citations=[], findings=[], fixes=[], trace=[])


def _client(agent=None, **settings):
    s = Settings(_env_file=None, **settings)
    app = create_app(settings=s, store=_Store(), agent_factory=lambda: agent or _Agent())
    return TestClient(app)


def test_inline_snapshot_size_capped():
    c = _client(allow_anonymous=True)
    big = {"project_id": "p", "buckets": [{"name": "b" * 100}] * 25_000}
    assert c.post("/api/chat", json={"question": "q", "snapshot": big}).status_code == 413


def test_failed_logins_are_throttled():
    c = _client(basic_auth_user="u", basic_auth_password="p", rate_limit="1000/minute")
    bad = {"Authorization": "Basic " + base64.b64encode(b"u:wrong").decode()}
    codes = [
        c.post("/api/chat", json={"question": "q"}, headers=bad).status_code for _ in range(11)
    ]
    assert codes[:10] == [401] * 10
    assert codes[10] == 429


def test_daily_quota_message():
    err = LLMUnavailable("429 RESOURCE_EXHAUSTED: GenerateRequestsPerDayPerProjectPerModel")
    r = _client(_Agent(error=err), allow_anonymous=True).post("/api/chat", json={"question": "q"})
    assert r.status_code == 503
    assert "daily" in r.json()["detail"]


# --- index -----------------------------------------------------------------


def _chunks(texts):
    return [
        Chunk(id=f"s:sec:{i}", source_id="s", control_id=None, section="x", text=t, url="u")
        for i, t in enumerate(texts)
    ]


class _Counting(FakeEmbedder):
    def __init__(self):
        super().__init__()
        self.seen = []

    def embed(self, texts, task):
        self.seen.extend(texts)
        return super().embed(texts, task)


class _Failing(FakeEmbedder):
    def embed(self, texts, task):
        raise LLMUnavailable("quota")


def test_failed_rebuild_keeps_the_old_index_serving(tmp_path):
    # Was: a failed rebuild left no index, so chat stopped until the quota reset.
    IndexStore(tmp_path, FakeEmbedder()).build(_chunks(["a b", "c d"]))
    with pytest.raises(LLMUnavailable):
        IndexStore(tmp_path, _Failing()).build(_chunks(["e f"]))
    store = IndexStore(tmp_path, FakeEmbedder())
    assert store.is_ready() is True
    assert store.dense_search("a b", k=5)  # the old chunks still answer


def test_rebuild_reuses_cached_embeddings(tmp_path):
    first = _Counting()
    IndexStore(tmp_path, first).build(_chunks(["alpha", "beta"]))
    second = _Counting()
    IndexStore(tmp_path, second).build(_chunks(["alpha", "beta", "gamma"]))
    assert second.seen == ["gamma"]


def test_running_store_sees_reingest(tmp_path):
    live = IndexStore(tmp_path, FakeEmbedder())
    live.build(_chunks(["old text"]))
    assert live.get("s:sec:0").text == "old text"
    IndexStore(tmp_path, FakeEmbedder()).build(_chunks(["new text"]))
    assert live.get("s:sec:0").text == "new text"
