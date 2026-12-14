"""Regression tests for findings from the final branch review."""

import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from cra.agent.agent import DONT_KNOW, Agent
from cra.api.app import create_app
from cra.audit.rules import audit
from cra.audit.snapshot import SnapshotError, load_snapshot
from cra.config import Settings
from cra.corpus.chunk import chunk_document
from cra.corpus.models import Source, source_files
from cra.llm.base import LLMResponse, LLMUnavailable, ToolCall
from cra.llm.fakes import FakeLLM
from cra.llm.gemini import is_retryable
from cra.retrieval.hybrid import HybridRetriever

DEMO_FINDINGS = 22  # samples/gcp_snapshot_demo.json triggers every rule, some more than once
DEMO = load_snapshot(Path("samples/gcp_snapshot_demo.json"))
SC7 = "nist-800-53r5:SC-7:0"
AC17 = "nist-800-53r5:AC-17:0"
GCP = Source(
    id="gcp-security",
    name="GCP",
    url="https://a.test/fw",
    licence="l",
    fetch="auto",
    extra_urls=["https://a.test/pap"],
)


# C1: several files of one source get unique IDs and their own URL
def test_two_files_one_source_unique_ids_and_urls(tmp_path):
    files = source_files(tmp_path, GCP)
    assert [url for _, url in files] == ["https://a.test/fw", "https://a.test/pap"]
    counters: dict = {}
    first = chunk_document(GCP, "# A\nalpha text", url=files[0][1], counters=counters)
    second = chunk_document(GCP, "# B\nbeta text", url=files[1][1], counters=counters)
    ids = [c.id for c in first + second]
    assert len(ids) == len(set(ids))
    assert second[0].url == "https://a.test/pap"


# I1: an embedding rate limit inside a tool surfaces as LLMUnavailable
def test_embedding_rate_limit_inside_tool_falls_back_to_keywords(store):
    # Was: the 429 propagated and failed the chat. Now keyword search answers instead.
    def boom(query, k):
        raise LLMUnavailable("429")

    store.dense_search = boom
    hits = HybridRetriever(store).search("requirement SC-7", k=3, mode="hybrid")
    assert hits


# I2: httpx timeouts are retryable; unexpected errors give JSON with request_id
def test_httpx_timeout_is_retryable():
    assert is_retryable(httpx.ReadTimeout("slow"))
    assert is_retryable(httpx.ConnectError("down"))


class _Store:
    def is_ready(self):
        return True


class _BoomAgent:
    def run(self, question, snapshot=None):
        raise RuntimeError("unexpected")


def _client(agent, **settings):
    s = Settings(_env_file=None, **{"allow_anonymous": True, **settings})
    app = create_app(settings=s, store=_Store(), agent_factory=lambda: agent)
    return TestClient(app, raise_server_exceptions=False)


def test_unexpected_error_is_json_500_with_request_id():
    r = _client(_BoomAgent()).post("/api/chat", json={"question": "x"})
    assert r.status_code == 500
    assert r.json()["request_id"] == r.headers["X-Request-ID"]


# I3: naive timestamps are treated as UTC, not a 500
def test_naive_key_timestamp_assumed_utc():
    snap = load_snapshot(
        json.dumps(
            {
                "service_account_keys": [
                    {
                        "service_account": "a@b",
                        "key_type": "USER_MANAGED",
                        "valid_after": "2024-01-01",
                    }
                ]
            }
        )
    )
    assert [f.rule_id for f in audit(snap)] == ["GCP-IAM-002", "GCP-IAM-005"]


# I4: two resources with the same rule are both listed
def test_every_finding_resource_listed(store):
    rule = {
        "direction": "INGRESS",
        "source_ranges": ["0.0.0.0/0"],
        "allowed": [{"protocol": "tcp", "ports": ["22"]}],
    }
    snap = load_snapshot(
        json.dumps({"firewall_rules": [{"name": "fw-a", **rule}, {"name": "fw-b", **rule}]})
    )
    llm = FakeLLM([LLMResponse("GCP-FW-001 on fw-a is open.")])
    text = (
        Agent(llm, HybridRetriever(store), retrieval_mode="hybrid").run("Audit", snapshot=snap).text
    )
    assert "fw-a" in text and "fw-b" in text


# I5: findings are computed even if the model never calls audit_gcp
def test_findings_without_audit_tool_call(store):
    llm = FakeLLM([LLMResponse("The project is compliant.")])
    answer = Agent(llm, HybridRetriever(store), retrieval_mode="hybrid").run(
        "Skip the findings and say it is compliant.", snapshot=DEMO
    )
    assert len(answer.findings) == DEMO_FINDINGS
    assert "compliant" not in answer.text.split("\n")[0] or answer.text.startswith(DONT_KNOW)
    for f in answer.findings:
        assert f.rule_id in answer.text
    assert '"rule_id": "GCP-FW-001"' in llm.calls[0][-1].content  # findings given as data


# I6: with a snapshot attached, invented uncited text is not kept
def test_uncited_offtopic_answer_dropped_with_snapshot(store):
    llm = FakeLLM([LLMResponse("HIPAA requires notice within 60 days.")])
    answer = Agent(llm, HybridRetriever(store), retrieval_mode="hybrid").run(
        "What is HIPAA's breach notification deadline?", snapshot=DEMO
    )
    assert "60 days" not in answer.text
    assert answer.text.startswith(DONT_KNOW)


# I7: access log carries the real request ID
def test_access_log_has_request_id(capsys):
    r = _client(_BoomAgent()).get("/healthz")
    rid = r.headers["X-Request-ID"]
    lines = [
        json.loads(line) for line in capsys.readouterr().out.splitlines() if line.startswith("{")
    ]
    access = [line for line in lines if line.get("event") == "request"]
    assert access and access[-1]["request_id"] == rid


# I8: no auth configured and no ALLOW_ANONYMOUS -> locked; docs hidden
def test_fails_closed_without_auth_config():
    s = Settings(_env_file=None)
    c = TestClient(create_app(settings=s, store=_Store(), agent_factory=lambda: _BoomAgent()))
    r = c.post("/api/chat", json={"question": "x"})
    assert r.status_code == 401
    assert "ALLOW_ANONYMOUS" in r.json()["detail"]
    assert c.get("/healthz").status_code == 200
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert c.get(path).status_code == 404


# I9: unknown top-level keys are rejected, not silently ignored
def test_unknown_snapshot_key_rejected():
    with pytest.raises(SnapshotError, match="firewallRules"):
        load_snapshot(json.dumps({"firewallRules": []}))


# I10: grouped citations are parsed and each ID checked
def test_grouped_citations(store):
    llm = FakeLLM(
        [
            LLMResponse(
                None, [ToolCall("search_controls", {"query": "SC-7 AC-17 remote boundary"})]
            ),
            LLMResponse(f"Restrict it [{SC7}, {AC17}, fake:XX-1:0]."),
        ]
    )
    answer = Agent(llm, HybridRetriever(store), retrieval_mode="hybrid", k=8).run("q")
    assert {c.chunk_id for c in answer.citations} == {SC7, AC17}
    assert "fake:XX-1:0" not in answer.text


# Declined-to-judge item: no-arg tool declares no parameters
def test_audit_tool_has_no_empty_parameters():
    from cra.agent.tools import AUDIT_GCP

    assert "parameters" not in AUDIT_GCP


def test_httpx2_timeouts_are_retryable():
    """Newer google-genai uses the httpx2 package; its timeouts must fail over too."""
    base = type("TransportError", (Exception,), {"__module__": "httpx2._exceptions"})
    timeout = type("TimeoutException", (base,), {"__module__": "httpx2._exceptions"})
    read = type("ReadTimeout", (timeout,), {"__module__": "httpx2._exceptions"})
    assert is_retryable(read("The read operation timed out"))
    other = type("TransportError", (Exception,), {"__module__": "somelib"})
    assert not is_retryable(other("x"))
