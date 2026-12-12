"""The MCP server is a thin client of the REST API: it holds a personal token, nothing else."""

import asyncio
import json

import httpx
import pytest

from cra.mcp.client import CraClient, CraError

ANSWER = {
    "text": "Restrict SSH [nist-800-53r5:SC-7:0].",
    "grounded": True,
    "citations": [
        {
            "chunk_id": "nist-800-53r5:SC-7:0",
            "source_id": "nist-800-53r5",
            "control_id": "SC-7",
            "url": "https://csrc.nist.gov/x",
            "quote": "SC-7 BOUNDARY PROTECTION",
        }
    ],
    "findings": [],
    "fixes": [],
    "trace": [{"model": "gemini-4-hydrogen"}],
    "remaining": 7,
}


def make(handler):
    seen = []

    def wrapped(request: httpx.Request):
        seen.append(request)
        return handler(request)

    client = CraClient("https://rag.example/", "cra_secret", transport=httpx.MockTransport(wrapped))
    return client, seen


def test_ask_sends_bearer_and_formats_citations():
    client, seen = make(lambda r: httpx.Response(200, json=ANSWER))
    text = client.ask("How to control SSH?")
    assert seen[0].url == "https://rag.example/api/chat"
    assert seen[0].headers["authorization"] == "Bearer cra_secret"
    assert json.loads(seen[0].content) == {
        "question": "How to control SSH?",
        "use_demo_snapshot": False,
    }
    assert "Restrict SSH [1]" in text
    assert "[1] nist-800-53r5 · SC-7 · https://csrc.nist.gov/x" in text
    assert "7 questions left today" in text


def test_api_errors_become_readable(tmp_path):
    client, _ = make(
        lambda r: httpx.Response(429, json={"detail": "You have used your daily limit."})
    )
    with pytest.raises(CraError, match="daily limit"):
        client.ask("q")
    client, _ = make(
        lambda r: httpx.Response(401, json={"detail": "Invalid or revoked API token."})
    )
    with pytest.raises(CraError, match="CRA_TOKEN"):
        client.list_docs()


def test_audit_demo_and_file(tmp_path):
    body = {
        "project_id": "demo",
        "findings": [
            {
                "rule_id": "GCP-FW-001",
                "severity": "high",
                "resource": "fw/ssh",
                "control_ids": ["SC-7"],
                "detail": "SSH open to the internet",
            }
        ],
        "fixes": [],
    }
    client, seen = make(lambda r: httpx.Response(200, json=body))
    assert "GCP-FW-001" in client.audit("")
    assert b"use_demo_snapshot=true" in seen[0].content
    snap = tmp_path / "snap.json"
    snap.write_text('{"project_id": "p"}')
    client.audit(str(snap))
    assert b'filename="snap.json"' in seen[1].content


def test_audit_refuses_missing_or_huge_file(tmp_path):
    client, seen = make(lambda r: httpx.Response(200, json={}))
    with pytest.raises(CraError, match="not found"):
        client.audit(str(tmp_path / "nope.json"))
    big = tmp_path / "big.json"
    big.write_bytes(b" " * (2 * 1024 * 1024 + 1))
    with pytest.raises(CraError, match="2 MB"):
        client.audit(str(big))
    assert seen == []


def test_server_lists_tools_and_answers():
    pytest.importorskip("mcp")
    from cra.mcp.server import build_server

    client, _ = make(lambda r: httpx.Response(200, json=ANSWER))
    server = build_server(client)
    names = {t.name for t in asyncio.run(server.list_tools())}
    assert names == {"ask_compliance", "audit_gcp_snapshot", "list_my_documents"}
    result = asyncio.run(server.call_tool("ask_compliance", {"question": "SSH?"}))
    assert "Restrict SSH" in result.content[0].text


def test_server_needs_a_token(monkeypatch):
    pytest.importorskip("mcp")
    from cra.mcp.server import client_from_env

    monkeypatch.delenv("CRA_TOKEN", raising=False)
    with pytest.raises(SystemExit, match="CRA_TOKEN"):
        client_from_env()
