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
    assert names == {
        "ask_compliance",
        "audit_gcp_snapshot",
        "list_my_documents",
        "map_control",
        "list_sources",
    }
    result = asyncio.run(server.call_tool("ask_compliance", {"question": "SSH?"}))
    assert "Restrict SSH" in result.content[0].text


def test_server_needs_a_token(monkeypatch):
    pytest.importorskip("mcp")
    from cra.mcp.server import client_from_env

    monkeypatch.delenv("CRA_TOKEN", raising=False)
    with pytest.raises(SystemExit, match="CRA_TOKEN"):
        client_from_env()


CROSSWALK = {"control": "SC-7(4)", "csf": ["PR.IR-01"], "iso": ["A.8.20", "A.8.22"], "via": "SC-7"}
STATS = {
    "chunks": 1234,
    "sources": {"pci-dss-v4": 400, "nist-800-53r5": 834},
    "rules": 30,
    "crosswalk_controls": 1012,
    "eval": {
        "run": "2026-12-24",
        "recall_at_5": 0.9,
        "faithfulness": 0.95,
        "citation_accuracy": 1.0,
        "refuses_unanswerable": 0.8,
        "injection_passed": 9,
        "injection_total": 10,
    },
}


def test_map_control_calls_the_crosswalk_and_formats_it():
    client, seen = make(lambda r: httpx.Response(200, json=CROSSWALK))
    text = client.map_control(" sc-7(4) ")
    assert seen[0].method == "GET"
    assert seen[0].url.path == "/api/crosswalk/sc-7(4)"
    assert seen[0].headers["authorization"] == "Bearer cra_secret"
    assert "NIST CSF 2.0: PR.IR-01" in text
    assert "ISO/IEC 27001:2022: A.8.20, A.8.22" in text
    assert "base control SC-7" in text


def test_map_control_cannot_leave_the_crosswalk_path():
    client, seen = make(lambda r: httpx.Response(404, json={"detail": "No NIST mapping"}))
    with pytest.raises(CraError, match="404: No NIST mapping"):
        client.map_control("../tokens")
    assert seen[0].url.raw_path == b"/api/crosswalk/..%2Ftokens"
    with pytest.raises(CraError, match="control ID"):
        client.map_control("  ")
    assert len(seen) == 1


def test_stats_lists_sources_and_eval():
    client, seen = make(lambda r: httpx.Response(200, json=STATS))
    text = client.stats()
    assert seen[0].url.path == "/api/stats"
    assert text.startswith("Indexed: 2 sources, 1,234 passages. Audit rules: 30.")
    assert "recall@5 0.90" in text and "prompt-injection cases passed 9/10" in text
    assert text.index("- nist-800-53r5: 834") < text.index("- pci-dss-v4: 400")


def test_stats_before_the_index_is_ready():
    empty = {"chunks": 0, "sources": {}, "rules": 30, "crosswalk_controls": 0, "eval": None}
    client, _ = make(lambda r: httpx.Response(200, json=empty))
    text = client.stats()
    assert "index is not ready" in text and "No evaluation results yet" in text


def test_audit_shows_scanner_results_and_crosswalk(tmp_path):
    body = {
        "project_id": "",
        "findings": [
            {
                "rule_id": "CKV_GCP_2",
                "severity": "high",
                "resource": "google_compute_firewall.ssh",
                "control_ids": ["SC-7"],
                "detail": "Ensure SSH is not open to the internet",
                "tool": "checkov",
                "same_as": "GCP-FW-001",
                "url": "https://docs.example/ckv_gcp_2",
            }
        ],
        "fixes": [],
        "crosswalk": {"SC-7": {"control": "SC-7", "csf": ["PR.IR-01"], "iso": ["A.8.20"]}},
    }
    client, seen = make(lambda r: httpx.Response(200, json=body))
    report = tmp_path / "checkov.json"
    report.write_text('{"check_type": "terraform", "results": {"failed_checks": []}}')
    text = client.audit(str(report))
    assert b'filename="checkov.json"' in seen[0].content
    assert text.startswith("1 findings for this file:")
    assert "Checkov CKV_GCP_2 on google_compute_firewall.ssh" in text
    assert "same check as native rule GCP-FW-001" in text
    assert "SC-7: CSF 2.0 PR.IR-01; ISO/IEC 27001:2022 A.8.20" in text


def test_audit_tool_description_names_the_scanners():
    pytest.importorskip("mcp")
    from cra.mcp.server import build_server

    client, _ = make(lambda r: httpx.Response(200, json={}))
    tools = {t.name: t for t in asyncio.run(build_server(client).list_tools())}
    assert "Checkov" in tools["audit_gcp_snapshot"].description
    assert "Trivy" in tools["audit_gcp_snapshot"].description
    for name in ("map_control", "list_sources", "audit_gcp_snapshot"):
        assert "no daily question quota" in tools[name].description


def me_body(**user):
    base = {
        "id": 1,
        "email": "asha@example.com",
        "status": "approved",
        "daily_limit": 10,
        "remaining": 7,
        "needs_consent": False,
    }
    return {"user": {**base, **user}, "providers": ["google"]}


def routes(me, stats=STATS):
    def handler(request: httpx.Request):
        if request.url.path == "/api/me":
            return me if isinstance(me, httpx.Response) else httpx.Response(200, json=me)
        return httpx.Response(200, json=stats)

    return handler


def test_check_passes_with_a_good_token(capsys):
    from cra.mcp.server import check

    client, seen = make(routes(me_body()))
    assert check(client, "https://rag.example") == 0
    out = capsys.readouterr().out
    assert "OK: token accepted for asha@example.com; 7 of 10 questions left today." in out
    assert "OK: Indexed: 2 sources" in out
    assert seen[0].headers["authorization"] == "Bearer cra_secret"


def test_check_says_no_limit_for_an_unlimited_account(capsys):
    """/api/me sends daily_limit null (and remaining null) for an account with no limit."""
    from cra.mcp.server import check

    client, _ = make(routes(me_body(daily_limit=None, remaining=None)))
    assert check(client, "https://rag.example") == 0
    out = capsys.readouterr().out
    assert "token accepted for asha@example.com; no daily question limit." in out
    assert "None" not in out


@pytest.mark.parametrize(
    ("me", "message"),
    [
        (httpx.Response(401, json={"detail": "Invalid or revoked API token."}), "CRA_TOKEN"),
        ({"user": None, "providers": []}, "did not recognise the token"),
        (me_body(status="pending"), "whose access is pending"),
        (me_body(needs_consent=True), "accept the updated Terms"),
    ],
)
def test_check_fails_clearly(capsys, me, message):
    from cra.mcp.server import check

    client, _ = make(routes(me))
    assert check(client, "https://rag.example") == 1
    out = capsys.readouterr().out
    assert "FAIL" in out and message in out


def test_check_flag_exits_with_the_result(monkeypatch):
    from cra.mcp import server

    monkeypatch.setenv("CRA_TOKEN", "cra_x")
    monkeypatch.setattr(server, "check", lambda client, url: 3)
    with pytest.raises(SystemExit) as exc:
        server.main(["--check"])
    assert exc.value.code == 3
