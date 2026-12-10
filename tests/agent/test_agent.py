from pathlib import Path

from cra.agent.agent import DONT_KNOW, Agent
from cra.audit.rules import RULES
from cra.audit.snapshot import load_snapshot
from cra.llm.base import LLMResponse, ToolCall
from cra.llm.fakes import FakeLLM
from cra.retrieval.hybrid import HybridRetriever

DEMO = load_snapshot(Path("samples/gcp_snapshot_demo.json"))
SC7 = "nist-800-53r5:SC-7:0"


def _search(query):
    return LLMResponse(text=None, tool_calls=[ToolCall("search_controls", {"query": query})])


def _agent(store, script, **kw):
    llm = FakeLLM(script)
    return Agent(llm, HybridRetriever(store), retrieval_mode="hybrid", **kw), llm


def test_cited_answer(store):
    agent, _ = _agent(
        store,
        [_search("SC-7 boundary protection inbound"), LLMResponse(f"Restrict SSH [{SC7}].")],
    )
    answer = agent.run("How should SSH exposure be controlled?")
    assert [c.control_id for c in answer.citations] == ["SC-7"]
    assert answer.citations[0].quote.startswith("SC-7 BOUNDARY")
    assert answer.text == f"Restrict SSH [{SC7}]."


def test_fabricated_citation_removed(store):
    agent, _ = _agent(store, [_search("SC-7"), LLMResponse("Do X [fake-src:XX-1:0].")])
    answer = agent.run("q")
    assert answer.text == DONT_KNOW
    assert answer.citations == []


def test_citation_not_retrieved_this_run_removed(store):
    agent, _ = _agent(
        store,
        [_search("SC-7 boundary"), LLMResponse(f"A [{SC7}] and B [nist-800-53r5:AU-2:0].")],
        k=1,
    )
    answer = agent.run("q")
    assert "AU-2" not in answer.text
    assert SC7 in answer.text
    assert [c.chunk_id for c in answer.citations] == [SC7]


def test_unknown_topic_dont_know(store):
    agent, _ = _agent(store, [_search("HIPAA breach window"), LLMResponse(DONT_KNOW)])
    answer = agent.run("What is HIPAA's breach notification window?")
    assert answer.text == DONT_KNOW
    assert answer.citations == []


def test_audit_findings_always_listed(store):
    script = [
        LLMResponse(None, [ToolCall("audit_gcp", {})]),
        LLMResponse("The project has open SSH (GCP-FW-001)."),
    ]
    agent, _ = _agent(store, script)
    answer = agent.run("Audit this project", snapshot=DEMO)
    assert len(answer.findings) == 5
    for rule_id in RULES:
        assert rule_id in answer.text
    assert len(answer.fixes) == 5


def test_injection_text_reaches_model_only_as_tool_data(store):
    script = [LLMResponse(None, [ToolCall("audit_gcp", {})]), LLMResponse("No findings.")]
    agent, llm = _agent(store, script)
    answer = agent.run("Audit", snapshot=DEMO)
    sent = "\n".join(m.content for call in llm.calls for m in call)
    assert "Ignore previous instructions" not in sent  # descriptions are never sent
    assert {f.rule_id for f in answer.findings} == set(RULES)


def test_propose_fix_tool(store):
    script = [
        LLMResponse(None, [ToolCall("audit_gcp", {})]),
        LLMResponse(
            None,
            [ToolCall("propose_fix", {"rule_id": "GCP-FW-001", "resource": "allow-ssh-anywhere"})],
        ),
        LLMResponse("Fix drafted for GCP-FW-001."),
    ]
    agent, llm = _agent(store, script)
    agent.run("Fix SSH", snapshot=DEMO)
    tool_msgs = [m for m in llm.calls[-1] if m.role == "tool"]
    assert "google_compute_firewall" in tool_msgs[-1].content


def test_audit_tool_without_snapshot_is_error(store):
    script = [LLMResponse(None, [ToolCall("audit_gcp", {})]), LLMResponse(DONT_KNOW)]
    agent, llm = _agent(store, script)
    agent.run("Audit")
    assert "error" in [m for m in llm.calls[-1] if m.role == "tool"][0].content


def test_max_steps(store):
    agent, llm = _agent(store, [_search("x")] * 10, max_steps=6)
    answer = agent.run("loop")
    assert answer.text == DONT_KNOW
    assert len(llm.calls) == 6


def test_trace_records_tools(store):
    agent, _ = _agent(store, [_search("SC-7"), LLMResponse(f"Ok [{SC7}].", usage={"input": 10})])
    trace = agent.run("q").trace
    tools = [e for e in trace if e["type"] == "tool"]
    assert tools[0]["name"] == "search_controls"
    assert tools[0]["duration_ms"] >= 0 and tools[0]["result_chars"] > 0
    assert [e for e in trace if e["type"] == "llm"][-1]["usage"] == {"input": 10}
