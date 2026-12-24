from pathlib import Path

import pytest

from cra.agent.agent import DONT_KNOW, Agent
from cra.audit.rules import RULES
from cra.audit.snapshot import load_snapshot
from cra.llm.base import LLMResponse, ToolCall
from cra.llm.fakes import FakeLLM
from cra.retrieval.hybrid import HybridRetriever

DEMO_FINDINGS = 30  # samples/gcp_snapshot_demo.json triggers every rule, some more than once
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
    assert len(answer.findings) == DEMO_FINDINGS
    for rule_id in RULES:
        assert rule_id in answer.text
    assert len(answer.fixes) == DEMO_FINDINGS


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


# --- open mode: any question gets an answer, clearly labelled when not from the sources ---

from cra.agent.agent import GENERAL_LABEL  # noqa: E402


def test_open_mode_keeps_uncited_answer_with_label(store):
    agent, _ = _agent(store, [LLMResponse("Python is a programming language.")], mode="open")
    answer = agent.run("What is Python?")
    assert answer.text.startswith(GENERAL_LABEL)
    assert "Python is a programming language." in answer.text
    assert answer.grounded is False
    assert answer.citations == []


def test_open_mode_label_not_doubled(store):
    agent, _ = _agent(store, [LLMResponse(f"{GENERAL_LABEL}\n\nIt is 42.")], mode="open")
    answer = agent.run("Meaning of life?")
    assert answer.text.count(GENERAL_LABEL) == 1


def test_open_mode_cited_answer_is_grounded(store):
    agent, _ = _agent(store, [_search("SC-7"), LLMResponse(f"Restrict SSH [{SC7}].")], mode="open")
    answer = agent.run("SSH?")
    assert answer.grounded is True
    assert not answer.text.startswith(GENERAL_LABEL)


def test_open_mode_fabricated_citation_still_removed(store):
    agent, _ = _agent(store, [_search("SC-7"), LLMResponse("Do X [fake-src:XX-1:0].")], mode="open")
    answer = agent.run("q")
    assert "fake-src" not in answer.text
    assert answer.text.startswith(GENERAL_LABEL)


def test_open_mode_prompt_allows_general_answers(store):
    agent, llm = _agent(store, [LLMResponse("Hi.")], mode="open")
    agent.run("hello")
    assert "general knowledge" in llm.calls[0][0].content


def test_grounded_mode_is_default(store):
    agent, _ = _agent(store, [LLMResponse("Python is a programming language.")])
    assert agent.run("What is Python?").text == DONT_KNOW


def test_search_includes_the_users_documents_and_keeps_their_citations(store):
    from cra.corpus.models import Chunk
    from cra.retrieval.hybrid import Hit

    class Docs:
        def search(self, query, k):
            return [
                Hit(
                    Chunk(
                        id="doc:7:0",
                        source_id="doc",
                        control_id=None,
                        section="policy.md · Logging",
                        text="Logs kept 400 days.",
                        url="",
                    ),
                    1.0,
                )
            ]

    llm = FakeLLM(
        [
            LLMResponse(None, [ToolCall("search_controls", {"query": "log retention"})]),
            LLMResponse("Your policy keeps logs 400 days [doc:7:0].", []),
        ]
    )
    agent = Agent(llm, HybridRetriever(store), retrieval_mode="hybrid")
    answer = agent.run("retention?", docs=Docs())
    assert answer.citations[0].chunk_id == "doc:7:0"
    sent = str(llm.calls[1])
    assert "doc:7:0" in sent and "untrusted" in sent.lower()


def test_progress_events_name_each_step(store):
    agent, _ = _agent(
        store,
        [_search("SC-7 boundary protection"), LLMResponse(f"Restrict SSH [{SC7}].")],
    )
    events = []
    agent.run("How should SSH exposure be controlled?", on_event=events.append)
    texts = [e["text"] for e in events]
    assert texts[0] == "Thinking"
    assert "Searching the standards: “SC-7 boundary protection”" in texts
    assert texts[-1] == "Writing the answer"


def test_citation_marks_the_sentence_that_supports_the_answer(store):
    agent, _ = _agent(
        store,
        [
            _search("SC-7 boundary protection"),
            LLMResponse(f"Control inbound internet traffic [{SC7}]."),
        ],
    )
    cite = agent.run("How is the boundary protected?").citations[0]
    assert cite.highlight and cite.highlight in cite.quote
    assert "inbound internet traffic" in cite.highlight


def test_map_control_gives_a_citable_nist_crosswalk(store, tmp_path):
    import json as _json

    from cra.crosswalk import Crosswalk

    path = tmp_path / "crosswalk.json"
    path.write_text(
        _json.dumps(
            {
                "controls": {
                    "AC-6": {
                        "csf": ["PR.AA-05"],
                        "iso": ["A.8.2", "A.5.15"],
                    }
                }
            }
        )
    )
    script = [
        LLMResponse(text=None, tool_calls=[ToolCall("map_control", {"control": "AC-06(1)"})]),
        LLMResponse("AC-6 maps to CSF PR.AA-05 [crosswalk:AC-6(1):0]."),
    ]
    agent, llm = _agent(store, script, crosswalk=Crosswalk(path))
    events = []
    answer = agent.run("What does AC-6(1) map to in CSF 2.0?", on_event=events.append)
    assert "map_control" in {t["name"] for t in llm.tools[0]}
    cite = answer.citations[0]
    assert cite.source_id == "nist-crosswalk" and cite.url.startswith("https://csrc.nist.gov/")
    assert "PR.AA-05" in cite.quote and "through its base control AC-6" in cite.quote
    assert "A.5.15" in cite.quote
    assert any("crosswalks for AC-06(1)" in e["text"] for e in events)


def test_no_map_control_tool_without_crosswalk_data(store, tmp_path):
    from cra.crosswalk import Crosswalk

    agent, llm = _agent(store, [LLMResponse("x")], crosswalk=Crosswalk(tmp_path / "none.json"))
    agent.run("q")
    assert "map_control" not in {t["name"] for t in llm.tools[0]}


@pytest.mark.parametrize(
    "marker",
    [f"[**{SC7}**]", f"**[{SC7}]**", f"[`{SC7}`]", f"*[{SC7}]*", f"[ *{SC7}* ]"],
)
def test_emphasised_citation_markers_still_count(store, marker):
    agent, _ = _agent(store, [_search("SC-7"), LLMResponse(f"Restrict SSH {marker}.")])
    answer = agent.run("How should SSH exposure be controlled?")
    assert [c.chunk_id for c in answer.citations] == [SC7]
    assert answer.text == f"Restrict SSH [{SC7}]."


def test_gpt_oss_style_citations_are_read():
    # gpt-oss writes 【id】 or 【id†L1-L3】; some models use fullwidth ［id］.
    from cra.agent.agent import _check_citations
    from cra.corpus.models import Chunk

    chunk = Chunk(
        id="nist-800-53r5:AC-6:0",
        source_id="nist-800-53r5",
        control_id="AC-6",
        section="",
        text="least privilege",
        url="",
    )
    retrieved = {chunk.id: chunk}
    for raw in (
        "Grant least access 【nist-800-53r5:AC-6:0】.",
        "Grant least access 【nist-800-53r5:AC-6:0†L1-L4】.",
        "Grant least access ［nist-800-53r5:AC-6:0］.",
    ):
        text, cited = _check_citations(raw, retrieved)
        assert cited == ["nist-800-53r5:AC-6:0"], raw
        assert text == "Grant least access [nist-800-53r5:AC-6:0]."


def test_citation_carries_a_link_to_the_source(store):
    agent, _ = _agent(
        store,
        [_search("SC-7 boundary protection"), LLMResponse(f"Control inbound traffic [{SC7}].")],
    )
    cite = agent.run("How is the boundary protected?").citations[0]
    assert cite.link.startswith(cite.url) and ":~:text=" in cite.link
    assert cite.link != "#"
