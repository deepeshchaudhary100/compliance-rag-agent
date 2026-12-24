import base64
import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from cra.agent.agent import AgentAnswer, Citation
from cra.api.app import create_app
from cra.config import Settings
from cra.llm.base import LLMUnavailable

DEMO_FINDINGS = 30  # samples/gcp_snapshot_demo.json triggers every rule, some more than once
DEMO = Path("samples/gcp_snapshot_demo.json").read_text()


class FakeStore:
    def __init__(self, ready=True):
        self.ready = ready

    def is_ready(self):
        return self.ready


class FakeAgent:
    def __init__(self, error=None):
        self.error = error
        self.calls = []

    def run(self, question, snapshot=None):
        self.calls.append((question, snapshot))
        if self.error:
            raise self.error
        cite = Citation(chunk_id="s:SC-7:0", source_id="s", control_id="SC-7", url="u", quote="q")
        return AgentAnswer(text="ok [s:SC-7:0]", citations=[cite], findings=[], fixes=[], trace=[])


def _client(agent=None, ready=True, **settings):
    s = Settings(_env_file=None, **{"allow_anonymous": True, **settings})
    agent = agent or FakeAgent()
    return TestClient(create_app(settings=s, store=FakeStore(ready), agent_factory=lambda: agent))


def _auth(user, pw):
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()}


def test_healthz_not_ready():
    r = _client(ready=False).get("/healthz")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "index_ready": False}


def test_chat_index_not_ready_503():
    r = _client(ready=False).post("/api/chat", json={"question": "hi"})
    assert r.status_code == 503
    assert "Index not built; run make ingest" in r.text


def test_chat_ok_has_request_id():
    r = _client().post("/api/chat", json={"question": "least privilege?"})
    assert r.status_code == 200
    body = r.json()
    assert body["citations"][0]["control_id"] == "SC-7"
    assert body["request_id"] == r.headers["X-Request-ID"]


def test_chat_with_demo_snapshot_passes_snapshot():
    agent = FakeAgent()
    _client(agent).post("/api/chat", json={"question": "audit", "use_demo_snapshot": True})
    assert agent.calls[0][1].project_id == "demo-payments-prod"


def test_chat_with_bad_inline_snapshot_400():
    r = _client().post("/api/chat", json={"question": "audit", "snapshot": {"firewall_rules": 5}})
    assert r.status_code == 400
    assert "firewall_rules" in r.json()["detail"]


def test_llm_unavailable_503():
    r = _client(FakeAgent(error=LLMUnavailable("429"))).post("/api/chat", json={"question": "x"})
    assert r.status_code == 503
    assert "The model is rate-limited, try again in a minute" in r.text


def test_audit_demo():
    r = _client(ready=False).post("/api/audit", data={"use_demo_snapshot": "true"})
    assert r.status_code == 200
    assert len(r.json()["findings"]) == DEMO_FINDINGS
    assert len(r.json()["fixes"]) == DEMO_FINDINGS


def test_audit_upload_ok():
    r = _client().post("/api/audit", files={"file": ("s.json", DEMO, "application/json")})
    assert r.status_code == 200
    assert len(r.json()["findings"]) == DEMO_FINDINGS


def test_bad_snapshot_400():
    r = _client().post("/api/audit", files={"file": ("s.json", "{not json", "application/json")})
    assert r.status_code == 400
    assert "not valid JSON" in r.json()["detail"]


def test_audit_without_input_400():
    assert _client().post("/api/audit").status_code == 400


def test_upload_too_large_413():
    big = json.dumps({"project_id": "p", "pad": "x" * (2 * 1024 * 1024 + 1)})
    r = _client().post("/api/audit", files={"file": ("s.json", big, "application/json")})
    assert r.status_code == 413


def test_auth_required_when_configured():
    c = _client(basic_auth_user="deepesh", basic_auth_password="s3cret")
    assert c.post("/api/chat", json={"question": "x"}).status_code == 401
    assert c.get("/").status_code == 200  # the page is public; the API is not
    ok = c.post("/api/chat", json={"question": "x"}, headers=_auth("deepesh", "s3cret"))
    assert ok.status_code == 200
    bad = c.post("/api/chat", json={"question": "x"}, headers=_auth("deepesh", "nope"))
    assert bad.status_code == 401
    assert c.get("/healthz").status_code == 200


def test_rate_limit():
    c = _client(rate_limit="2/minute")
    codes = [c.post("/api/chat", json={"question": "x"}).status_code for _ in range(3)]
    assert codes == [200, 200, 429]


@pytest.mark.parametrize("question", ["", "x" * 2001])
def test_question_length_422(question):
    assert _client().post("/api/chat", json={"question": question}).status_code == 422


def test_ui_served():
    r = _client().get("/")
    assert r.status_code == 200
    assert "Compliance RAG Agent" in r.text


def test_page_and_static_files_are_revalidated_so_a_deploy_reaches_ios_safari():
    c = _client()
    page = c.get("/")
    assert page.headers["cache-control"] == "no-cache"
    m = re.search(r'href="(/static/styles\.css\?v=[0-9a-f]{10})"', page.text)
    assert m, "styles.css is linked with a content-hash version"
    assert re.search(r'src="/static/app\.js\?v=[0-9a-f]{10}"', page.text)
    css = c.get(m.group(1))
    assert css.status_code == 200 and css.headers["cache-control"] == "no-cache"
    assert (
        c.get("/static/styles.css", headers={"If-None-Match": css.headers["etag"]}).status_code
        == 304
    )


def test_basic_auth_only_prompts_browser_for_chat():
    # No sign-in providers configured: the owner must still be able to use the UI.
    c = _client(basic_auth_user="deepesh", basic_auth_password="s3cret")
    r = c.post("/api/chat", json={"question": "x"})
    assert r.status_code == 401
    assert r.headers.get("www-authenticate") == "Basic"
    assert "not configured" not in r.json()["detail"]


def test_audit_accepts_terraform_show_json_and_returns_the_converted_snapshot():
    tf = Path("samples/terraform_show_demo.json").read_text()
    r = _client().post("/api/audit", files={"file": ("plan.json", tf, "application/json")})
    assert r.status_code == 200
    body = r.json()
    assert body["project_id"] == "demo-tf"
    assert body["snapshot"]["firewall_rules"][0]["name"] == "allow-ssh-anywhere"
    assert "GCP-SQL-002" in {f["rule_id"] for f in body["findings"]}


def test_audit_accepts_a_cloud_asset_export():
    ndjson = Path("samples/gcp_asset_export_demo.jsonl").read_text()
    r = _client().post(
        "/api/audit", files={"file": ("assets.jsonl", ndjson, "application/x-ndjson")}
    )
    assert r.status_code == 200 and r.json()["project_id"] == "demo-assets"


def _with_crosswalk(tmp_path):
    (tmp_path / "crosswalk.json").write_text(
        '{"controls": {"AC-6": {"csf": ["PR.AA-05"], "iso": ["A.8.2"]}}}'
    )
    return _client(ready=False, data_dir=tmp_path)


def test_audit_response_carries_nist_crosswalks_for_finding_controls(tmp_path):
    body = _with_crosswalk(tmp_path).post("/api/audit", data={"use_demo_snapshot": "true"}).json()
    assert body["crosswalk"]["AC-6"]["csf"] == ["PR.AA-05"]
    assert "PCI 7.2.2" not in body["crosswalk"]  # only SP 800-53 ids are looked up


def test_crosswalk_endpoint(tmp_path):
    c = _with_crosswalk(tmp_path)
    assert c.get("/api/crosswalk/AC-06").json()["iso"] == ["A.8.2"]
    assert c.get("/api/crosswalk/AC-6(2)").json()["via"] == "AC-6"
    assert c.get("/api/crosswalk/ZZ-1").status_code == 404


def test_chat_crosswalk_covers_cited_nist_controls_only(tmp_path):
    class NistAgent(FakeAgent):
        def run(self, question, snapshot=None):
            nist = Citation(
                chunk_id="nist-800-53r5:AC-6:0",
                source_id="nist-800-53r5",
                control_id="AC-6",
                url="u",
                quote="q",
            )
            other = Citation(
                chunk_id="s:AC-6:0", source_id="s", control_id="AC-6", url="u", quote="q"
            )
            return AgentAnswer(text="t", citations=[nist, other], findings=[], fixes=[], trace=[])

    (tmp_path / "crosswalk.json").write_text(
        '{"controls": {"AC-6": {"csf": ["PR.AA-05"], "iso": []}}}'
    )
    c = _client(agent=NistAgent(), data_dir=tmp_path)
    body = c.post("/api/chat", json={"question": "least privilege?"}).json()
    assert body["crosswalk"] == {
        "AC-6": {"control": "AC-6", "csf": ["PR.AA-05"], "iso": [], "via": None}
    }


def test_quality_reports_the_committed_eval_until_the_vm_has_its_own(tmp_path):
    c = _client(ready=False, data_dir=tmp_path)
    body = c.get("/api/quality").json()
    assert 0 < body["recall_at_5"] <= 1 and body["injection_total"] >= 1
    (tmp_path / "eval").mkdir()
    newer = json.loads(Path("eval/results.json").read_text())
    newer["retrieval"]["hybrid_rerank"]["recall_at_5"] = 0.91
    newer["run"] = "2026-12-20T00:00:00Z"
    (tmp_path / "eval" / "results.json").write_text(json.dumps(newer))
    assert c.get("/api/quality").json()["recall_at_5"] == 0.91
    newer["dense_fallbacks"] = 3  # not a valid baseline: ignored
    (tmp_path / "eval" / "results.json").write_text(json.dumps(newer))
    assert c.get("/api/quality").json()["recall_at_5"] != 0.91


def test_eval_results_serve_the_servers_valid_run_whole(tmp_path):
    c = _client(ready=False, data_dir=tmp_path)
    assert c.get("/api/eval/results").status_code == 404  # committed results are not served
    (tmp_path / "eval").mkdir()
    run = json.loads(Path("eval/results.json").read_text())
    run["run"] = "2026-12-23T23:54:26+00:00"
    (tmp_path / "eval" / "results.json").write_text(json.dumps(run))
    (tmp_path / "eval" / "results.md").write_text("# Eval results\n")
    body = c.get("/api/eval/results").json()
    assert body["json"] == run and body["markdown"] == "# Eval results\n"
    run["dense_fallbacks"] = 2  # not a valid baseline
    (tmp_path / "eval" / "results.json").write_text(json.dumps(run))
    assert c.get("/api/eval/results").status_code == 404


def test_examples_carry_crosswalks_for_their_cited_nist_controls(tmp_path):
    cite = {"chunk_id": "nist-800-53r5:AC-6:0", "source_id": "nist-800-53r5", "control_id": "AC-6"}
    (tmp_path / "examples.json").write_text(
        json.dumps([{"question": "q", "text": "t", "citations": [cite]}])
    )
    (tmp_path / "crosswalk.json").write_text(
        '{"controls": {"AC-6": {"csf": ["PR.AA-05"], "iso": []}}}'
    )
    ex = _client(ready=False, data_dir=tmp_path).get("/api/examples").json()
    assert ex[0]["crosswalk"]["AC-6"]["csf"] == ["PR.AA-05"]


def test_stats_give_the_intro_live_numbers(tmp_path):
    (tmp_path / "crosswalk.json").write_text(
        '{"controls": {"AC-6": {"csf": [], "iso": []}, "AC-2": {"csf": [], "iso": []}}}'
    )
    store = FakeStore(True)
    store.source_counts = lambda: {
        "nist-800-53r5": {"chunks": 2452, "with_control": 2400},
        "pci-dss-v4": {"chunks": 764, "with_control": 700},
    }
    s = Settings(_env_file=None, allow_anonymous=True, data_dir=tmp_path)
    c = TestClient(create_app(settings=s, store=store, agent_factory=lambda: FakeAgent()))
    body = c.get("/api/stats").json()
    assert body["chunks"] == 3216 and body["sources"]["pci-dss-v4"] == 764
    assert body["rules"] == 30 and body["crosswalk_controls"] == 2
    assert body["eval"]["recall_at_5"] > 0


def test_stats_without_an_index():
    body = _client(ready=False).get("/api/stats").json()
    assert body["chunks"] == 0 and body["sources"] == {}


def test_audit_upload_of_a_checkov_report():
    report = Path("tests/audit/fixtures/scanners/checkov.json").read_text()
    r = _client().post("/api/audit", files={"file": ("checkov.json", report, "application/json")})
    assert r.status_code == 200
    body = r.json()
    ssh = next(f for f in body["findings"] if f["rule_id"] == "CKV_GCP_2")
    assert ssh["tool"] == "checkov" and ssh["same_as"] == "GCP-FW-001"
    assert len(body["fixes"]) == len(body["findings"]) == 13
