"""Repeated questions are served from the cache without using quota; usage is visible."""

import base64
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from cra.access.oauth import Identity
from cra.access.store import AccessStore
from cra.agent.agent import AgentAnswer
from cra.api.app import create_app
from cra.config import Settings
from tests.api.test_access_flow import OWNER, VERSION, FakeOAuth, Mail

ADMIN = {"Authorization": "Basic " + base64.b64encode(b"admin:pw").decode()}


class Store:
    def __init__(self):
        self.v = "v1"

    def is_ready(self):
        return True

    def version(self):
        return self.v

    def source_counts(self):
        return {"nist-800-53r5": {"chunks": 120, "with_control": 118}}


class CountingAgent:
    def __init__(self):
        self.calls = 0

    def run(self, question, snapshot=None, **kw):
        self.calls += 1
        trace = [{"type": "llm", "model": "m1", "usage": {"input_tokens": 10, "output_tokens": 5}}]
        return AgentAnswer(
            text=f"answer {self.calls}", citations=[], findings=[], fixes=[], trace=trace
        )


@pytest.fixture
def env(tmp_path):
    s = Settings(
        _env_file=None,
        data_dir=tmp_path,
        basic_auth_user="admin",
        basic_auth_password="pw",
        owner_email=OWNER,
        session_secret="test-secret",
        public_url="https://rag.example",
        terms_version=VERSION,
        default_daily_limit=1,
        admin_owner_session=False,  # owner gate: tests/api/test_access_flow.py
        model_chain="gemini:m1,gemini:gemma",
        batch_model_chain="gemini:strong,gemini:m1,gemini:gemma",
        eval_reserve_model="gemini:gemma",
        chat_timeout_s=1.0,
    )
    access = AccessStore(tmp_path / "app.db", owner_email=OWNER, default_limit=1)
    oauth, agent, store = FakeOAuth(), CountingAgent(), Store()
    app = create_app(
        settings=s,
        store=store,
        agent_factory=lambda: agent,
        access_store=access,
        mailer=Mail(),
        oauth=oauth,
    )
    oauth.next = Identity("google", "a", "asha@example.com", "Asha", None)
    c = TestClient(app, base_url="https://rag.example")
    c.get(f"/auth/google/login?accept={VERSION}")
    access.update_user(c.get("/api/me").json()["user"]["id"], status="approved")
    return c, agent, store, app


def test_repeat_question_is_cached_and_free(env):
    c, agent, *_ = env
    first = c.post("/api/chat", json={"question": "What is SC-7?"}).json()
    assert first["remaining"] == 0 and not first.get("cached")
    again = c.post("/api/chat", json={"question": "what is sc-7"})
    assert again.status_code == 200  # served even though the daily limit is used up
    assert again.json()["text"] == "answer 1" and again.json()["cached"] is True
    assert again.json()["remaining"] == 0
    assert agent.calls == 1
    assert c.post("/api/chat", json={"question": "Something new"}).status_code == 429


def test_rebuilt_index_invalidates_the_cache(env):
    c, agent, store, _ = env
    admin = TestClient(c.app, base_url="https://rag.example", headers=ADMIN)
    admin.post("/api/chat", json={"question": "q"})
    store.v = "v2"
    assert admin.post("/api/chat", json={"question": "q"}).json()["text"] == "answer 2"


def test_snapshot_questions_are_not_cached(env):
    c, agent, _, app = env
    admin = TestClient(app, base_url="https://rag.example", headers=ADMIN)
    for _ in range(2):
        admin.post("/api/chat", json={"question": "audit it", "use_demo_snapshot": True})
    assert agent.calls == 2


def test_metrics_and_usage_need_admin(env):
    c, _, _, app = env
    admin = TestClient(app, base_url="https://rag.example", headers=ADMIN)
    admin.post("/api/chat", json={"question": "q"})
    admin.post("/api/chat", json={"question": "q"})
    assert TestClient(app).get("/metrics").status_code == 401
    text = admin.get("/metrics").text
    assert 'cra_chat_requests_total{outcome="answered"} 1' in text
    assert 'cra_chat_requests_total{outcome="cached"} 1' in text
    assert 'cra_llm_tokens_total{model="m1",direction="input"} 10' in text
    page = admin.get("/admin/usage")
    assert page.status_code == 200 and "m1" in page.text


def test_usage_page_shows_model_chain_status(env, tmp_path):

    import time

    from cra.ops.store import CooldownStore

    c, _, _, app = env
    CooldownStore(tmp_path / "ops.db").set("gemini:m1", time.time() + 7200, "429 per day")
    admin = TestClient(app, base_url="https://rag.example", headers=ADMIN)
    page = admin.get("/admin/usage").text
    assert "Model chain" in page and "gemini:m1" in page
    assert "sitting out, back in 1 h" in page and "429 per day" in page
    # One table of every model, saying what each is used for right now.
    assert "gemini:strong" in page and page.count("429 per day") == 1
    assert "Used for now" in page
    assert "reserved for eval and examples" in page  # no valid eval yet: chat steps aside
    assert "user chat (until the eval is done) + eval" in page  # gemma, the reserve


def test_usage_page_shows_the_latest_eval(env, tmp_path):
    c, _, _, app = env
    admin = TestClient(app, base_url="https://rag.example", headers=ADMIN)
    assert "No eval results yet" in admin.get("/admin/usage").text
    (tmp_path / "eval").mkdir()
    (tmp_path / "eval" / "results.md").write_text("# Eval results\n| recall@5 | <b>90%</b> |")
    (tmp_path / "eval" / "run-requested").touch()
    page = admin.get("/admin/usage").text
    assert "Latest eval" in page and "recall@5" in page
    assert "&lt;b&gt;90%&lt;/b&gt;" in page  # shown as text, not HTML
    assert "queued for the next run" in page


def test_usage_page_shows_eval_progress(env, tmp_path):
    import json

    c, _, _, app = env
    (tmp_path / "eval").mkdir()
    (tmp_path / "eval" / "running").touch()
    lines = [{"key": "retrieval\thybrid_rerank", "rec": {}}] + [
        {"key": f"hybrid_rerank\tq{i}", "rec": {}} for i in range(7)
    ]
    (tmp_path / "eval" / "checkpoint.jsonl").write_text(
        "\n".join(json.dumps(x) for x in lines) + "\n"
    )
    admin = TestClient(app, base_url="https://rag.example", headers=ADMIN)
    page = admin.get("/admin/usage").text
    assert "Eval running now" in page and "7 questions scored" in page
    (tmp_path / "eval" / "running").unlink()
    page = admin.get("/admin/usage").text
    assert "Eval paused" in page and "7 questions scored" in page


def test_usage_page_lists_indexed_sources(env):
    c, store, _, app = env
    admin = TestClient(app, base_url="https://rag.example", headers=ADMIN)
    page = admin.get("/admin/usage").text
    assert "Indexed sources" in page and "nist-800-53r5" in page and "120" in page
    # A golden-set source with no chunks is called out: it cannot be found at all.
    assert "pci-dss-v4" in page and "not in the index" in page
    # "none" marks the unanswerable questions; it is not a source to upload.
    assert "<td>none</td>" not in page


def test_uploaded_source_waits_for_the_index_instead_of_asking_again(env, tmp_path):
    _, _, _, app = env
    admin = TestClient(app, base_url="https://rag.example", headers=ADMIN)
    raw = tmp_path / "raw"
    raw.mkdir(exist_ok=True)
    (raw / "rbi-pa.pdf").write_bytes(b"%PDF-1.7\n" + b"x" * 50)
    page = admin.get("/admin/usage").text
    row = page[page.index("<td>rbi-pa</td>") :].split("</tr>", 1)[0]
    assert "uploaded, waiting to be indexed" in row and "rbi-pa.pdf" in row
    assert "Upload its PDF" not in row
    # A source with no file on the server still asks for one.
    other = page[page.index("<td>rbi-dpsc</td>") :].split("</tr>", 1)[0]
    assert "not in the index" in other


def test_owner_uploads_a_missing_source_pdf_and_a_reindex_is_requested(env, tmp_path):
    c, _, _, app = env
    admin = TestClient(app, base_url="https://rag.example", headers=ADMIN)
    pdf = b"%PDF-1.7\n" + b"x" * 100
    r = admin.post("/admin/sources/pci-dss-v4", files={"file": ("pci.pdf", pdf, "application/pdf")})
    assert r.status_code == 200, r.text
    assert (tmp_path / "raw" / "pci-dss-v4.pdf").read_bytes() == pdf
    assert (tmp_path / "raw" / "reindex-requested").exists()
    # Listed once for cra-ops backup, however often it is uploaded.
    admin.post("/admin/sources/pci-dss-v4", files={"file": ("pci.pdf", pdf, "application/pdf")})
    admin.post("/admin/sources/rbi-itgrcap", files={"file": ("r.pdf", pdf, "application/pdf")})
    listed = (tmp_path / "raw" / ".uploaded").read_text().split()
    assert listed == ["pci-dss-v4.pdf", "rbi-itgrcap.pdf"]


def test_source_upload_refuses_non_pdf_and_unknown_sources(env, tmp_path):
    c, _, _, app = env
    admin = TestClient(app, base_url="https://rag.example", headers=ADMIN)
    html = b"<!DOCTYPE html><html></html>"
    assert (
        admin.post(
            "/admin/sources/rbi-itgrcap", files={"file": ("x.pdf", html, "application/pdf")}
        ).status_code
        == 400
    )
    assert admin.post(
        "/admin/sources/../../etc", files={"file": ("x.pdf", b"%PDF-1", "application/pdf")}
    ).status_code in (400, 404)
    assert (
        admin.post(
            "/admin/sources/not-a-source", files={"file": ("x.pdf", b"%PDF-1", "application/pdf")}
        ).status_code
        == 400
    )


def test_source_upload_needs_admin(env):
    c, _, _, app = env
    r = c.post("/admin/sources/pci-dss-v4", files={"file": ("x.pdf", b"%PDF-1", "application/pdf")})
    assert r.status_code in (401, 403)


def test_usage_page_shows_index_build_progress(env, tmp_path):
    import json

    c, _, _, app = env
    idx = tmp_path / "index"
    idx.mkdir(exist_ok=True)
    (idx / "progress.json").write_text(json.dumps({"embedded": 300, "total": 764}))
    admin = TestClient(app, base_url="https://rag.example", headers=ADMIN)
    page = admin.get("/admin/usage").text
    assert "Embed and index" in page and "300 of 764" in page


def test_owner_can_start_a_reindex_now(env, tmp_path):
    c, _, _, app = env
    import json as _json

    (tmp_path / "index").mkdir(exist_ok=True)
    (tmp_path / "index" / "progress.json").write_text(
        _json.dumps({"embedded": 5, "total": 9, "updated_at": "2026-12-14T00:00:00+00:00"})
    )
    admin = TestClient(app, base_url="https://rag.example", headers=ADMIN)
    assert "action='/admin/reindex'" in admin.get("/admin/usage").text
    assert TestClient(app, base_url="https://rag.example").post("/admin/reindex").status_code in (
        401,
        403,
    )
    assert not (tmp_path / "raw" / "reindex-requested").exists()
    r = admin.post("/admin/reindex", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/admin/usage")
    assert (tmp_path / "raw" / "reindex-requested").exists()


def test_owner_can_start_the_eval_now(env, tmp_path):
    c, _, _, app = env
    admin = TestClient(app, base_url="https://rag.example", headers=ADMIN)
    page = admin.get("/admin/usage").text
    # Both actions are always on the page, not only while the index is partly built.
    assert "action='/admin/reindex'" in page and "action='/admin/eval'" in page
    assert TestClient(app, base_url="https://rag.example").post("/admin/eval").status_code in (
        401,
        403,
    )
    r = admin.post("/admin/eval", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/admin/usage")
    assert (tmp_path / "eval" / "run-requested").exists()  # makes it due
    assert (tmp_path / "eval" / "start-now").exists()  # wakes the service now


def _page(app):
    return TestClient(app, base_url="https://rag.example", headers=ADMIN).get("/admin/usage").text


def _button(page, action):
    form = page[page.index(f"action='{action}'") :]
    return form[: form.index("</form>")]


def test_only_the_current_step_is_clickable_index_first(env, tmp_path):
    import json as _json

    c, _, _, app = env
    (tmp_path / "index").mkdir(exist_ok=True)
    (tmp_path / "index" / "progress.json").write_text(
        _json.dumps({"embedded": 3375, "total": 3438, "updated_at": "2026-12-14T00:00:00+00:00"})
    )
    (tmp_path / "index" / "partial.json").write_text('{"indexed": 3375, "total": 3438}')
    page = _page(app)
    assert "3375 of 3438" in page
    assert "disabled" not in _button(page, "/admin/reindex")
    assert "disabled" in _button(page, "/admin/eval")  # the eval needs the full index
    admin = TestClient(app, base_url="https://rag.example", headers=ADMIN)
    assert admin.post("/admin/eval", follow_redirects=False).status_code == 409
    assert not (tmp_path / "eval" / "start-now").exists()


def test_eval_is_the_step_once_the_index_is_complete(env, tmp_path):
    import json as _json

    c, _, _, app = env
    (tmp_path / "index").mkdir(exist_ok=True)
    (tmp_path / "index" / "progress.json").write_text(
        _json.dumps({"embedded": 3438, "total": 3438, "updated_at": "2026-12-14T00:00:00+00:00"})
    )
    page = _page(app)
    assert "3438 of 3438" in page and "complete" in page
    assert "disabled" in _button(page, "/admin/reindex")
    assert "disabled" not in _button(page, "/admin/eval")
    admin = TestClient(app, base_url="https://rag.example", headers=ADMIN)
    assert admin.post("/admin/reindex", follow_redirects=False).status_code == 409


def test_running_eval_shows_questions_scored_and_cannot_be_started_twice(env, tmp_path):
    import json as _json

    c, _, _, app = env
    ev = tmp_path / "eval"
    ev.mkdir(exist_ok=True)
    (ev / "running").touch()
    (ev / "checkpoint.jsonl").write_text(
        "\n".join(_json.dumps({"key": f"m\tq{i}", "rec": {}}) for i in range(3)) + "\n"
    )
    page = _page(app)
    assert "3 of " in page and "questions scored" in page
    assert "disabled" in _button(page, "/admin/eval")


def test_a_model_that_hangs_gets_a_clear_busy_answer_before_the_load_balancer_cuts_it(env):
    # Gemma answered 503, 503, then 504 after ~66 s; the load balancer cuts at 60 s, so the
    # user saw a bare "Request failed (504)". The API now answers within its own deadline.
    import time

    c, agent, *_ = env

    def slow(question, snapshot=None, **kw):
        time.sleep(3)
        raise AssertionError("too late")

    agent.run = slow
    started = time.monotonic()
    r = c.post("/api/chat", json={"question": "What is SC-7?"})
    assert time.monotonic() - started < 2.5
    assert r.status_code == 503 and "busy" in r.json()["detail"]
    # A question the model never answered does not use the daily limit.
    assert c.get("/api/me").json()["user"]["remaining"] == 1


def test_disabled_step_buttons_say_why(env, tmp_path):
    import json as _json

    c, _, _, app = env
    (tmp_path / "index").mkdir(exist_ok=True)
    (tmp_path / "index" / "progress.json").write_text(
        _json.dumps({"embedded": 9, "total": 9, "updated_at": "2026-12-14T00:00:00+00:00"})
    )
    page = _page(app)
    assert "title='Nothing to do: this step is complete.'" in _button(page, "/admin/reindex")


def _events(resp):
    import json as _json

    out = []
    for block in resp.text.split("\n\n"):
        for line in block.splitlines():
            if line.startswith("data: "):
                out.append(_json.loads(line[6:]))
    return out


def test_streaming_chat_sends_progress_steps_then_the_answer(env):
    c, agent, *_ = env

    def run(question, snapshot=None, on_event=None, **kw):
        on_event({"type": "step", "text": "Searching the standards: “SC-7”"})
        return AgentAnswer(text="answer", citations=[], findings=[], fixes=[], trace=[])

    agent.run = run
    r = c.post("/api/chat/stream", json={"question": "What is SC-7?"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/event-stream")
    events = _events(r)
    assert events[0] == {"type": "step", "text": "Searching the standards: “SC-7”"}
    assert events[-1]["type"] == "answer" and events[-1]["text"] == "answer"
    assert events[-1]["remaining"] == 0  # the daily limit is counted as in /api/chat


def test_streaming_chat_reports_errors_as_events(env):
    c, agent, *_ = env
    c.post("/api/chat", json={"question": "first"})  # uses the daily limit of 1
    events = _events(c.post("/api/chat/stream", json={"question": "second"}))
    assert events[-1]["type"] == "error" and events[-1]["status"] == 429


def test_streaming_chat_answers_a_cached_question_at_once(env):
    c, agent, *_ = env
    c.post("/api/chat", json={"question": "What is SC-7?"})
    events = _events(c.post("/api/chat/stream", json={"question": "What is SC-7?"}))
    assert events[-1]["type"] == "answer" and events[-1]["cached"] is True


def test_usage_page_shows_learning_progress(env, tmp_path):
    import json

    c, _, _, app = env
    admin = TestClient(app, base_url="https://rag.example", headers=ADMIN)
    page = admin.get("/admin/usage").text
    assert "<h1>Learning</h1>" in page and "no discovery run yet" in page
    assert "default retrieval settings" in page
    (tmp_path / "selftest").mkdir()
    (tmp_path / "selftest" / "report.json").write_text(
        json.dumps(
            {
                "questions": 40,
                "scored": [{"hit5": 0.9, "mrr": 0.7}],
                "per_source_hit5": {"nist": 0.9},
            }
        )
    )
    (tmp_path / "tuning.json").write_text('{"pool": 30, "rrf_k": 40}')
    page = admin.get("/admin/usage").text
    assert "40 questions: hit@5 90%" in page and "pool 30" in page and "Self-test last ran" in page


def test_missing_files_are_listed_with_the_reason_and_upload_by_file_name(env, tmp_path):
    import json

    c, _, _, app = env
    admin = TestClient(app, base_url="https://rag.example", headers=ADMIN)
    raw = tmp_path / "raw"
    raw.mkdir(exist_ok=True)
    (raw / ".fetch-report.json").write_text(
        json.dumps(
            {
                "rbi-ppi": [
                    "[fail] rbi-ppi.pdf: the server returned a web page, not a PDF (often a "
                    "bot-protection page)."
                ]
            }
        )
    )
    page = admin.get("/admin/usage").text
    assert "Files the server could not download" in page
    assert "rbi-ppi.pdf" in page and "bot-protection page" in page
    assert "owasp-api-top10-2.html" in page  # every file of a multi-file source is listed
    saved = b"<!doctype html><html><body>API2 Broken Authentication</body></html>"
    r = admin.post(
        "/admin/sources/owasp-api-top10",
        data={"file_name": "owasp-api-top10-2.html"},
        files={"file": ("a.html", saved, "text/html")},
    )
    assert r.status_code == 200 and r.json()["saved"] == "owasp-api-top10-2.html"
    assert (raw / "owasp-api-top10-2.html").read_bytes() == saved
    pdf = b"%PDF-1.7\n" + b"x" * 50
    bad = admin.post(
        "/admin/sources/npci-upi",
        data={"file_name": "../../etc/passwd"},
        files={"file": ("u.pdf", pdf, "application/pdf")},
    )
    assert bad.status_code == 400
    page_html = b"<!doctype html><html><body>SCC</body></html>"
    r = admin.post(
        "/admin/sources/openshift-scc",
        data={"file_name": "openshift-scc.html"},
        files={"file": ("p.html", page_html, "text/html")},
    )
    assert r.status_code == 200 and (raw / "openshift-scc.html").read_bytes() == page_html
    after = admin.get("/admin/usage").text
    missing = after.split("Files the server could not download", 1)[-1]
    assert "value='owasp-api-top10-2.html'" not in missing  # no longer asked for


def test_usage_page_shows_the_embedding_model_and_index_progress(env, tmp_path):
    import json
    import time

    from cra.ops.store import CooldownStore

    c, _, _, app = env
    idx = tmp_path / "index"
    idx.mkdir(exist_ok=True)
    (idx / "partial.json").write_text(
        json.dumps({"indexed": 5205, "total": 5691, "reason": "429 RESOURCE_EXHAUSTED"})
    )
    CooldownStore(tmp_path / "ops.db").set(
        "gemini:gemini-embedding-001", time.time() + 3 * 3600 + 120, "429 RESOURCE_EXHAUSTED"
    )
    page = TestClient(app, base_url="https://rag.example", headers=ADMIN).get("/admin/usage").text
    assert "gemini:gemini-embedding-001" in page
    assert "index rebuild (5,205 of 5,691 chunks)" in page
    assert "sitting out, back in 3 h" in page
    assert "The index is 5,205 of 5,691 chunks" in page and "eval runs right after" in page


def test_ingest_records_the_embedding_quota_cooldown(tmp_path, monkeypatch):
    import importlib.util
    import time
    from pathlib import Path

    from cra.config import get_settings
    from cra.index.store import IndexIncomplete
    from cra.ops.store import CooldownStore

    spec = importlib.util.spec_from_file_location(
        "ingest_script", Path(__file__).parents[2] / "scripts" / "ingest.py"
    )
    ingest = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ingest)
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("GEMINI_API_KEY", "x")
    get_settings.cache_clear()
    try:
        monkeypatch.setattr(ingest, "build_chunks", lambda *a, **k: (["c"], []))
        monkeypatch.setattr(ingest, "Counter", lambda chunks: {})
        monkeypatch.setattr(ingest, "GeminiEmbedder", lambda s: object())

        class Partial:
            def __init__(self, *a, **k):
                pass

            def build(self, chunks):
                raise IndexIncomplete(1, 2, "429 RESOURCE_EXHAUSTED per day")

        monkeypatch.setattr(ingest, "IndexStore", Partial)
        assert ingest.main() == ingest.PARTIAL
        status = {r["model"]: r for r in CooldownStore(tmp_path / "ops.db").status()}
        row = status["gemini:gemini-embedding-001"]
        assert row["active"] and row["until"] > time.time() + 60

        class Full(Partial):
            def build(self, chunks):
                return None

        monkeypatch.setattr(ingest, "IndexStore", Full)
        assert ingest.main() == 0
        status = {r["model"]: r for r in CooldownStore(tmp_path / "ops.db").status()}
        assert not status["gemini:gemini-embedding-001"]["active"]
    finally:
        get_settings.cache_clear()


# The site's CSP is style-src 'self' (Caddyfile): the browser blocks every inline style
# attribute and <style> tag and logs a console error for each. None may come back.
_INLINE_STYLE = re.compile(r"""\sstyle\s*=|<style[\s>]""", re.I)


def test_source_has_no_inline_styles():
    src = Path(__file__).resolve().parents[2] / "src" / "cra"
    hits = [
        f"{p.relative_to(src)}:{n}"
        for p in src.rglob("*")
        if p.suffix in {".py", ".html", ".js"}
        for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1)
        if _INLINE_STYLE.search(line)
    ]
    assert hits == []


def test_usage_page_has_no_inline_styles(env):
    _, _, _, app = env
    admin = TestClient(app, base_url="https://rag.example", headers=ADMIN)
    page = admin.get("/admin/usage")
    assert page.status_code == 200 and "class='inline-form'" in page.text
    assert not _INLINE_STYLE.search(page.text)


def test_usage_page_shows_the_vms_infra_snapshot(env, tmp_path):
    import json
    from datetime import UTC, datetime, timedelta

    c, _, _, app = env
    admin = TestClient(app, base_url="https://rag.example", headers=ADMIN)
    page = admin.get("/admin/usage").text
    assert "System and infra health" in page and "No snapshot from the VM yet" in page
    now = datetime.now(UTC)
    snap = {
        "generated_at": now.isoformat(),
        "host": "cra-vm",
        "jobs": [
            {"unit": "cra-eval", "result": "success", "last_run": "2026-12-23T23:54:26+00:00"},
            {
                "unit": "cra-backup",
                "result": "exit-code",
                "exit_status": "1",
                "last_lines": ["ServiceError: <NotAuthorized>"],
            },
        ],
        "disk": [{"mount": "/", "used_pct": 91.0, "size_gb": 45.0, "free_gb": 4.0}],
        "memory": {
            "ram_total_mb": 954,
            "ram_used_pct": 71.2,
            "swap_total_mb": 4095,
            "swap_used_pct": 12.0,
            "load_1m": 0.4,
        },
        "container": {
            "name": "cra-app-1",
            "status": "running",
            "health": "healthy",
            "digest": "sha256:abc",
            "bad_images": 2,
            "last_rollback": {
                "at": "2026-12-20T10:00:00Z",
                "bad_image": "sha256:bad",
                "back_to": "sha256:good",
                "health": "unhealthy",
            },
        },
        "tls": {"domain": "rag.vexibit.com", "days_left": 61, "not_after": now.isoformat()},
        "a1_retry": {"attempts": 412, "last": "Out of host capacity", "done": None},
        "backup": {"at": (now - timedelta(hours=3)).isoformat(), "size_bytes": 3 * 2**20},
        "errors": {
            "since_hours": 24,
            "total": 3,
            "refreshed_at": now.isoformat(),
            "items": [
                {
                    "source": "app",
                    "count": 3,
                    "last_seen": now.isoformat(),
                    "message": "<script>dense_search_unavailable</script>",
                }
            ],
        },
    }
    (tmp_path / "ops").mkdir()
    (tmp_path / "ops" / "health.json").write_text(json.dumps(snap))
    page = admin.get("/admin/usage").text
    assert "2 need attention" in page
    assert "cra-backup failed" in page and "disk / 91.0% full" in page
    assert "FAILED (exit-code, exit 1)" in page and "2026-12-23 23:54 UTC" in page
    assert "Last lines of the failed run" in page and "&lt;NotAuthorized&gt;" in page
    assert "61 days left" in page and "412 attempts" in page and "3.0 MB" in page
    assert "Images refused as unhealthy" in page and "sha256:good" in page
    assert "&lt;script&gt;dense_search_unavailable" in page and "<script>" not in page
    assert "class='table-scroll'" in page and not _INLINE_STYLE.search(page)
    snap["generated_at"] = (now - timedelta(hours=2)).isoformat()
    (tmp_path / "ops" / "health.json").write_text(json.dumps(snap))
    assert "snapshot is stale" in admin.get("/admin/usage").text


def test_usage_page_is_sized_for_phones(env):
    _, _, _, app = env
    admin = TestClient(app, base_url="https://rag.example", headers=ADMIN)
    page = admin.get("/admin/usage").text
    assert "<meta name='viewport' content='width=device-width, initial-scale=1'>" in page
    css = (Path(__file__).resolve().parents[2] / "src/cra/api/static/styles.css").read_text()
    assert "body.page table { display: block" in css.replace(".doc table, ", "")


def test_backup_without_a_marker_falls_back_to_the_jobs_result(env, tmp_path):
    import json
    from datetime import UTC, datetime

    _, _, _, app = env
    admin = TestClient(app, base_url="https://rag.example", headers=ADMIN)
    (tmp_path / "ops").mkdir()
    snap = {
        "generated_at": datetime.now(UTC).isoformat(),
        "jobs": [
            {"unit": "cra-backup", "result": "success", "last_run": "2026-12-23T21:47:00+00:00"}
        ],
        "backup": None,
    }
    (tmp_path / "ops" / "health.json").write_text(json.dumps(snap))
    page = admin.get("/admin/usage").text
    assert "none recorded yet" not in page
    assert "2026-12-23 21:47 UTC" in page and "cra-backup OK" in page
