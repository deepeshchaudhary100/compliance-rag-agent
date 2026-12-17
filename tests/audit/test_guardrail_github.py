import json
from datetime import UTC, datetime
from pathlib import Path

import httpx

from cra.audit.github import (
    GitHub,
    PullRequest,
    diff_lines,
    inline_line,
    publish,
    pull_request_from_env,
)
from cra.audit.guardrail import MARKER, check

FIX = Path("tests/audit/fixtures/guardrail")
PR = PullRequest(repo="o/r", number=7, head_sha="abc")
REPORT = check(
    (FIX / "plan.json").read_bytes(), root_dir=FIX, now=datetime(2026, 12, 17, tzinfo=UTC)
)
MAIN_TF = "tests/audit/fixtures/guardrail/main.tf"


def test_diff_lines_counts_added_and_context_but_not_removed():
    patch = "@@ -1,3 +1,4 @@\n a\n-b\n+c\n+d\n e\n@@ -20,2 +21,2 @@\n x\n+y\n\\ No newline"
    assert diff_lines(patch) == {1, 2, 3, 4, 21, 22}


def test_inline_line_prefers_the_resource_header_then_a_changed_line_inside():
    ssh = next(g for g in REPORT.findings if g.finding.rule_id == "GCP-FW-001")
    assert inline_line(ssh, {MAIN_TF: set(range(100, 140))}) == 108
    assert inline_line(ssh, {MAIN_TF: {115, 116}}) == 115
    assert inline_line(ssh, {MAIN_TF: {20}}) is None
    assert inline_line(ssh, {"other.tf": {108}}) is None


def test_pull_request_from_env(tmp_path):
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"pull_request": {"number": 7, "head": {"sha": "abc"}}}))
    env = {"GITHUB_EVENT_PATH": str(event), "GITHUB_REPOSITORY": "o/r"}
    assert pull_request_from_env(env) == PR
    event.write_text(json.dumps({"ref": "refs/heads/main"}))
    assert pull_request_from_env(env) is None


class FakeGitHub:
    """Records requests; serves PR files and existing comments."""

    def __init__(self, files, issue_comments=(), review_comments=(), deny=False):
        self.files, self.issue_comments = files, list(issue_comments)
        self.review_comments, self.deny = list(review_comments), deny
        self.calls = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        path, method = request.url.path, request.method
        body = json.loads(request.content) if request.content else None
        self.calls.append((method, path, body))
        if self.deny and method != "GET":
            return httpx.Response(403, json={"message": "Resource not accessible by integration"})
        if path.endswith("/pulls/7/files"):
            return httpx.Response(200, json=self.files)
        if path.endswith("/pulls/7/comments"):
            return httpx.Response(200, json=self.review_comments)
        if path.endswith("/issues/7/comments") and method == "GET":
            return httpx.Response(200, json=self.issue_comments)
        return httpx.Response(201, json={"id": 1})

    def client(self):
        return GitHub(
            "t",
            client=httpx.Client(
                base_url="https://api.github.com", transport=httpx.MockTransport(self.handler)
            ),
        )


def _patch_for(lines: range) -> str:
    return f"@@ -0,0 +{lines.start},{len(lines)} @@\n" + "".join("+x\n" for _ in lines)


def test_publish_posts_inline_comments_once_and_a_summary():
    fake = FakeGitHub(
        files=[{"filename": MAIN_TF, "patch": _patch_for(range(106, 132))}],
        review_comments=[{"body": "<!-- cra-guardrail:GCP-FW-002:allow-ssh-vendor -->\nold"}],
    )
    result = publish(REPORT, PR, fake.client())
    review = next(b for m, p, b in fake.calls if p.endswith("/pulls/7/reviews"))
    keys = [c["body"].split("\n", 1)[0] for c in review["comments"]]
    # FW-001, GCS-001, IAM-003, IAM-001 are in the diff; FW-002 was posted before; the VM
    # and the bucket's own block are outside this diff.
    ci = "serviceAccount:ci@demo-guardrail.iam.gserviceaccount.com"
    assert keys == [
        "<!-- cra-guardrail:GCP-FW-001:allow-ssh-vendor:fix -->",
        "<!-- cra-guardrail:GCP-GCS-001:demo-guardrail-reports:fix -->",
        f"<!-- cra-guardrail:GCP-IAM-003:{ci} -->",
        f"<!-- cra-guardrail:GCP-IAM-001:{ci} -->",
    ]
    assert review["commit_id"] == "abc" and review["event"] == "COMMENT"
    assert all(c["side"] == "RIGHT" and c["path"] == MAIN_TF for c in review["comments"])
    assert "```hcl" in review["comments"][0]["body"]
    # The firewall's source_ranges line and the public grant are in the diff: one-click fixes.
    fw, grant = review["comments"][0], review["comments"][1]
    assert fw["line"] == 112 and "start_line" not in fw
    assert '```suggestion\n  source_ranges = ["35.235.240.0/20"]' in fw["body"]
    assert (grant["start_line"], grant["line"]) == (120, 124)
    assert grant["start_side"] == "RIGHT" and "```suggestion\n```" in grant["body"]
    # IAM findings have no safe one-line change: a comment on the block, no suggestion.
    assert "```suggestion" not in review["comments"][2]["body"]
    summary = next(b for m, p, b in fake.calls if m == "POST" and p.endswith("/issues/7/comments"))
    assert summary["body"].startswith(MARKER)
    assert "4 finding(s) also posted as inline review comments" in summary["body"]
    assert "2 of them carry a one-click fix" in summary["body"]
    assert result == {"inline": 4, "suggestions": 2, "summary": "created", "errors": []}


def test_a_range_is_suggested_once_and_needs_every_line_in_the_diff():
    fake = FakeGitHub(files=[{"filename": MAIN_TF, "patch": _patch_for(range(90, 132))}])
    publish(REPORT, PR, fake.client())
    review = next(b for m, p, b in fake.calls if p.endswith("/pulls/7/reviews"))
    bodies = {c["body"].split("\n", 1)[0]: c for c in review["comments"]}
    # FW-001 and FW-002 share the source_ranges line; only the first carries the change.
    assert (
        "```suggestion" in bodies["<!-- cra-guardrail:GCP-FW-001:allow-ssh-vendor:fix -->"]["body"]
    )
    fw2 = bodies["<!-- cra-guardrail:GCP-FW-002:allow-ssh-vendor -->"]
    assert "```suggestion" not in fw2["body"] and fw2["line"] == 108
    assert (
        "```suggestion"
        in bodies["<!-- cra-guardrail:GCP-GCS-002:demo-guardrail-reports:fix -->"]["body"]
    )
    # The VM's access_config line (75) is outside this diff: a plain comment, no suggestion.
    fake = FakeGitHub(files=[{"filename": MAIN_TF, "patch": _patch_for(range(60, 74))}])
    publish(REPORT, PR, fake.client())
    review = next(b for m, p, b in fake.calls if p.endswith("/pulls/7/reviews"))
    (vm,) = review["comments"]
    assert vm["line"] == 60 and "```suggestion" not in vm["body"]


def test_upload_sarif_sends_gzipped_base64():
    import base64
    import gzip

    from cra.audit.github import upload_sarif
    from cra.audit.guardrail import to_sarif

    fake = FakeGitHub(files=[])
    upload_sarif(fake.client(), "o/r", to_sarif(REPORT), "abc", "refs/pull/7/merge")
    method, path, body = fake.calls[-1]
    assert (method, path) == ("POST", "/repos/o/r/code-scanning/sarifs")
    assert body["ref"] == "refs/pull/7/merge" and body["commit_sha"] == "abc"
    sarif = json.loads(gzip.decompress(base64.b64decode(body["sarif"])))
    assert len(sarif["runs"][0]["results"]) == 7


def test_publish_updates_the_existing_summary_instead_of_adding_one():
    fake = FakeGitHub(files=[], issue_comments=[{"id": 99, "body": MARKER + "\nold"}])
    result = publish(REPORT, PR, fake.client())
    assert ("PATCH", "/repos/o/r/issues/comments/99") in [(m, p) for m, p, _ in fake.calls]
    assert not any(p.endswith("/reviews") for _, p, _ in fake.calls)
    assert result["summary"] == "updated" and result["inline"] == 0


def test_publish_without_write_access_only_warns():
    fake = FakeGitHub(
        files=[{"filename": MAIN_TF, "patch": _patch_for(range(100, 140))}], deny=True
    )
    result = publish(REPORT, PR, fake.client())
    assert result["summary"] == "skipped" and len(result["errors"]) == 2


def test_a_fix_is_still_posted_after_a_plain_comment_but_never_twice():
    patch = [{"filename": MAIN_TF, "patch": _patch_for(range(106, 132))}]
    plain = [{"body": "<!-- cra-guardrail:GCP-FW-001:allow-ssh-vendor -->\nold"}]
    fake = FakeGitHub(files=patch, review_comments=plain)
    publish(REPORT, PR, fake.client())
    review = next(b for m, p, b in fake.calls if p.endswith("/pulls/7/reviews"))
    assert review["comments"][0]["body"].startswith(
        "<!-- cra-guardrail:GCP-FW-001:allow-ssh-vendor:fix -->"
    )
    fixed = [{"body": "<!-- cra-guardrail:GCP-FW-001:allow-ssh-vendor:fix -->\nold"}]
    fake = FakeGitHub(files=patch, review_comments=fixed)
    publish(REPORT, PR, fake.client())
    review = next(b for m, p, b in fake.calls if p.endswith("/pulls/7/reviews"))
    assert not any("GCP-FW-001" in c["body"].split("\n", 1)[0] for c in review["comments"])
