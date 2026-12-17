"""Post a guardrail report on a GitHub pull request.

One summary comment is kept up to date (found again by its marker), and findings whose
Terraform block is part of the PR's diff also get an inline review comment, posted once.
Posting is best effort: a token without write access (a pull request from a fork) only
logs a warning, because the annotations and the job summary already carry the report.
"""

import base64
import gzip
import json
import logging
import os
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import httpx

from cra.audit.guardrail import MARKER, GuardrailFinding, Report, finding_markdown, to_markdown

log = logging.getLogger("cra.guardrail.github")
_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
_INLINE_MARK = "<!-- cra-guardrail:{key} -->"
MAX_INLINE = 30  # GitHub accepts more, but a review this long stops being readable


@dataclass
class PullRequest:
    repo: str
    number: int
    head_sha: str


def pull_request_from_env(env: dict | None = None) -> PullRequest | None:
    """The PR this workflow run is for, from GITHUB_EVENT_PATH; None outside a PR event."""
    env = os.environ if env is None else env
    path, repo = env.get("GITHUB_EVENT_PATH"), env.get("GITHUB_REPOSITORY")
    if not path or not repo:
        return None
    try:
        event = json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return None
    pr = event.get("pull_request")
    if not isinstance(pr, dict) or not pr.get("number"):
        return None
    return PullRequest(repo=repo, number=int(pr["number"]), head_sha=pr["head"]["sha"])


def diff_lines(patch: str) -> set[int]:
    """New-file line numbers a review comment can be placed on (added and context lines)."""
    lines, current = set(), None
    for row in (patch or "").splitlines():
        m = _HUNK.match(row)
        if m:
            current = int(m.group(1))
            continue
        if current is None or row.startswith("\\"):
            continue
        if row.startswith("-"):
            continue
        lines.add(current)
        current += 1
    return lines


def inline_line(g: GuardrailFinding, files: dict[str, set[int]]) -> int | None:
    """The resource's first line when the diff shows it, else the first diff line inside
    the block; None when the block is not part of this PR's diff."""
    if not g.location or g.location.path not in files:
        return None
    shown = files[g.location.path]
    block = range(g.location.line, g.location.end_line + 1)
    if g.location.line in shown:
        return g.location.line
    inside = sorted(n for n in shown if n in block)
    return inside[0] if inside else None


def suggestion_fits(g: GuardrailFinding, files: dict[str, set[int]]) -> bool:
    """GitHub accepts a suggestion only on lines the diff shows (one hunk, new side)."""
    if not g.suggestion or not g.location or g.location.path not in files:
        return False
    shown = files[g.location.path]
    return all(n in shown for n in range(g.suggestion.start_line, g.suggestion.end_line + 1))


def suggestion_markdown(g: GuardrailFinding) -> str:
    s = g.suggestion
    body = "\n".join(s.replacement)
    fence = "````" if "```" in body else "```"
    return (
        f"**One-click fix:** {s.explanation}\n\n{fence}suggestion\n"
        + (f"{body}\n" if s.replacement else "")
        + fence
    )


def comment_key(g: GuardrailFinding, with_suggestion: bool = False) -> str:
    # A comment that carries a one-click fix has its own key, so a finding first commented
    # without one (its lines were outside the diff then) still gets the fix later.
    return f"{g.key}:fix" if with_suggestion else g.key


def inline_body(g: GuardrailFinding, with_suggestion: bool = False) -> str:
    body = f"{_INLINE_MARK.format(key=comment_key(g, with_suggestion))}\n{finding_markdown(g)}"
    return body + (f"\n\n{suggestion_markdown(g)}" if with_suggestion else "")


def inline_comment(
    g: GuardrailFinding, files: dict, used: set, already: set | frozenset = frozenset()
) -> dict | None:
    """The review comment for one finding: a suggestion over the exact lines when it fits
    (each range suggested once), else a plain comment on the block; None when that comment
    was posted on an earlier run or the block is not in the diff."""
    span = (
        (g.location.path, g.suggestion.start_line, g.suggestion.end_line) if g.suggestion else None
    )
    if comment_key(g, True) in already:
        return None
    if span and span not in used and suggestion_fits(g, files):
        used.add(span)
        comment = {
            "path": g.location.path,
            "line": g.suggestion.end_line,
            "side": "RIGHT",
            "body": inline_body(g, with_suggestion=True),
        }
        if g.suggestion.start_line != g.suggestion.end_line:
            comment.update(start_line=g.suggestion.start_line, start_side="RIGHT")
        return comment
    line = inline_line(g, files)
    if line is None or g.key in already:
        return None
    return {"path": g.location.path, "line": line, "side": "RIGHT", "body": inline_body(g)}


class GitHub:
    def __init__(self, token: str, api: str = "https://api.github.com", client=None):
        self.client = client or httpx.Client(
            base_url=api,
            timeout=30,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "cra-guardrail",
            },
        )

    def _call(self, method: str, url: str, **kw) -> httpx.Response:
        resp = self.client.request(method, url, **kw)
        log.debug("%s %s -> %s", method, url, resp.status_code)
        if resp.status_code >= 400:
            log.debug("response body: %s", resp.text[:2000])
        return resp

    def _pages(self, url: str) -> Iterator[dict]:
        page = 1
        while True:
            resp = self._call("GET", url, params={"per_page": 100, "page": page})
            resp.raise_for_status()
            items = resp.json()
            yield from items
            if len(items) < 100:
                return
            page += 1

    def upsert_summary(self, pr: PullRequest, body: str) -> str:
        base = f"/repos/{pr.repo}/issues/{pr.number}/comments"
        for c in self._pages(base):
            if (c.get("body") or "").startswith(MARKER):
                resp = self._call(
                    "PATCH", f"/repos/{pr.repo}/issues/comments/{c['id']}", json={"body": body}
                )
                resp.raise_for_status()
                return "updated"
        resp = self._call("POST", base, json={"body": body})
        resp.raise_for_status()
        return "created"

    def changed_files(self, pr: PullRequest) -> dict[str, set[int]]:
        return {
            f["filename"]: diff_lines(f.get("patch", ""))
            for f in self._pages(f"/repos/{pr.repo}/pulls/{pr.number}/files")
        }

    def posted_keys(self, pr: PullRequest) -> set[str]:
        keys = set()
        for c in self._pages(f"/repos/{pr.repo}/pulls/{pr.number}/comments"):
            m = re.match(r"<!-- cra-guardrail:(.+?) -->", c.get("body") or "")
            if m:
                keys.add(m.group(1))
        return keys

    def post_inline(self, pr: PullRequest, comments: list[dict]) -> None:
        resp = self._call(
            "POST",
            f"/repos/{pr.repo}/pulls/{pr.number}/reviews",
            json={
                "commit_id": pr.head_sha,
                "event": "COMMENT",
                "body": f"{MARKER}\nCompliance guardrail: {len(comments)} finding(s) on lines "
                "this pull request changes.",
                "comments": comments,
            },
        )
        resp.raise_for_status()


def upload_sarif(gh: "GitHub", repo: str, sarif: dict, commit_sha: str, ref: str) -> str:
    """Send SARIF to code scanning (needs security-events: write). Returns the upload id."""
    data = base64.b64encode(gzip.compress(json.dumps(sarif).encode())).decode()
    resp = gh._call(
        "POST",
        f"/repos/{repo}/code-scanning/sarifs",
        json={"commit_sha": commit_sha, "ref": ref, "sarif": data, "tool_name": "cra-guardrail"},
    )
    resp.raise_for_status()
    return str(resp.json().get("id", ""))


def publish(report: Report, pr: PullRequest, gh: GitHub, inline: bool = True) -> dict:
    """Post the inline comments, then the summary. Returns what was done, for the log."""
    result = {"inline": 0, "suggestions": 0, "summary": "skipped", "errors": []}
    if inline and report.findings:
        try:
            files = gh.changed_files(pr)
            already = gh.posted_keys(pr)
            comments, used = [], set()
            for g in report.findings:
                comment = inline_comment(g, files, used, already)
                if comment:
                    comments.append(comment)
            comments = comments[:MAX_INLINE]
            if comments:
                gh.post_inline(pr, comments)
            result["inline"] = len(comments)
            result["suggestions"] = sum("```suggestion" in c["body"] for c in comments)
        except httpx.HTTPError as exc:
            result["errors"].append(f"inline comments: {exc}")
            log.warning("could not post inline comments: %s", exc)
    try:
        body = to_markdown(
            report,
            pr.repo,
            pr.head_sha,
            inline_posted=result["inline"],
            suggestions_posted=result["suggestions"],
        )
        result["summary"] = gh.upsert_summary(pr, body)
    except httpx.HTTPError as exc:
        result["errors"].append(f"summary comment: {exc}")
        log.warning("could not post the summary comment: %s", exc)
    return result
