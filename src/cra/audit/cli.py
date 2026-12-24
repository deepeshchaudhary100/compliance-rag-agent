"""cra-audit: the PR compliance guardrail on the command line.

    cra-audit check plan.json [--scan checkov.json] [--fail-on high] [--only-changed]
    cra-audit check checkov.json        # a Checkov or Trivy report on its own
    cra-audit fetch-crosswalk crosswalk.json

`check` reads `terraform show -json` output (a saved plan or state), runs the deterministic
GCP rules, and prints failing controls with draft HCL fixes. Checkov (`-o json`) and Trivy
(`config -f json`) reports, given with --scan or as the input itself, add their failed
checks, mapped to the same frameworks where the mapping is solid. With --github it also writes
workflow annotations and the job summary, and comments on the pull request.
Exit codes: 0 pass, 1 findings at or above --fail-on, 2 bad input.
"""

import argparse
import json
import logging
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

from cra.audit.guardrail import (
    PlanError,
    annotations,
    check,
    to_markdown,
    to_sarif,
    to_text,
)

log = logging.getLogger("cra.guardrail")
NIST_MAX_BYTES = 40 * 1024 * 1024


def _write(path: str | None, text: str) -> None:
    if path:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(text)
        log.debug("wrote %s (%d bytes)", path, len(text))


def _github(report, args) -> None:
    from cra.audit import github

    for line in annotations(report):
        print(line)
    pr = github.pull_request_from_env()
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    sha = pr.head_sha if pr else os.environ.get("GITHUB_SHA", "")
    if summary_file:
        with open(summary_file, "a") as fh:
            fh.write(to_markdown(report, os.environ.get("GITHUB_REPOSITORY", ""), sha))
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if not token:
        log.warning("no GITHUB_TOKEN; no PR comment and no code scanning upload")
        return
    gh = github.GitHub(token, os.environ.get("GITHUB_API_URL", "https://api.github.com"))
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    if args.upload_sarif:
        # The ref and commit the workflow ran on: refs/pull/N/merge for a pull request, as
        # GitHub's own upload action sends, so alerts show on the PR.
        ref, commit = os.environ.get("GITHUB_REF", ""), os.environ.get("GITHUB_SHA", "")
        try:
            sarif_id = github.upload_sarif(
                gh, repo, to_sarif(report, args.sarif_category), commit, ref
            )
            log.info(
                "code scanning: uploaded %d result(s) for %s, id %s",
                len(report.findings),
                ref,
                sarif_id,
            )
        except Exception as exc:  # noqa: BLE001 - best effort, like the comments
            log.warning("code scanning upload failed (needs security-events: write): %s", exc)
    if not args.comment:
        log.info("PR comments turned off")
        return
    if pr is None:
        log.info("not a pull_request event; no PR comment")
        return
    result = github.publish(report, pr, gh, inline=args.inline)
    log.info(
        "PR #%s: summary %s, %d inline comment(s), %d with a one-click suggestion%s",
        pr.number,
        result["summary"],
        result["inline"],
        result["suggestions"],
        f", errors: {result['errors']}" if result["errors"] else "",
    )


def cmd_check(args) -> int:
    try:
        data = sys.stdin.buffer.read() if args.plan == "-" else Path(args.plan).read_bytes()
    except OSError as exc:
        print(f"cra-audit: cannot read {args.plan}: {exc}", file=sys.stderr)
        return 2
    scans = []
    for path in args.scan or []:
        try:
            scans.append(Path(path).read_bytes())
        except OSError as exc:
            print(f"cra-audit: cannot read {path}: {exc}", file=sys.stderr)
            return 2
        log.debug("scanner report %s (%d bytes)", path, len(scans[-1]))
    crosswalk = args.crosswalk if args.crosswalk and Path(args.crosswalk).is_file() else None
    if args.crosswalk and not crosswalk:
        log.warning("crosswalk file %s not found; continuing without it", args.crosswalk)
    try:
        report = check(
            data,
            root_dir=args.tf_dir or (Path(args.plan).parent if args.plan != "-" else "."),
            repo_root=args.repo_root,
            only_changed=args.only_changed,
            crosswalk_file=crosswalk,
            plan_path=args.plan,
            scans=scans,
        )
    except PlanError as exc:
        print(f"cra-audit: {exc}", file=sys.stderr)
        return 2
    log.debug(
        "plan=%s resources=%d scanner_results=%s findings=%d skipped_unchanged=%d "
        "crosswalk_controls=%d",
        args.plan,
        report.resources,
        report.scanner_results,
        len(report.findings),
        report.skipped_unchanged,
        report.crosswalk_controls,
    )
    for g in report.findings:
        log.debug(
            "%s %s addresses=%s location=%s fix=%s",
            g.finding.rule_id,
            g.finding.resource,
            g.addresses,
            g.location,
            bool(g.fix),
        )
    as_json = json.dumps(report.to_dict(), indent=2) + "\n"
    as_sarif = json.dumps(to_sarif(report, args.sarif_category), indent=2) + "\n"
    _write(args.json_out, as_json)
    _write(args.markdown_out, to_markdown(report))
    _write(args.sarif_out, as_sarif)
    out = {"text": to_text(report), "markdown": to_markdown(report), "sarif": as_sarif}
    sys.stdout.write(out.get(args.format, as_json))
    sys.stdout.flush()
    if args.github:
        _github(report, args)
    failed = report.fails(args.fail_on)
    if failed:
        print(
            f"cra-audit: failing, findings at or above '{args.fail_on}' severity",
            file=sys.stderr,
        )
    return 1 if failed else 0


def cmd_fetch_crosswalk(args) -> int:
    """Build crosswalk.json from NIST's two published mapping files, as the server's weekly
    refresh does. Only nist.gov is contacted."""
    import httpx

    from cra.crosswalk import refresh

    client = httpx.Client(
        headers={
            "User-Agent": "cra-guardrail/0.1 (+https://github.com/deepeshchaudhary100/"
            "compliance-rag-agent)"
        },
        follow_redirects=True,
        timeout=120,
    )

    def get(url: str) -> bytes:
        resp = client.get(url)
        log.debug("GET %s -> %s (%d bytes)", url, resp.status_code, len(resp.content))
        resp.raise_for_status()
        if not resp.url.host.endswith("nist.gov"):
            raise ValueError(f"redirected off nist.gov: {resp.url}")
        if len(resp.content) > NIST_MAX_BYTES:
            raise ValueError(f"{url} is larger than {NIST_MAX_BYTES} bytes")
        return resp.content

    try:
        stats = refresh(Path(args.out), get, datetime.now(UTC).date().isoformat())
    except (httpx.HTTPError, ValueError, KeyError) as exc:
        print(f"cra-audit: crosswalk fetch failed: {exc}", file=sys.stderr)
        return 1
    print(f"crosswalk written to {args.out}: {json.dumps(stats)}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cra-audit", description=__doc__.split("\n\n")[0])
    p.add_argument("-v", "--verbose", action="store_true", help="debug logging to stderr")
    sub = p.add_subparsers(dest="command", required=True)

    c = sub.add_parser("check", help="audit terraform show -json output")
    c.add_argument(
        "plan",
        help="terraform show -json output, or a Checkov / Trivy JSON report (file, or - for stdin)",
    )
    c.add_argument(
        "--scan",
        action="append",
        metavar="REPORT",
        help="a Checkov (-o json) or Trivy (config -f json) report to add; repeatable",
    )
    c.add_argument("--format", choices=["text", "markdown", "json", "sarif"], default="text")
    c.add_argument("--json-out", help="also write the JSON report here")
    c.add_argument("--markdown-out", help="also write the Markdown report here")
    c.add_argument("--sarif-out", help="also write SARIF 2.1.0 (GitHub code scanning) here")
    c.add_argument(
        "--sarif-category",
        default="cra-guardrail",
        help="code scanning category, so several plans in one repo keep separate alerts",
    )
    c.add_argument(
        "--fail-on",
        choices=["high", "medium", "low", "never"],
        default="high",
        help="exit 1 when a finding has this severity or higher (default: high)",
    )
    c.add_argument(
        "--only-changed",
        action="store_true",
        help="report only resources the plan creates, updates or replaces",
    )
    c.add_argument("--crosswalk", help="crosswalk.json for NIST CSF 2.0 / ISO 27001 mappings")
    c.add_argument(
        "--tf-dir",
        help="root module directory, to find each finding's .tf line "
        "(default: the plan file's directory)",
    )
    c.add_argument("--repo-root", default=".", help="paths in comments are relative to this")
    c.add_argument(
        "--github",
        action="store_true",
        help="write annotations and the job summary, and comment on the pull request",
    )
    c.add_argument("--no-comment", dest="comment", action="store_false")
    c.add_argument("--no-inline", dest="inline", action="store_false")
    c.add_argument(
        "--upload-sarif",
        action="store_true",
        help="with --github: send the SARIF to code scanning (security-events: write)",
    )
    c.set_defaults(func=cmd_check)

    x = sub.add_parser("fetch-crosswalk", help="download NIST's crosswalks into a JSON file")
    x.add_argument("out", help="where to write crosswalk.json")
    x.set_defaults(func=cmd_fetch_crosswalk)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    # Our own debug lines log each request and status; the HTTP client's are only noise.
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    if not args.verbose:
        logging.getLogger("httpx").setLevel(logging.WARNING)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
