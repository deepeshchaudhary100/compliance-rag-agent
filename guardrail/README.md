# Terraform compliance guardrail (GitHub Action)

Catches GCP misconfigurations at pull-request review instead of after `terraform apply`.
The action audits a `terraform show -json` plan with the same 30 deterministic rules the
[compliance agent](../docs/SYSTEM_OVERVIEW.md#gcp-audit) runs, optionally together with Checkov or
Trivy reports (`scan-results`), and on the pull request it posts:

- **One summary comment** (updated on every push, never duplicated): each failing rule,
  severity, the Terraform address and the file and line that declare it, NIST SP 800-53 r5,
  PCI DSS v4.0 and CIS GCP v3.0.0 control ids, the NIST CSF 2.0 and ISO/IEC 27001:2022
  controls they map to, and a draft HCL fix to copy.
- **Inline review comments** on the changed lines of the offending `resource` block, each with
  its fix. A finding is commented once per PR.
- **One-click fixes.** Where the fix is a change to the flagged lines themselves, the inline
  comment is a GitHub suggestion, so **Commit suggestion** applies it: the firewall's
  `source_ranges` narrowed to the IAP range (only when the rule exists for SSH/RDP), a public
  `google_storage_bucket_iam_member` removed, `uniform_bucket_level_access = true`, a VM's
  `access_config` removed, `can_ip_forward = false`, Shielded VM secure boot on, Cloud SQL
  backups on. The result keeps `terraform fmt` happy. Findings without a safe line-level change
  (a broad IAM role, an old key) keep the drafted fix only.
- **Code scanning (optional, `sarif: true`)**: the same findings as SARIF 2.1.0 in the
  repository's Security tab and as a code scanning check on the PR, with `security-severity`
  and the control ids as tags.
- **Annotations** on the Files tab and a **job summary**. These need no token, so pull requests
  from forks (read-only token) still see every finding.

The check fails when a finding meets `fail-on` (default `high`), so branch protection can
block the merge. Findings come from code, not a model: the plan is read as data, nothing is
applied, and the action never contacts the agent's server. It runs entirely in the runner;
the only network calls are the package install, NIST's crosswalk files (cached weekly, optional)
and the GitHub API for the comments.

## Use it

Your job makes the plan (with your usual credentials); the action audits it:

```yaml
on: pull_request
permissions:
  contents: read
  pull-requests: write # comments; without it you still get annotations and the summary
  security-events: write # only with sarif: true
jobs:
  terraform:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: hashicorp/setup-terraform@v3
        with:
          terraform_wrapper: false
      - run: |
          terraform -chdir=infra init -input=false
          terraform -chdir=infra plan -input=false -out=tfplan
          terraform -chdir=infra show -json tfplan > plan.json
      - uses: deepeshchaudhary100/compliance-rag-agent/guardrail@main # pin a commit SHA in production
        with:
          plan-json: plan.json
          working-directory: infra
          fail-on: high
          sarif: true # optional: also show findings in code scanning
```

| Input | Default | Meaning |
|---|---|---|
| `plan-json` | (required) | `terraform show -json` output of a saved plan (or of state). |
| `scan-results` | (none) | Space-separated Checkov (`-o json`) or Trivy (`config -f json`) reports to add; see [`examples/scanners`](../examples/scanners). |
| `working-directory` | `.` | Root module directory; local modules (`./`, `../` sources) are followed to find each block's file and line. |
| `fail-on` | `high` | `high`, `medium`, `low` or `never`. |
| `only-changed` | `true` | Report only resources the plan creates, updates or replaces, so a PR is not blamed for existing debt. |
| `comment` / `inline` | `true` / `true` | Summary comment / inline review comments. |
| `sarif` | `false` | Upload SARIF to code scanning (free on public repositories; private ones need GitHub Advanced Security). Needs `security-events: write`. |
| `sarif-category` | `cra-guardrail` | Code scanning category; give each audited plan its own. |
| `crosswalk` | `true` | Map 800-53 controls to CSF 2.0 and ISO 27001 with NIST's published crosswalks. |
| `github-token` | `github.token` | Needs `pull-requests: write` to comment. |
| `verbose` | `false` | Debug logs, including every GitHub API call and its status. |

Outputs: `findings`, `high`, `failed` (`true`/`false`), `report` (path of the JSON report) and
`sarif` (path of the SARIF file, written even when it is not uploaded).

## Run it locally

```sh
uv pip install "compliance-rag-agent[audit] @ git+https://github.com/deepeshchaudhary100/compliance-rag-agent"
terraform show -json tfplan > plan.json
cra-audit -v check plan.json --tf-dir . --only-changed            # text; exit 1 on high findings
cra-audit check plan.json --format markdown > report.md           # what the PR comment shows
cra-audit check plan.json --format json --fail-on never           # machine-readable
cra-audit check plan.json --format sarif > guardrail.sarif        # for any SARIF viewer
cra-audit fetch-crosswalk crosswalk.json && cra-audit check plan.json --crosswalk crosswalk.json
cra-audit check plan.json --scan checkov.json --scan trivy.json  # add scanner results
```

Exit codes: `0` pass, `1` a finding at or above `--fail-on`, `2` the input is not
`terraform show -json`, Checkov or Trivy output.

## Demo

[`examples/guardrail`](../examples/guardrail) is a small GCP stack that is clean on `main` apart from one
low finding (its bucket uses Google-managed encryption keys, GCP-GCS-003).
[`guardrail-demo.yml`](../.github/workflows/guardrail-demo.yml) plans it on every pull
request that touches it, offline (a placeholder token and `-refresh=false`, so no Google
account is needed and nothing is applied), and runs this action on the plan. Pull requests
labelled [`guardrail-demo`](https://github.com/deepeshchaudhary100/compliance-rag-agent/pulls?q=label%3Aguardrail-demo)
weaken the stack on purpose (SSH and RDP open to the internet, a public bucket, `roles/editor`
for a CI service account, a VM with a public IP) to show the comments, the one-click
suggestions, the code scanning alerts and the failing check. The workflow also runs on `main`,
so code scanning has a clean baseline to compare pull requests with.

## Limits

- Native rules are GCP only (the `google` provider); other providers' resources are skipped.
  Checkov and Trivy results for any provider are reported, mapped only for GCP.
- Values Terraform only knows after apply (for example a name built from another resource's
  generated id) are not in the plan, so a rule that needs them cannot fire on that plan.
- Drafted fixes are for a human to review. Only line-level fixes become GitHub suggestions, and
  only when the lines they change are in the pull request's diff (GitHub's own rule).
