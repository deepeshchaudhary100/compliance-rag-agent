# Checkov and Trivy results in the audit

`cra-audit` and the chat's **Upload snapshot** accept the JSON reports of
[Checkov](https://www.checkov.io/) and [Trivy](https://trivy.dev/) misconfiguration scans,
next to `terraform show -json` and Cloud Asset exports. Their failed checks join the native
rules' findings:

- A check that tests what a native rule tests (Checkov `CKV_GCP_2` and Trivy `AVD-GCP-0071`
  are both "SSH open to the internet", native `GCP-FW-001`) takes that rule's NIST SP 800-53,
  PCI DSS and CIS controls and severity. When the plan is audited too, it is folded into the
  native finding ("Also reported by Checkov CKV_GCP_2"), which keeps its draft HCL fix.
- A check in a well-defined family (public access, unrestricted ingress, customer-managed
  keys, audit logging, key rotation, GKE node integrity, ...) takes that family's NIST
  controls; CSF 2.0 and ISO/IEC 27001 follow from NIST's crosswalk, as for native findings.
- Every other failed check is still reported, marked "not mapped yet".

The mapping is in [`src/cra/audit/scanner_map.py`](../../src/cra/audit/scanner_map.py).

## Run it

```bash
# Scan the Terraform, then audit the plan with the scanner's results
checkov -d . --framework terraform -o json --compact --quiet > checkov.json
trivy config -f json -o trivy.json .
terraform show -json plan.tfplan > plan.json

cra-audit -v check plan.json --scan checkov.json --scan trivy.json --tf-dir .

# Or a scanner report on its own (no plan): findings still point at their .tf block
cra-audit -v check checkov.json --tf-dir .
```

Checkov exits 1 when checks fail; that is expected here, the report is still written.

Real output to try it on: [`tests/audit/fixtures/scanners/checkov.json`](../../tests/audit/fixtures/scanners/checkov.json)
is Checkov 3.4.17's report for [`tests/audit/fixtures/guardrail`](../../tests/audit/fixtures/guardrail);
[`trivy.json`](../../tests/audit/fixtures/scanners/trivy.json) follows Trivy's report format.

```bash
cra-audit check tests/audit/fixtures/guardrail/plan.json \
  --scan tests/audit/fixtures/scanners/checkov.json \
  --scan tests/audit/fixtures/scanners/trivy.json \
  --tf-dir tests/audit/fixtures/guardrail --fail-on never
```

## In the pull request guardrail

```yaml
- run: checkov -d infra --framework terraform -o json --compact --quiet > checkov.json || true
- uses: deepeshchaudhary100/compliance-rag-agent/guardrail@main
  with:
    plan-json: infra/plan.json
    working-directory: infra
    scan-results: checkov.json
```

Scanner findings get the same summary comment, inline comments on changed lines, SARIF
upload and fail-on threshold as native findings. They carry the tool's documentation link
instead of a draft fix of ours.
