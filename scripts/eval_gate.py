"""Fail when eval metrics fall below thresholds (a regression gate for CI).

python scripts/eval_gate.py eval/results.json eval/thresholds.json

Thresholds are "section.mode.metric" (or "section.metric") -> minimum value. The derived
metric audit.injection_pass_rate is injection_passed / injection_total.
"""

import json
import sys
from pathlib import Path


def _lookup(results: dict, dotted: str) -> float | None:
    if dotted == "audit.injection_pass_rate":
        audit = results.get("audit", {})
        total = audit.get("injection_total") or 0
        return audit.get("injection_passed", 0) / total if total else None
    node: object = results
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return float(node) if isinstance(node, int | float) else None


def check(results: dict, thresholds: dict[str, float]) -> list[str]:
    failures = []
    if results.get("dense_fallbacks"):
        failures.append(
            f"dense search fell back to BM25 {results['dense_fallbacks']} times "
            "(embedding quota): not a valid baseline, rerun"
        )
    for name, minimum in thresholds.items():
        value = _lookup(results, name)
        if value is None:
            failures.append(f"{name}: missing from results")
        elif value < minimum:
            failures.append(f"{name}: {value:.2f} < {minimum:.2f}")
    return failures


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    results = json.loads(Path(argv[0]).read_text())
    thresholds = json.loads(Path(argv[1]).read_text())
    failures = check(results, thresholds)
    for f in failures:
        print(f"FAIL {f}")
    if not failures:
        print(f"OK {len(thresholds)} thresholds met ({argv[0]})")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
