"""Answer a few example questions once and save them for the public demo (data/examples.json).

Run after ingest: `python scripts/build_examples.py`. The UI shows these instantly to
visitors who are not signed in, so the public page costs no model calls.
"""

import json
import sys
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cra.agent.factory import build_agent  # noqa: E402
from cra.config import get_settings  # noqa: E402
from cra.ops.store import UsageLedger  # noqa: E402

QUESTIONS = [
    "What does NIST SP 800-53 AC-6 least privilege require?",
    "How should SSH access to Compute Engine VMs be restricted?",
    "What does PCI DSS v4 require for inbound traffic to the cardholder data environment?",
    "How often should service account keys be rotated, and what is better than keys?",
    "Which controls cover audit logging, and what should be logged?",
]


def main() -> int:
    settings = get_settings().for_batch()
    agent = build_agent(settings)
    # Same ledger as /api/chat, so these calls show on /admin/usage too.
    ledger = UsageLedger(settings.data_dir / "ops.db", prices=settings.model_price_map)
    out = []
    for q in QUESTIONS:
        try:
            answer = agent.run(q)
        except Exception as exc:  # one slow or failed question must not lose the others
            print(f"[skip] {q}: {type(exc).__name__}: {exc}")
            continue
        day = datetime.now(UTC).date()
        ledger.record_trace(answer.trace, day)
        ledger.outcome("examples", day)
        out.append(
            {
                "question": q,
                "text": answer.text,
                "grounded": answer.grounded,
                "citations": [c.model_dump() for c in answer.citations],
                "model": next(
                    (t.get("model") for t in reversed(answer.trace) if t.get("model")), None
                ),
                "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
            }
        )
        print(f"[ok] {q} ({len(answer.citations)} citations)")
    if not out:
        print("[error] no example answered; examples.json left unchanged")
        return 1
    path = settings.data_dir / "examples.json"
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(out, indent=2))
    tmp.replace(path)
    print(f"[ok] wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
