"""Email the weekly learning report (cra.eval.weekly_report) to REPORT_EMAIL."""

import sys
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cra.access.mailer import build_mailer  # noqa: E402
from cra.config import get_settings  # noqa: E402
from cra.eval.weekly_report import build_report  # noqa: E402
from cra.ops.store import UsageLedger  # noqa: E402


def main() -> int:
    settings = get_settings()
    ledger = UsageLedger(settings.data_dir / "ops.db", prices=settings.model_price_map)
    subject, body = build_report(settings.data_dir, ledger.outcomes(date.today(), days=7))
    print(body)
    to = settings.report_email or settings.owner_email
    if not to:
        print("no REPORT_EMAIL or OWNER_EMAIL: not sent")
        return 0
    sent = build_mailer(settings).send(to, subject, body)
    print("sent" if sent else "not sent (mail not configured)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
