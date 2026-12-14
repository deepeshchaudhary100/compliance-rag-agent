"""Refresh data/crosswalk.json from NIST (CSF 2.0 and ISO/IEC 27001:2022 mappings for
SP 800-53 Rev. 5). Run weekly by the eval unit; exit 1 keeps the previous file."""

import sys
from datetime import UTC, datetime
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cra.access.mailer import build_mailer  # noqa: E402
from cra.config import get_settings  # noqa: E402
from cra.crosswalk import refresh  # noqa: E402

UA = "compliance-rag-agent/0.1 (+https://rag.vexibit.com; weekly crosswalk refresh)"
MAX_BYTES = 40 * 1024 * 1024


def main() -> int:
    settings = get_settings()
    client = httpx.Client(headers={"User-Agent": UA}, follow_redirects=True, timeout=120)

    def get(url: str) -> bytes:
        resp = client.get(url)
        resp.raise_for_status()
        if not resp.url.host.endswith("nist.gov"):
            raise ValueError(f"redirected off nist.gov: {resp.url}")
        if len(resp.content) > MAX_BYTES:
            raise ValueError(f"{url} is larger than {MAX_BYTES} bytes")
        return resp.content

    def get_text(url: str) -> str:
        return get(url).decode("utf-8", "replace")

    try:
        stats = refresh(
            settings.crosswalk_file, get, datetime.now(UTC).date().isoformat(), get_text
        )
    except (httpx.HTTPError, ValueError, KeyError) as exc:
        print(f"crosswalk refresh failed: {exc}", file=sys.stderr)
        to = settings.report_email or settings.owner_email
        if to:
            build_mailer(settings).send(
                to,
                "Crosswalk refresh failed",
                f"{exc}\n\nThe previous NIST crosswalk is still in use; the VM retries "
                "tomorrow. If NIST moved a file and no link to it was found, update the "
                "known URL in src/cra/crosswalk.py.",
            )
        return 1
    if stats["moved"]:
        print(f"crosswalk: NIST moved {stats['moved']}; found and used {stats['sources']}")
    print(f"crosswalk refreshed: {stats}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
