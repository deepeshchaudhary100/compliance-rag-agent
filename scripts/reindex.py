"""Rebuild the index when its inputs changed: sources.yaml (a source URL), the raw files
(an uploaded PDF), or data/raw/reindex-requested. Fetches auto sources first (a saved web
page instead of a PDF is fetched again). Exit 0: rebuilt, 3: nothing to do, 4: partly
built (embedding quota), 1: failed. After 1 or 4 the inputs stamp is removed, so the next
hourly run retries; the watched flag is not re-created (that would restart it at once)."""

import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cra.config import get_settings  # noqa: E402
from cra.corpus.reindex import inputs_stamp, should_rebuild  # noqa: E402

NOTHING_TO_DO = 3
PARTIAL = 4


def main() -> int:
    settings = get_settings()
    sources, raw = Path("sources.yaml"), settings.raw_dir
    raw.mkdir(parents=True, exist_ok=True)
    flag = raw / "reindex-requested"
    stamp = settings.index_dir / "inputs-stamp.json"
    if not should_rebuild(sources, raw, stamp):
        flag.unlink(missing_ok=True)  # a request on a complete, current index is a no-op
        print("index up to date")
        return NOTHING_TO_DO
    flag.unlink(missing_ok=True)
    here = Path(__file__).resolve().parent
    # A failed fetch (one source blocked) still lets the others be indexed.
    subprocess.run([sys.executable, str(here / "fetch_corpus.py")], check=False)
    rc = subprocess.run([sys.executable, str(here / "ingest.py")], check=False).returncode
    if rc:
        stamp.unlink(missing_ok=True)  # inputs differ from the index: the hourly run retries
        return PARTIAL if rc == PARTIAL else 1
    stamp.parent.mkdir(parents=True, exist_ok=True)
    stamp.write_text(json.dumps(inputs_stamp(sources, raw)))
    print("index rebuilt")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
