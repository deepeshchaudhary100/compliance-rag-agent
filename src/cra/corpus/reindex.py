"""When to rebuild the index: its inputs (sources.yaml and the raw files) changed since
the last build. Lets the server rebuild by itself after a source URL changes in the repo
or the owner uploads a source PDF."""

import hashlib
import json
from pathlib import Path


def inputs_stamp(sources_yaml: Path, raw_dir: Path) -> dict:
    files = {
        p.name: p.stat().st_size
        for p in sorted(Path(raw_dir).glob("*"))
        if p.is_file() and not p.name.startswith(".") and p.name != "reindex-requested"
    }
    from cra.corpus.ingest import CHUNK_VERSION

    return {
        "chunk_version": CHUNK_VERSION,
        "sources_yaml": hashlib.sha256(Path(sources_yaml).read_bytes()).hexdigest(),
        "raw_files": files,
    }


def needs_rebuild(sources_yaml: Path, raw_dir: Path, stamp_file: Path) -> bool:
    try:
        old = json.loads(Path(stamp_file).read_text())
    except (OSError, ValueError):
        return True
    return old != inputs_stamp(sources_yaml, raw_dir)


def should_rebuild(sources_yaml: Path, raw_dir: Path, stamp_file: Path) -> bool:
    """Rebuild only when the inputs differ from the last complete build. A partial or
    failed build removes the stamp, so it is retried; a reindex request on an index that
    already matches its inputs is redundant (and a rebuild would restart the eval)."""
    return needs_rebuild(sources_yaml, raw_dir, stamp_file)
