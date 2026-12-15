"""The weekly learning report email: what discovery found, what the self-test measured
and tuned, the latest eval, and how chat went. Reads files written by the weekly jobs."""

import json
from pathlib import Path


def _read(path: Path) -> dict | None:
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return None


def _pct(v) -> str:
    return f"{v:.0%}" if isinstance(v, int | float) else "n/a"


def build_report(data_dir: Path, outcomes: list[dict]) -> tuple[str, str]:
    data_dir = Path(data_dir)
    lines = []

    disc = _read(data_dir / "discovery" / "report.json")
    lines.append("== New and changed documents ==")
    if disc is None:
        lines.append("no discovery run yet")
    else:
        for pid, row in disc.get("publishers", {}).items():
            bits = []
            if row.get("new"):
                bits.append(f"{row['new']} new: " + ", ".join(row.get("added", [])))
            if row.get("updated"):
                bits.append(f"{row['updated']} updated")
            if row.get("new_version"):
                bits.append(f"NEW VERSION {row.get('latest_version')} (licensed: upload it)")
            elif row.get("latest_version"):
                bits.append(f"version {row['latest_version']} (unchanged)")
            if row.get("skipped_full"):
                bits.append(f"{row['skipped_full']} skipped: index at its size limit")
            bits += [f"error: {e}" for e in row.get("errors", [])]
            lines.append(f"- {pid}: " + ("; ".join(bits) if bits else "nothing new"))
        refreshed = disc.get("sources_refresh") or []
        notable = [r for r in refreshed if r.get("status") != "unchanged"]
        lines.append(
            f"Indexed PDFs re-checked: {len(refreshed)}, "
            f"{sum(r.get('status') == 'unchanged' for r in refreshed)} unchanged"
        )
        for r in notable:
            extra = " (new link on its page)" if r.get("new_link") else ""
            lines.append(
                f"- {r['source']} {r.get('file', '')}: {r['status']}{extra} - {r.get('detail', '')}"
            )
        if disc.get("proposed_publishers"):
            lines.append(
                "Proposed new sources (see the approval email): "
                + ", ".join(disc["proposed_publishers"])
            )

    st = _read(data_dir / "selftest" / "report.json")
    lines.append("")
    lines.append("== Self-test (questions written from the index) ==")
    if st is None:
        lines.append("no self-test yet")
    else:
        now = (st.get("scored") or [{}])[0]
        lines.append(
            f"{st.get('questions', 0)} questions: hit@5 {_pct(now.get('hit5'))}, "
            f"MRR {now.get('mrr', 'n/a')}"
        )
        weak = sorted(st.get("per_source_hit5", {}).items(), key=lambda kv: kv[1])
        lines.append("Per source: " + ", ".join(f"{s}: {_pct(v)}" for s, v in weak))
        if st.get("adopted"):
            lines.append(f"Adopted new retrieval settings: {st['adopted']}")
        elif st.get("golden"):
            lines.append("A better setting was found but kept out: the golden set got worse.")
        else:
            lines.append("Retrieval settings unchanged (the current ones scored best).")

    ev = _read(data_dir / "eval" / "results.json")
    lines.append("")
    lines.append("== Latest eval (golden set) ==")
    if ev is None:
        lines.append("no eval results")
    else:
        r = next(iter(ev.get("retrieval", {}).values()), {})
        a = next(iter(ev.get("answers", {}).values()), {})
        lines.append(
            f"run {ev.get('run', '?')}: recall@5 {_pct(r.get('recall_at_5'))}, "
            f"MRR {r.get('mrr', 'n/a')}, faithfulness {_pct(a.get('faithfulness'))}, "
            f"citation accuracy {_pct(a.get('citation_accuracy'))}"
        )

    lines.append("")
    lines.append("== Chat, last 7 days ==")
    totals: dict[str, int] = {}
    for o in outcomes:
        totals[o["outcome"]] = totals.get(o["outcome"], 0) + o["count"]
    lines.append(", ".join(f"{n} {k}" for k, n in sorted(totals.items())) or "no questions")
    return "rag.vexibit.com: weekly learning report", "\n".join(lines) + "\n"
