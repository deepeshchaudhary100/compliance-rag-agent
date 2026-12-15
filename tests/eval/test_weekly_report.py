"""The weekly learning report: what was found, tested, tuned and measured."""

import json

from cra.eval.weekly_report import build_report


def _write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))


def test_report_sums_up_discovery_selftest_tuning_eval_and_chat(tmp_path):
    _write(
        tmp_path / "discovery" / "report.json",
        {
            "publishers": {
                "nist": {"new": 1, "updated": 0, "added": ["https://n/800-207.pdf"], "errors": []},
                "pci": {
                    "new": 0,
                    "updated": 0,
                    "errors": [],
                    "latest_version": "4.1",
                    "new_version": True,
                },
                "enisa": {"new": 0, "updated": 0, "errors": ["could not read https://e/p"]},
            },
            "proposed_publishers": ["www.cisa.gov"],
        },
    )
    _write(
        tmp_path / "selftest" / "report.json",
        {
            "questions": 40,
            "scored": [{"tuning": {"pool": 20, "rrf_k": 60}, "hit5": 0.8, "mrr": 0.6}],
            "per_source_hit5": {"nist-800-53r5": 0.9, "gcp-security": 0.5},
            "adopted": {"pool": 30, "rrf_k": 60},
        },
    )
    _write(
        tmp_path / "eval" / "results.json",
        {
            "run": "2026-12-14T09:11:41+00:00",
            "retrieval": {"hybrid_rerank": {"recall_at_5": 0.84, "mrr": 0.68}},
            "answers": {"hybrid_rerank": {"faithfulness": 0.97, "citation_accuracy": 0.79}},
        },
    )
    outcomes = [
        {"day": "2026-12-14", "outcome": "answered", "count": 12},
        {"day": "2026-12-13", "outcome": "llm_unavailable", "count": 2},
    ]
    subject, body = build_report(tmp_path, outcomes)
    assert "weekly" in subject.lower()
    assert "800-207" in body and "PCI" not in body or "4.1" in body
    assert "4.1" in body and "www.cisa.gov" in body
    assert "could not read https://e/p" in body
    assert "80%" in body and "gcp-security: 50%" in body
    assert "pool" in body and "30" in body  # the adopted tuning
    assert "84%" in body and "97%" in body
    assert "12 answered" in body and "2 llm_unavailable" in body


def test_report_works_before_anything_has_run(tmp_path):
    subject, body = build_report(tmp_path, [])
    assert "no discovery run yet" in body and "no self-test yet" in body


def test_report_is_sent_after_the_weekly_selftest():
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    svc = (root / "deploy/systemd/cra-selftest.service").read_text()
    assert svc.index("--selftest") < svc.index("--report")
    assert "--report)" in (root / "deploy/run-eval.sh").read_text()


def test_report_lists_amended_and_blocked_indexed_documents(tmp_path):
    import json

    from cra.eval.weekly_report import build_report

    (tmp_path / "discovery").mkdir()
    (tmp_path / "discovery" / "report.json").write_text(
        json.dumps(
            {
                "publishers": {},
                "sources_refresh": [
                    {
                        "source": "rbi-ppi",
                        "file": "rbi-ppi.pdf",
                        "status": "updated",
                        "detail": "900 KB",
                        "new_link": True,
                    },
                    {
                        "source": "npci-upi",
                        "file": "npci-upi.pdf",
                        "status": "blocked",
                        "detail": "a web page came back",
                    },
                    {
                        "source": "rbi-pa",
                        "file": "rbi-pa.pdf",
                        "status": "unchanged",
                        "detail": "not modified",
                    },
                ],
            }
        )
    )
    _, body = build_report(tmp_path, [])
    assert "Indexed PDFs re-checked: 3, 1 unchanged" in body
    assert "rbi-ppi rbi-ppi.pdf: updated (new link on its page)" in body
    assert "npci-upi npci-upi.pdf: blocked" in body
