"""Unit tests for RC-46 4-stage closure review (`revai/closure_review.py`)."""
from __future__ import annotations

import json
from pathlib import Path

from _layout import add_module_dir

add_module_dir("revai/closure_review.py")
import closure_review  # noqa: E402


def test_clean_audit_produces_clean_closed_review(tmp_path: Path) -> None:
    report = {
        "all_green": True,
        "stages": {
            "intake": {"ok": True, "checks": {}},
            "publish": {"ok": True, "checks": {}, "quality_pack": {"ok": True, "issues": []}},
        },
        "hollow_success": {"ok": True, "findings": []},
        "execution_identity": {"ok": True, "errors": {}},
    }
    review = closure_review.build_closure_review(tmp_path, audit_report=report)
    assert review["schema"] == "revai-closure-review/v1"
    assert review["closure_status"] == "clean"
    assert review["closed"] is True
    assert review["total"] == 0
    assert review["stages"]["gather"]["findings_collected"] == 0
    assert review["stages"]["check"]["ok"] is True

    out = closure_review.write_closure_review(tmp_path, review)
    assert out.is_file()
    loaded = json.loads(out.read_text(encoding="utf-8"))
    assert loaded["closure_status"] == "clean"


def test_blocking_findings_stay_open_until_dispositioned(tmp_path: Path) -> None:
    report = {
        "all_green": False,
        "stages": {
            "publish": {
                "ok": False,
                "checks": {"quality_pack_ok": False},
                "quality_pack": {"ok": False, "issues": ["uncited_claim_count: 1"]},
            }
        },
        "hollow_success": {"ok": False, "findings": [{"detail": "empty report section"}]},
        "execution_identity": {"ok": False, "errors": {"report-technical-v3.json": "run_id mismatch"}},
    }
    open_review = closure_review.build_closure_review(tmp_path, audit_report=report)
    assert open_review["closure_status"] == "open"
    assert open_review["closed"] is False
    assert open_review["total"] == 4
    assert open_review["blocking_open"] == 4
    assert all(f["disposition"] == "revise" for f in open_review["findings"])

    # Disposition every finding explicitly (mix of accept/defer/reject).
    disps = {}
    choices = ("accept", "defer", "reject", "accept")
    for f, choice in zip(open_review["findings"], choices):
        disps[f["id"]] = {
            "disposition": choice,
            "by": "analyst",
            "rationale": f"reviewed as {choice}",
            "at": "2026-12-21T12:00:00Z",
        }
    (tmp_path / closure_review.DISPOSITIONS_FILE).write_text(
        json.dumps(disps), encoding="utf-8"
    )

    closed_review = closure_review.build_closure_review(tmp_path, audit_report=report)
    assert closed_review["closure_status"] == "closed"
    assert closed_review["closed"] is True
    assert closed_review["blocking_open"] == 0
    assert closed_review["unresolved_count"] == 0
    assert closed_review["stages"]["address"]["analyst_overrides"] == 4
    assert closed_review["stages"]["check"]["ok"] is True


def test_invalid_disposition_override_is_ignored(tmp_path: Path) -> None:
    report = {
        "stages": {"yara_gen": {"ok": False, "checks": {"rule_yar": False}}},
        "hollow_success": {"ok": True, "findings": []},
        "execution_identity": {"ok": True, "errors": {}},
    }
    r1 = closure_review.build_closure_review(tmp_path, audit_report=report)
    fid = r1["findings"][0]["id"]
    r2 = closure_review.build_closure_review(
        tmp_path,
        audit_report=report,
        dispositions={fid: {"disposition": "magic_bypass", "by": "analyst"}},
    )
    assert r2["findings"][0]["disposition"] == "revise"
    assert r2["closed"] is False
    assert r2["stages"]["address"]["analyst_overrides"] == 0


def test_publish_skips_legacy_v2_checks_when_not_required(tmp_path: Path) -> None:
    report = {
        "stages": {
            "publish": {
                "ok": False,
                "checks": {
                    "legacy_v2_required": False,
                    "REPORT_MASTER_v2": False,
                    "REPORT_v2": False,
                    "REPORT_TECHNICAL_v2": False,
                    "v2_min_chars": False,
                    "v2_heads": False,
                    "v2_fresh_vs_deep": False,
                    "master_source_llm": False,
                    "tech2_source_llm": False,
                    "quality_pack_ok": False,
                },
                "quality_pack": {"ok": False, "issues": []},
            }
        },
        "hollow_success": {"ok": True, "findings": []},
        "execution_identity": {"ok": True, "errors": {}},
    }
    review = closure_review.build_closure_review(tmp_path, audit_report=report)
    assert len(review["findings"]) == 1
    summary = review["findings"][0]["summary"]
    assert "quality_pack_ok" in summary
    for legacy_key in ("REPORT_MASTER_v2", "REPORT_v2", "REPORT_TECHNICAL_v2", "v2_min_chars", "legacy_v2_required"):
        assert legacy_key not in summary
