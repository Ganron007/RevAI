"""RC-28 (deterministic verdict panel) and RC-29 (bounded section sweeper).

Run `683066829c23` shipped a master report with NO verdict panel row at all --
the panel's existence depended on the writer happening to render a table -- so
the hollow check could not compare panels (`verdict.panels_unreadable`). The
panel is machine data: `ensure_verdict_panel` makes exactly one panel state the
published verdict-of-record. The same run also lost two grounded technical
sections to provider stalls that ate both the first call and the RC-22 bounded
retry; the bounded sweeper re-calls ONLY the lost groups once, in order.
"""
import json
import os
import sys

import pytest


@pytest.fixture(autouse=True)
def _v2_run_mode(monkeypatch):
    monkeypatch.setenv('REVAI_RUN_MODE', 'agentic')

from pathlib import Path

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS))
from _layout import resolve  # noqa: E402

sys.path.insert(0, str(resolve("revai/v2_lib.py").parent))
import v2_lib  # noqa: E402
import report_quality as RQ  # noqa: E402

from _report_fixtures import structured_tool_response  # noqa: E402

SHA = "a" * 64


def _md_with_note() -> str:
    return (
        "# Executive Summary\n\n"
        "> **[Verdict calibration]** The published verdict for this sample "
        "is **suspicious**. The raw publish-model claim (malicious) was "
        "calibrated to suspicious.\n\n"
        "- The pipeline-locked verdict for this sample is \"malicious\".\n"
    )


def test_a_missing_panel_is_inserted_after_the_calibration_note():
    out = v2_lib.ensure_verdict_panel(_md_with_note(), "suspicious")
    note_at = out.find("[Verdict calibration]")
    panel_at = out.find("| Verdict | suspicious |")
    assert panel_at > note_at > -1, out
    assert out.count("| Verdict |") == 1, out
    assert RQ._panel_final_verdict(out) == "suspicious", out


def test_without_a_note_the_panel_follows_the_first_heading():
    md = "# Executive Summary\n\n- A finding.\n"
    out = v2_lib.ensure_verdict_panel(md, "malicious")
    assert out.index("| Verdict | malicious |") > out.index("# Executive")
    assert RQ._panel_final_verdict(out) == "malicious"


def test_a_correct_panel_is_kept_byte_for_byte():
    md = _md_with_note() + "| Verdict | suspicious |\n"
    assert v2_lib.ensure_verdict_panel(md, "suspicious") == md


def test_a_disagreeing_panel_is_corrected_to_the_published_label():
    md = _md_with_note() + "| Verdict | malicious |\n"
    out = v2_lib.ensure_verdict_panel(md, "suspicious")
    assert out.count("| Verdict |") == 1, out
    assert "| Verdict | suspicious |" in out, out
    assert "| Verdict | malicious |" not in out, out


def test_duplicate_panels_are_deduped():
    md = ("# Executive Summary\n\n| Verdict | benign |\n\nmiddle\n\n"
          "| Verdict | suspicious |\n")
    out = v2_lib.ensure_verdict_panel(md, "suspicious")
    assert out.count("| Verdict |") == 1, out
    assert RQ._panel_final_verdict(out) == "suspicious"


def test_an_unknown_label_leaves_the_report_unchanged():
    md = _md_with_note()
    assert v2_lib.ensure_verdict_panel(md, "") == md
    assert v2_lib.ensure_verdict_panel(md, "unknown") == md


def test_the_hollow_panel_check_passes_after_the_fix(tmp_path):
    import hollow_success

    master = _md_with_note()          # no panel: the run-5 defect
    technical = "# Technical Report\n\n| Verdict | suspicious |\n"
    case = tmp_path / "case"
    case.mkdir()
    (case / "REPORT-MASTER-v2.md").write_text(master, encoding="utf-8")
    (case / "REPORT-TECHNICAL-v2.md").write_text(technical, encoding="utf-8")
    before = hollow_success.check_verdict_panel_agreement(case)
    assert any(f.check == "verdict.panels_unreadable" for f in before), before
    (case / "REPORT-MASTER-v2.md").write_text(
        v2_lib.ensure_verdict_panel(master, "suspicious"), encoding="utf-8")
    after = hollow_success.check_verdict_panel_agreement(case)
    assert not after, [f.detail for f in after]


# ------------------------------------------------------------------ sweeper (v2 retired in v2.0.0)
