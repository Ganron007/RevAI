"""RC-32: one bounded orphan-table repair pass for both v2 reports.

Run `a2386cbd` failed publish on exactly one issue -- `orphan_tables:3`
against the gate's cap of 2 -- with both reports complete and every other
check clean. RC-11 removed the schema rejection so repairs cannot lose
sections; the writer is told to separate tables but still occasionally dumps
them back to back. The repair mirrors the stub retry: regenerate ONLY the
sections containing orphan pairs, once, and keep a replacement only when it
carries no orphan pair itself.
"""
import json
import sys
from pathlib import Path

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS))
from _layout import resolve  # noqa: E402

sys.path.insert(0, str(resolve("revai/v2_lib.py").parent))
import report_quality as RQ  # noqa: E402

from _report_fixtures import structured_tool_response  # noqa: E402

SHA = "a" * 64
BROKEN_TITLE = "6. Network Indicators & C2"


def _broken_section(title: str) -> str:
    table = "| col | val |\n| --- | --- |\n| r1 | v1 |"
    return (f"## {title}\n\n" + "\n\n".join([table] * 4) +
            "\n\nThe tables above repeat the evidence rows for review, and "
            "this section carries enough prose to satisfy the style gate.")


def _fixed_section(title: str) -> str:
    table = "| col | val |\n| --- | --- |\n| r1 | v1 |"
    prose = ("The table above is bound to its cited evidence rows; the next "
             "one adds the domain indicators observed in the same corpus.")
    return (f"## {title}\n\n"
            + f"\n\n{prose}\n\n".join([table] * 4)
            + "\n\nTogether the tables summarise the indicator set with no "
              "dump-style layout.")


def test_count_table_orphans_matches_the_gate_rule():
    assert RQ.count_table_orphans(_broken_section(BROKEN_TITLE)) == 3
    assert RQ.count_table_orphans(_fixed_section(BROKEN_TITLE)) == 0
    # A table closed by a trailing blank line with no interpretation is an
    # EOF orphan (the gate's own rule, preserved byte-for-byte by the
    # refactored counter).
    assert RQ.count_table_orphans("| a |\n| --- |\n| b |\n\n") == 1


def _fake_llm(monkeypatch, break_titles: set[str]):
    import v2_lib as pub
    calls: list[str] = []

    def fake(prompt, **kwargs):
        calls.append(prompt)
        head = prompt.split("Rules", 1)[0]
        titles = [t for t in pub.TECHNICAL_REPORT_SECTIONS if f"- {t}" in head]
        bodies = []
        for t in titles:
            if "table-orphan gate" in prompt and t in break_titles:
                bodies.append(_fixed_section(t))
            elif t in break_titles:
                bodies.append(_broken_section(t))
            else:
                bodies.append(
                    f"## {t}\n\nGrounded analysis of {t.split('. ', 1)[-1]} "
                    "explains the observed artifact, its source and the "
                    "limits of the finding. The import table is small and "
                    "the strings are listed in the evidence appendix.")
        body = "\n\n".join(bodies)
        return structured_tool_response(body), {"markdown": body}

    monkeypatch.setattr(pub, "llm_report_structured", fake)
    return calls












# --------------------------------------------------------------------------
# RC-33 (2026-10-30, run 0aa935f2): the technical IoC section is assembled
# deterministically from iocs.json — the model cannot invent indicator-shaped
# strings there (the #42 MachineGuid class).
# --------------------------------------------------------------------------




# --------------------------------------------------------------------------
# RC-35 (2026-10-31, run 9d4b4c39): the MASTER's IoC section is deterministic
# too — run 9d4b4c39's master invented 12 indicator-shaped strings.
# --------------------------------------------------------------------------


# --------------------------------------------------------------------------
# RC-36 (2026-10-31, run 3b70ad56): one bounded unverified-IoC repair pass --
# the #42 class writes indicator-shaped strings from training data into
# model-authored prose; the deterministic IoC sections cannot reach those.
# --------------------------------------------------------------------------
def test_the_helper_rejects_a_section_that_keeps_the_indicator():
    import v2_lib as pub
    md = ("## 6. Network Indicators & C2\n\nThe sample contacts "
          "c2.beacon-evil.org over HTTPS.\n")
    calls = []

    def bad_retry(section, original):
        calls.append(section)
        return md  # still contains the indicator

    out, attempts = pub.retry_unverified_ioc_sections(
        md, ["6. Network Indicators & C2"],
        ["c2.beacon-evil.org"], bad_retry)
    assert calls == ["6. Network Indicators & C2"]
    assert attempts and not attempts[0]["accepted"]
    assert "c2.beacon-evil.org" in out  # unchanged


def test_the_helper_accepts_a_cleaned_section():
    import v2_lib as pub
    md = ("## 6. Network Indicators & C2\n\nThe sample contacts "
          "c2.beacon-evil.org over HTTPS for command-and-control.\n")
    cleaned = ("## 6. Network Indicators & C2\n\nNo command-and-control "
               "contact was observed in this run's evidence corpus, and the "
               "appendix lists the network metadata the tools actually "
               "recovered for review. The strings the writer had attributed "
               "to that contact are absent from every tool output bound to "
               "this execution, so the claim was removed rather than left "
               "unsupported for the reader.\n")
    out, attempts = pub.retry_unverified_ioc_sections(
        md, ["6. Network Indicators & C2"],
        ["c2.beacon-evil.org"], lambda s, o: cleaned)
    assert attempts and attempts[0]["accepted"]
    assert "c2.beacon-evil.org" not in out
    assert "No command-and-control" in out


def test_sections_containing_values_finds_defanged_and_plain():
    import v2_lib as pub
    md = ("## A\n\nplain-example.org here.\n\n## B\n\n"
          "defanged[.]example.org there.\n\n## C\n\nclean.\n")
    found = pub.sections_containing_values(
        md, ["A", "B", "C"],
        ["plain-example.org", "defanged[.]example.org"])
    assert sorted(found) == ["A", "B"]


def test_sections_containing_values_handles_doubled_backslashes():
    """Run d1ceae3f: the report text carries DOUBLED backslashes while the
    checker's values carry single ones -- the matcher must normalize both
    sides or the repair never finds the invented indicator."""
    import v2_lib as pub
    md = ("## 6. Network Indicators & C2\n\nThe sample reads "
          "HKEY_CURRENT_USER\\Software\\Borland\\Locales at "
          "startup.\n")
    found = pub.sections_containing_values(
        md, ["6. Network Indicators & C2"],
        [r"HKEY_CURRENT_USER\Software\Borland\Locales"])
    assert found == ["6. Network Indicators & C2"], found


# --------------------------------------------------------------------------
# RC-39 (2026-10-31): the per-section ROW MANIFEST -- each section's prompt
# carries its own citable artifact rows with exact locators, read from the
# artifacts directly (never the elided corpus). Kills the row-index
# mis-citation class and the insufficient explosion.
# --------------------------------------------------------------------------
def test_the_manifest_lists_rows_with_exact_locators(tmp_path, monkeypatch):
    import v2_lib
    case = tmp_path / "scripted"
    case.mkdir(parents=True)
    (case / "deep_dive").mkdir()
    (case / "deep_dive" / "01-tools-raw.json").write_text(json.dumps({
        "malcat": {"views": {"imports": [
            {"ea": 903352, "name": "kernel32.OutputDebugStringA", "num_refs": 1}]}}}))
    monkeypatch.setattr(v2_lib, "case_dir", lambda sha, mode=None: case)
    out = v2_lib.build_section_row_manifest("a" * 64, "6. Network Indicators & C2")
    assert "[`malcat.views.imports[0]`]" in out
    assert "kernel32.OutputDebugStringA" in out
    assert "the ONLY rows you may cite" in out


def test_deterministic_sections_have_no_manifest(tmp_path, monkeypatch):
    import v2_lib
    monkeypatch.setattr(v2_lib, "case_dir", lambda sha, mode=None: tmp_path)
    assert v2_lib.build_section_row_manifest("a" * 64, "8. Indicators of Compromise") == ""
    assert v2_lib.build_section_row_manifest("a" * 64, "5. Behavioral & Dynamic Analysis") == ""
