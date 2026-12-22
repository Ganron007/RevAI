"""Regression tests for Stage-3 Approach 1 report_defs producer fixes."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _layout  # noqa: E402

_layout.add_module_dir("revai/v2_lib.py")
from core import report_defs  # noqa: E402


def test_summarize_row_keeps_nonempty_capa_attack_and_mbc_ids():
    row = {
        "name": "reference Base64 string",
        "attack": [
            {
                "parts": ["Defense Evasion", "Obfuscated Files or Information"],
                "tactic": "Defense Evasion",
                "technique": "Obfuscated Files or Information",
                "subtechnique": "",
                "id": "T1027",
            }
        ],
        "mbc": [
            {
                "parts": ["Data", "Encode Data", "Base64"],
                "objective": "Data",
                "behavior": "Encode Data",
                "method": "Base64",
                "id": "C0026.001",
            },
            {
                "parts": ["Data", "Check String"],
                "objective": "Data",
                "behavior": "Check String",
                "method": "",
                "id": "C0019",
            },
        ],
    }
    summary = report_defs._summarize_row(row, limit=200)
    assert "name=reference Base64 string" in summary
    assert "attack=T1027" in summary
    assert "mbc=C0026.001|C0019" in summary

    empty_row = {"name": "linked against libcurl", "attack": [], "mbc": []}
    empty_summary = report_defs._summarize_row(empty_row, limit=200)
    assert "attack=none" in empty_summary
    assert "mbc=none" in empty_summary


def test_build_section_row_manifest_hints_payload_sql_source(monkeypatch, tmp_path):
    sha = "a" * 64
    case = tmp_path / sha / "agentic"
    deep = case / "deep_dive"
    deep.mkdir(parents=True)
    (deep / "01-tools-raw.json").write_text(
        json.dumps(
            {
                "payload_sql": {
                    "ghidra": {
                        "functions": [{"addr": "4205369", "name": "curl_formadd"}],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("REVAI_RUN_MODE", "agentic")
    monkeypatch.setattr(report_defs, "case_dir", lambda _sha, _mode=None: case)

    manifest = report_defs.build_section_row_manifest(sha, "4. Static Code Analysis")
    assert "payload_sql.ghidra.functions" in manifest
    assert "source: deep_dive_agentic" in manifest
    assert "row_or_rule: $.payload_sql.ghidra.functions[i]" in manifest


def test_key_evidence_heading_marks_narrative_context_only():
    src = _layout.resolve("revai/core/report_defs.py").read_text(encoding="utf-8")
    assert "### key_evidence (triage) — NARRATIVE CONTEXT ONLY" in src
    assert "cite source field exactly" not in src


def test_scrub_preserves_nested_parens_in_source_citation(monkeypatch, tmp_path):
    from quality import repairs

    monkeypatch.setattr(repairs, "case_dir", lambda _sha: tmp_path)
    monkeypatch.setattr(repairs, "collect_evidence_text", lambda _d: ("benign", []))
    monkeypatch.setattr(repairs, "_iocs_rendered_evidence", lambda _d: "")

    line = (
        "| Scripting | run PowerShell expression | "
        "(source: capa (payload_feedback), query_or_table: "
        "deep_dive/01-tools-raw.json, row_or_rule: "
        "payload_feedback.tools.capa.top_rules[2]) |\n"
    )
    out = repairs._strip_unverified_indicators(line, "a" * 64)
    assert "[redacted: not in evidence]" not in out
    assert "payload_feedback.tools.capa.top_rules[2]" in out


def test_section_publisher_hints_exact_yara_and_malcat_yara_hits_paths():
    src = _layout.resolve("revai/section_publisher.py").read_text(encoding="utf-8")
    assert "$.yara.matches[i]" in src
    assert "$.malcat.views.yara_hits[i]" in src
    assert "$.deep_source" in src
    assert src.count("$.malcat.views.yara_hits[i]") >= 2
