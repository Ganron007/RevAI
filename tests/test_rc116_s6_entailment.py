"""Regression pins for S6 claim_entailment & scrub fixes (RC-116)."""
from __future__ import annotations

import json
import pathlib
import sys

REVAI_DIR = pathlib.Path(__file__).resolve().parents[1] / "revai"
if str(REVAI_DIR) not in sys.path:
    sys.path.insert(0, str(REVAI_DIR))

import entailment as E  # noqa: E402
import section_publisher as SP  # noqa: E402


def test_strip_unverified_indicators_keeps_backtick_urls_and_db_cache_paths(
    tmp_path, monkeypatch
):
    import v2_lib

    sha = "a" * 64
    case = tmp_path / sha
    (case / "deep_dive").mkdir(parents=True)
    (case / "iocs.json").write_text(json.dumps({
        "urls": ["http://wecan.hasthe.techno"],
        "domains": ["wecan.hasthe.techno"],
    }))
    (case / "deep_dive" / "02-dynamic-pack.json").write_text(json.dumps({
        "procmon_summary": {
            "dropped_files_appdata": [
                r"C:\Users\Flare-VM\AppData\Local\Microsoft\Windows\Caches\{AFBF9F1A-8EE8-4C77-AF34-C647E37CA0D9}.1.ver0x0000000000000035.db"
            ]
        }
    }))
    monkeypatch.setattr(v2_lib, "LOGS_DIR", tmp_path)
    monkeypatch.setattr(SP, "LOGS_DIR", tmp_path, raising=False)
    monkeypatch.setattr(SP, "case_dir", lambda s, mode=None: tmp_path / s)

    md = (
        "- `http://wecan.hasthe.techno` (source: iocs, query_or_table: iocs.json, row_or_rule: $.urls[0])\n"
        "- The URL http://wecan.hasthe.techno, is hardcoded.\n"
        r"- C:\Users\Flare-VM\AppData\Local\Microsoft\Windows\Caches\{AFBF9F1A-8EE8-4C77-AF34-C647E37CA0D9}.1.ver0x0000000000000035.db" + "\n"
        "- Fabricated https://evil-c2.example.org/gate.php and evil-c2.example.org\n"
    )
    out = SP._strip_unverified_indicators(md, sha)
    assert "- `http://wecan.hasthe.techno`" in out
    assert "http://wecan.hasthe.techno," in out
    assert ".1.ver0x0000000000000035.db" in out
    assert "evil-c2.example.org" not in out
    assert "[redacted: not in evidence]" in out


def test_circular_allows_verdict_json_file_but_rejects_verdict_summary(tmp_path):
    case = tmp_path / "case"
    case.mkdir()
    (case / "verdict.json").write_text(json.dumps({
        "verdict": "Suspicious", "score": 65, "family_guess": "UPX"
    }))
    ok_claim = {
        "source": "llm_judge", "query": "verdict.json", "row": "$.score",
        "text": "The verdict score is 65.",
    }
    res_struct = E.verify_claim(ok_claim, '{"score": 65}', case)
    assert res_struct["status"] != "circular", res_struct
    located, check = E._ground_citation(ok_claim, case)
    assert located is not None and check["checks"]["literal_row_resolves"] is True, check

    bad_claim = {
        "source": "llm_judge", "query": "verdict.summary", "row": "$.score",
        "text": "The score is 65.",
    }
    res_bad = E.verify_claim(bad_claim, '{"score": 65}', case)
    assert res_bad["status"] == "circular", res_bad


def test_entailment_resolves_s6_schema_paths_strictly(tmp_path):
    case = tmp_path / ("b" * 64)
    (case / "deep_dive").mkdir(parents=True)
    (case / "quick_scan").mkdir(parents=True)
    (case / "intake-validation.json").write_text(json.dumps({
        "sha256": "b" * 64,
        "tool_summaries": {"malcat": {"file_path": "/opt/samples/s.vir"}},
        "source_decisions": {},
    }))
    (case / "deep_dive" / "05-deep-dive.json").write_text(json.dumps({
        "source": "deep_dive_agentic",
        "engine": "langgraph",
        "key_evidence": ["IsPE32"],
    }))
    (case / "dynamic-analysis-status.json").write_text(json.dumps({
        "status": {
            "frida_runtime": {
                "events": 239,
                "hook_coverage": {"apis_fired": ["CreateFileW", "GetProcAddress"]},
            }
        }
    }))
    (case / "deep_dive" / "02-dynamic-pack.json").write_text(json.dumps({
        "meta": {"post_pull": {"post_mortem": {"memory_harvest": {"ok": False, "reason": "pid-exited"}}}},
        "dynamic_stage": {"ok": True, "post_analysis": {"steps": {}}},
        "frida_summary": {"top_apis": [["GetProcAddress", 106], ["VirtualProtect", 4]]},
        "procmon_summary": {
            "persistence": {
                "drop_file": {"label": "Payload drop", "count": 1315},
                "wmi": {"label": "WMI usage", "count": 46},
            }
        },
    }))
    (case / "deep_dive" / "01-tools-raw.json").write_text(json.dumps({
        "malcat": {"file_summary": {"architecture": "X86"}, "views": {"imports": [{"name": "a"}]}},
        "capa": {"rule_count": 2, "top_rules": [{"name": "packed with generic packer"}]},
        "yara": {"rule_count": 1, "matches": [{"rule": "IsPE32"}]},
        "xor": {"xorsearch_ok": True, "candidates": ["Found XOR 00"]},
    }))
    (case / "rule.yara.json").write_text(json.dumps({"rule_path": "rule.yar"}))

    def _ground(source, query, row):
        located, check = E._ground_citation(
            {"source": source, "query": query, "row": row}, case
        )
        return located, check

    for src, qry, r in (
        ("intake_validation", "intake-validation.json", "$.sample_sha256"),
        ("intake-validation", "intake-validation.json", "$.path"),
        ("deep_dive/05-deep-dive.json", "deep_dive/05-deep-dive.json", "$.deep_source"),
        ("dynamic-analysis-status.json", "dynamic-analysis-status.json", "$.status.frida_runtime.apis_fired[1]"),
        ("frida", "deep_dive/02-dynamic-pack.json", "$.frida_summary.top_apis.GetProcAddress"),
        ("procmon", "deep_dive/02-dynamic-pack.json", "$.procmon_summary.persistence[1].count"),
        ("winre", "deep_dive/02-dynamic-pack.json", "$.post_analysis.post_mortem.memory_harvest.ok"),
        ("frida", "deep_dive/02-dynamic-pack.json", "$.dynamic_stage.post_analysis.memory_harvest.reason"),
        ("malcat", "deep_dive/01-tools-raw.json", "$.malcat.file_summary.arch"),
        ("malcat", "deep_dive/01-tools-raw.json", "$.malcat.import_count"),
        ("capa", "deep_dive/01-tools-raw.json", "$.malcat.capa.top_rules[0]"),
        ("yara", "rule.yara.json", "$.matches[0].rule"),
        ("malcat", "deep_dive/01-tools-raw.json", "$.malcat.yara.matches[0]"),
        ("xor", "deep_dive/01-tools-raw.json", "$.xor.xorsearch_candidates[0]"),
    ):
        loc, chk = _ground(src, qry, r)
        assert loc is not None and chk["checks"]["literal_row_resolves"] is True, (src, qry, r, chk)

    # Negative controls must STILL stay unresolved:
    for src, qry, r in (
        ("frida", "deep_dive/02-dynamic-pack.json", "$.frida_summary.top_apis.MissingApi"),
        ("procmon", "deep_dive/02-dynamic-pack.json", "$.procmon_summary.persistence[9].count"),
        ("malcat", "deep_dive/01-tools-raw.json", "$.malcat.layout[1]"),
        ("intake_validation", "intake-validation.json", "$.nonexistent"),
    ):
        loc, chk = _ground(src, qry, r)
        assert loc is None and chk["status"] in ("unresolved-row", "unresolved-source"), (src, qry, r, chk)
