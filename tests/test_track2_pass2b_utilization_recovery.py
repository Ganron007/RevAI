"""Regression tests for Track 2 Pass 2B (Track 1 cards, SignatureDB, recovery targeting, Stage 4 & Speakeasy 3.x)."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import patch

from _layout import resolve, source  # noqa: E402

_CODE_DIR = resolve("revai/core/tool_manifest.py").parent.parent
if str(_CODE_DIR) not in sys.path:
    sys.path.insert(0, str(_CODE_DIR))


def test_package_stage_evidence_wires_track1_cards_and_suppresses_na(tmp_path: Path) -> None:
    import v2_lib

    tools = {
        "_format": "elf",
        "elf": {
            "elf_ok": True,
            "elf_class": "ELF64",
            "machine": "EM_X86_64",
            "entrypoint": "0x401000",
            "sections": [{"name": ".text"}, {"name": ".rodata"}],
            "symbol_count": 12,
        },
        "diec": {"diec_ok": True, "compiler": ["GCC"], "packer": []},
        "lief": {"lief_ok": True, "format": "ELF", "sections": [{"name": ".text", "entropy": 5.9}]},
        "goresym": {"goresym_ok": True, "version": "1.20.14", "user_functions": [{"name": "main.run"}]},
        "findcrypt": {"findcrypt_ok": True, "crypto_count": 1, "crypto_hits": [{"algorithm": "AES"}]},
        "pe_imports": {"skipped": True, "reason": "not_applicable:elf"},
    }
    pack = v2_lib.package_stage_evidence(
        "deep_dive", tools, budget_chars=50000, sha="a" * 64, persist=False, sample_format="elf"
    )
    assert "ELF structure" in pack
    # Format-gated PE/.NET-only tools must not appear as "the stage did not supply a result".
    assert "`pe_imports`: the stage did not supply a result" not in pack
    assert "`floss`: the stage did not supply a result" not in pack
    assert "`ilspy`: the stage did not supply a result" not in pack


def test_quick_scan_and_deep_dive_cache_reuse_wiring() -> None:
    qs_src = source("revai/quick_scan_v2.py")
    dd_src = source("revai/deep_dive_agentic.py")
    assert "EvidenceAssembler.TOOL_CARDS" in qs_src
    assert "elf_analyze" in qs_src and "goresym_analyze" in qs_src and "upx_unpack" in qs_src
    assert "EvidenceAssembler.TOOL_CARDS" in dd_src
    assert "domain-findings.md" in dd_src

    import core.tool_manifest as tm

    for expected in ("malcat", "capa", "pe_imports", "yara", "floss", "lief", "diec", "packer", "revai_tools_sec", "revai_tools_sinks", "upx", "elf"):
        assert expected in tm.CACHEABLE_TRIAGE_TOOLS


def test_load_quick_tools_cache_verifies_sha_and_mode_dir(tmp_path: Path) -> None:
    import core.tool_manifest as tm

    sha = "c" * 64
    qs_dir = tmp_path / sha / "agentic" / "quick_scan"
    qs_dir.mkdir(parents=True)
    cache_file = qs_dir / "00-tools-raw.json"
    cache_file.write_text(json.dumps({
        "_cadre_provenance": {"sha256": sha},
        "lief": {"lief_ok": True},
        "diec": {"diec_ok": True},
    }), encoding="utf-8")

    with patch.object(tm, "case_dir", return_value=tmp_path / sha / "agentic"), \
         patch.object(tm, "LOGS_DIR", tmp_path):
        got = tm.load_quick_tools_cache(sha)
        assert got.get("lief", {}).get("lief_ok") is True

    # Mismatched sha256 stamp must be rejected.
    cache_file.write_text(json.dumps({
        "_cadre_provenance": {"sha256": "d" * 64},
        "lief": {"lief_ok": True},
    }), encoding="utf-8")
    with patch.object(tm, "case_dir", return_value=tmp_path / sha / "agentic"), \
         patch.object(tm, "LOGS_DIR", tmp_path):
        assert tm.load_quick_tools_cache(sha) == {}


def test_agentic_langgraph_unpack_ctx_and_domain_synthesis() -> None:
    import agentic_langgraph as lg

    findings = {
        "payload_feedback": {
            "engine": "upx -d",
            "payload_path": "/tmp/unpacked.exe",
            "payload_size": 131832,
            "ok": True,
            "malcat_summary": {
                "anomalies": ["ShellExecuteHooks"],
                "strings": ["wlogon", "unm0ve"],
                "imports": ["RegSetValueExA"],
                "functions": ["sub_401000"],
            },
            "capa_top_rules": ["persist via registry"],
        },
        "payload_sql": {"engine": "idasql", "ok": True, "function_count": 30},
    }
    ctx = lg._unpacked_image_context(findings)
    assert "ShellExecuteHooks" in ctx
    assert "wlogon" in ctx
    assert "persist via registry" in ctx
    assert "functions=30" in ctx

    per_domain = {
        "evasion": {
            "status": "understood",
            "answer": "Calls main.isSandbox checking PEB and debugger presence.",
            "evidence": ["goresym main.isSandbox@0x4bc5a0"],
            "tool_calls_used": 3,
        },
        "crypto": {
            "status": "partial",
            "answer": "Imports AES-GCM routines referencing license.dat.",
            "evidence": ["ida_decompile 0x4bc900"],
            "tool_calls_used": 2,
        },
    }
    shallow_reply = {
        "verdict": "suspicious",
        "confidence": 60,
        "summary": "Imports: not observed. YARA matched generic packer.",
        "key_evidence": ["yara generic"],
    }
    with patch.object(lg, "llm_judge", return_value=shallow_reply):
        ans = lg._domain_final_answer(per_domain, {}, "test-model", coerce=lambda x: dict(x))
    assert "main.isSandbox" in ans["summary"]
    assert "license.dat" in ans["summary"]
    assert any("domain:evasion" in str(e) for e in ans["key_evidence"])
    assert any("domain:crypto" in str(e) for e in ans["key_evidence"])


def test_signature_db_matches_all_three_dbs_and_tool_manifest_delegates() -> None:
    from recovery.signatures import DEFAULT_THRESHOLD, SignatureDB
    import core.tool_manifest as tm

    sig_dir = resolve("revai/signatures/winapi.json").parent
    db = SignatureDB(signature_dirs=[sig_dir], threshold=DEFAULT_THRESHOLD)

    # 1. winapi.json (external_symbol_contains only)
    win_hit = db.match({"name": "FUN_401000", "size": 64}, {"imports": ["VirtualAlloc"]})
    assert win_hit is not None and win_hit["score"] >= DEFAULT_THRESHOLD
    assert "VirtualAlloc" in win_hit["name"]

    # 2. crypto.json (strong 32-bit magic constants and multi-byte S-box)
    aes_hit = db.match(
        {"name": "FUN_402000", "size": 256},
        {"constants": [0x63, 0x7C, 0x77, 0x7B]},
    )
    assert aes_hit is not None and aes_hit["score"] >= DEFAULT_THRESHOLD
    assert aes_hit["name"] == "AES_encrypt"

    sha_hit = db.match(
        {"name": "FUN_402100", "size": 200},
        {"constants": [0x6A09E667]},
    )
    assert sha_hit is not None and sha_hit["score"] >= DEFAULT_THRESHOLD

    # 3. stdlib.json (external_symbol + string_ref with min/max size)
    mem_hit = db.match(
        {"name": "FUN_403000", "size": 64},
        {"imports": ["memcpy"], "strings": ["memcpy"]},
    )
    assert mem_hit is not None and mem_hit["score"] >= DEFAULT_THRESHOLD
    assert mem_hit["name"] == "memcpy"

    # tool_manifest.signature_match delegates to SignatureDB
    deleg = tm.signature_match("FUN_401000", imports=["VirtualAlloc"], size=64)
    assert deleg["matched"] is True and deleg["score"] >= DEFAULT_THRESHOLD
    assert deleg.get("source_db") == "winapi"


def test_agentic_recover_targeting_benign_cap_and_angr_fallback(tmp_path: Path) -> None:
    import agentic_recover_v4 as rv

    # Go stdlib boilerplate filtered while main.* stays prioritized.
    assert rv.is_boilerplate_function("runtime.mallocgc") is True
    assert rv.is_boilerplate_function("syscall.SyscallN") is True
    assert rv.is_boilerplate_function("internal/abi.Name") is True
    assert rv.is_boilerplate_function("main.isSandbox") is False
    assert rv.is_boilerplate_function("main.mutateSelf") is False

    # Write GoReSym user functions into deep_dive/01-tools-raw.json.
    dd_dir = tmp_path / "deep_dive"
    dd_dir.mkdir(parents=True)
    (dd_dir / "01-tools-raw.json").write_text(json.dumps({
        "goresym": {
            "user_functions": [
                {"FullName": "main.isSandbox", "Start": 0x4BC5A0, "End": 0x4BC700},
                {"FullName": "runtime.mallocgc", "Start": 0x401000, "End": 0x401200},
            ]
        }
    }), encoding="utf-8")

    class _FakeGhidra:
        def ghidra_query(self, session_id, sql, max_rows=100):
            if "FROM funcs" in sql:
                return {"rows": [
                    {"address": 0x401000, "name": "runtime.mallocgc", "size": 512},
                    {"address": 0x4BC5A0, "name": "FUN_004bc5a0", "size": 352},
                    {"address": 0x402000, "name": "FUN_00402000", "size": 900},
                ]}
            return {"rows": []}

    selected = rv.enumerate_functions(_FakeGhidra(), "ghidra-test", 5, case_root=tmp_path)
    names = [r["name"] for r in selected]
    assert "main.isSandbox" in names
    assert "runtime.mallocgc" not in names
    assert names[0] == "main.isSandbox"

    # Benign-control cap bounds candidate count.
    (tmp_path / "verdict.json").write_text(json.dumps({"verdict": "benign"}), encoding="utf-8")
    cap, reason = rv.benign_recovery_cap(tmp_path, 200)
    assert cap == 12 and reason is not None

    # Deobfuscation falls back to angr CFGFast when jpype/pyghidra is missing.
    class _FakeDeob:
        cff_candidates = [{"func_addr": "0x401000"}]

        def deobfuscation_status(self):
            return {"available": False, "reason": "jpype missing"}

        def run_z3_or_angr(self, claim_type, timeout=120):
            assert claim_type == "cff_dispatcher"
            return {"ok": True, "engine": "angr", "result": "checked"}

    rep = rv.resolve_deobfuscation_report(_FakeDeob(), timeout=30)
    assert rep["fallback"] == "angr_cfgfast"
    assert rep["skipped"] is False
    assert rep["angr_fallback"]["engine"] == "angr"


def test_emulation_oracle_not_supported_for_non_pe() -> None:
    import emulation_oracle as eo

    src = source("revai/emulation_oracle.py")
    assert '"inputerror" in run_low' in src
    assert '"not a pe" in run_low' in src
    assert '"skipped": True, "reason": "not_supported"' in src
    assert hasattr(eo, "_collect")


def test_speakeasy_flattens_nested_strings_and_renders_runs_card() -> None:
    import core.report_defs as rd

    tm_src = source("revai/core/tool_manifest.py")
    assert "def _flatten_strings(raw):" in tm_src
    assert '"runs": run_summaries[:10]' in tm_src
    assert '"start_address": r_ep' in tm_src

    card = rd._speakeasy_to_card({
        "speakeasy_ok": True,
        "module_base": "0x400000",
        "runs": [
            {"start_address": "0x401234", "instruction_count": 420, "api_call_count": 0},
        ],
        "api_calls": [],
        "key_events": [],
        "strings": [],
        "errors": [],
    })
    assert card
    assert "0x401234" in card
    assert "insns=420" in card


def test_decoder_verify_records_crypto_leads_without_hypothesis(tmp_path: Path) -> None:
    import decoder_verify as dv

    dd_dir = tmp_path / "deep_dive"
    dd_dir.mkdir(parents=True)
    (dd_dir / "agentic_deep_dive.json").write_text(json.dumps({
        "history": [
            {
                "tool": "domain:crypto",
                "result": {"answer": "Uses AES-256-GCM reading license.dat."},
            }
        ]
    }), encoding="utf-8")
    (dd_dir / "01-tools-raw.json").write_text(json.dumps({
        "lief": {"overlay": {"size": 152000}},
    }), encoding="utf-8")

    res = dv.run_for_case("e" * 64, case_dir=tmp_path)
    rec = res["result"]
    assert rec["reason"] == "crypto_lead_without_static_key_material"
    assert len(rec["leads_observed"]) >= 2


def test_section_publisher_shared_v3_verdict(tmp_path: Path) -> None:
    import section_publisher as sp

    sha = "f" * 64
    with patch.object(sp, "case_dir", return_value=tmp_path):
        # Falls back identically for both callers
        v1 = sp._resolve_shared_v3_verdict(sha, {"verdict": {"verdict": "suspicious"}})
        v2 = sp._resolve_shared_v3_verdict(sha, {"verdict": {"verdict": "suspicious"}})
        assert v1 == v2 == "suspicious"
        # Calibration overrides verdict.json identically
        (tmp_path / "verdict-calibration.json").write_text(
            json.dumps({"from": "suspicious", "to": "benign"}), encoding="utf-8"
        )
        assert sp._resolve_shared_v3_verdict(sha, {"verdict": {"verdict": "suspicious"}}) == "benign"
