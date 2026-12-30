"""Regression tests for Track 2 Pass 2D closeout (GoReSym hex addr, benign chain, emulation-only dynamic gate & A2 entailment)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

from _layout import resolve, source  # noqa: E402

_CODE_DIR = resolve("revai/core/tool_manifest.py").parent.parent
if str(_CODE_DIR) not in sys.path:
    sys.path.insert(0, str(_CODE_DIR))


def test_addr_key_handles_hex_and_decimal() -> None:
    import agentic_recover_v4 as rv

    assert rv._addr_key("0x4bc180") == str(0x4BC180)
    assert rv._addr_key("4965792") == "4965792"
    assert rv._addr_key(4965792) == "4965792"
    assert rv._addr_key(None) == ""
    assert rv._addr_key("  0x4BC5A0  ") == str(0x4BC5A0)


def test_triage_functions_uses_sig_context_for_matches() -> None:
    import agentic_recover_v4 as rv
    from recovery.signatures import SignatureDB

    sig_dir = resolve("revai/signatures/winapi.json").parent
    db = SignatureDB(signature_dirs=[sig_dir], threshold=0.80)
    funcs = [{"address": 0x401000, "name": "FUN_00401000", "size": 64}]
    metrics = {str(0x401000): {"cyclomatic_complexity": 2, "call_in_count": 1, "call_out_count": 1}}
    sig_ctx = {str(0x401000): {"imports": ["VirtualAlloc"], "strings": [], "constants": []}}
    to_analyze, sigs, _ = rv.triage_functions(funcs, metrics, db, sig_context=sig_ctx)
    assert not to_analyze
    assert str(0x401000) in sigs
    assert "VirtualAlloc" in sigs[str(0x401000)]["name"]


def test_calibrate_verdict_keeps_clean_coreutils_benign_and_floors_malware() -> None:
    from core.evidence_pack import calibrate_verdict

    coreutils_ev = json.dumps({
        "summary": "Build of GNU coreutils ls utility. Standard hardened distro build. "
                   "Persistence mechanisms (Run/RunOnce, services, tasks, Startup): not observed.",
        "capa_rules": [
            "enumerate files on linux",
            "get file attributes",
            "get current user on linux",
            "get password database entry",
            "write file on linux",
            "terminate process",
        ],
        "yara_matches": [],
    })
    out_clean = calibrate_verdict({"verdict": "benign", "score": 15}, coreutils_ev, executable=True)
    assert out_clean["verdict"] == "benign"

    mal_ev = json.dumps({
        "capa_rules": ["process injection via CreateRemoteThread"],
        "yara_matches": ["win_token", "screenshot"],
    })
    out_mal = calibrate_verdict({"verdict": "benign", "score": 10}, mal_ev, executable=True)
    assert out_mal["verdict"] == "suspicious"
    assert out_mal.get("verdict_raised") is True


def test_benign_cap_and_yara_stub_recognize_artifact_gen_status_hyphen(tmp_path: Path) -> None:
    import agentic_recover_v4 as rv
    import yara_gen_v2 as yg

    ag_dir = tmp_path / "artifact_gen"
    ag_dir.mkdir(parents=True)
    (ag_dir / "artifact-gen.json").write_text(
        json.dumps({"ok": True, "status": "not_applicable"}), encoding="utf-8"
    )
    cap, reason = rv.benign_recovery_cap(tmp_path, 200)
    assert cap == 12 and reason is not None

    assert yg._is_benign_control("suspicious", family="none (benign GNU/coreutils-like ELF utility)", case_path=tmp_path) is True
    assert yg._is_benign_control("suspicious", family="unknown", case_path=tmp_path) is True

    yar = yg.build_yara_rule(
        "none (benign GNU/coreutils-like ELF utility)",
        "a" * 64,
        ["# are permitted provided the copyright notice"],
        verdict_label="suspicious",
        is_benign_override=yg._is_benign_control("suspicious", family="none (benign GNU/coreutils-like ELF utility)", case_path=tmp_path),
    )
    assert 'quality = "stub"' in yar
    assert "false" in yar


def test_dynamic_absence_claim_allows_emulation_only_statement() -> None:
    from quality.gates import _dynamic_absence_claim

    emu_only = {
        "emulation": {"ok": True},
        "winre": {"detonation_ran": False},
        "frida_runtime": {"observed_runtime_events": False, "trace_artifact_present": False},
        "packet_capture": {"present": False},
    }
    msg = "No dynamic execution was available to confirm any mapped technique."
    assert _dynamic_absence_claim(msg, emu_only) is None

    # Must still fail when WinRE actually ran.
    winre_on = dict(emu_only, winre={"detonation_ran": True})
    assert _dynamic_absence_claim(msg, winre_on) is not None

    # Must still fail when explicitly denying emulation while emulation ran.
    deny_emu = "No emulation was performed on this binary."
    assert _dynamic_absence_claim(deny_emu, emu_only) is not None


def test_quick_scan_executable_detection_and_no_deep_missing_noise() -> None:
    import v2_lib

    qs_src = source("revai/quick_scan_v2.py")
    assert r'\bpe\b|pe32|pe32\+|elf|mach-?o|msil|dotnet' in qs_src
    assert "only_supplied_missing=True" in qs_src

    pack = v2_lib.package_stage_evidence(
        "quick_scan",
        {"_format": "pe", "yara": {"rule_count": 0, "matches": []}},
        budget_chars=20000,
        sha="b" * 64,
        persist=False,
        sample_format="pe",
        only_supplied_missing=True,
    )
    assert "did not supply a result" not in pack


def test_entailment_resolves_pe_imports_frec_addr_and_backticked_cells(tmp_path: Path) -> None:
    import entailment as E

    # 1. Bare API symbol in quick_scan/pe-imports.json
    pi = tmp_path / "pe-imports.json"
    pi.write_text(json.dumps({
        "signals": [{"label": "dynamic_load", "api_match": "LoadLibraryA"}],
        "import_count": 5,
    }), encoding="utf-8")
    hit_pi = E._locate_cited_row(pi, "LoadLibraryA", query="quick_scan/pe-imports.json", source="pe_imports")
    assert hit_pi is not None and "LoadLibraryA" in hit_pi["excerpt"]

    # 2. <name> @<decimal_addr> in function_recovery.json matching hex address
    fr = tmp_path / "function_recovery.json"
    fr.write_text(json.dumps({
        "function_results": [
            {"function_name": "start", "function_address": "0x41dea0", "confidence": 0.9}
        ]
    }), encoding="utf-8")
    hit_fr = E._locate_cited_row(fr, "start @4316832", query="function_recovery.json", source="ida")
    assert hit_fr is not None and "start" in hit_fr["excerpt"]

    # 3. Backtick stripping in table-row restatement check exists in source
    ent_src = source("revai/entailment.py")
    assert 'clean = clean.strip("`").strip()' in ent_src


def test_agentic_langgraph_flat_synthesis_includes_unpacked_context() -> None:
    lg_src = source("revai/agentic_langgraph.py")
    assert "_flat_unpack_ctx = _unpacked_image_context(findings)" in lg_src
    assert lg_src.count("_flat_unpack_ctx") >= 3


def test_pass2e_recovery_hex_addr_sweep() -> None:
    from recovery.addr import addr_key, parse_addr
    from recovery.call_graph import CallGraph
    from recovery.context_builder import ContextBuilder
    from recovery.deobfuscator import DeobfuscatorPass
    from recovery.ghidra_writeback import _addr_key as wb_addr_key

    for raw, want in (
        ("0x4bce40", 0x4BCE40),
        ("0X4BCE40", 0x4BCE40),
        ("4968000", 4968000),
        (4968000, 4968000),
    ):
        assert parse_addr(raw) == want
        assert addr_key(raw) == str(want)
        assert CallGraph._addr_key(raw) == str(want)
        assert wb_addr_key(raw) == str(want)

    assert parse_addr(None) is None
    assert addr_key(None) == ""

    # DeobfuscatorPass.analyze must never raise ValueError on hex strings.
    deob = DeobfuscatorPass("/nonexistent/sample.exe")
    deob.cff_addrs = {addr_key("0x4bce40")}
    flags = deob.analyze({"address": "0x4bce40", "name": "main.foo"}, "")
    assert flags["is_cff_dispatcher"] is True

    # ContextBuilder._neighbors / _string_refs accept hex string addresses safely.
    class _EmptyGhidra:
        def ghidra_query(self, *args, **kwargs):
            return {"rows": []}

    cb = ContextBuilder(_EmptyGhidra(), "ghidra-test")
    assert cb._neighbors("0x4bce40") == []
    assert cb._string_refs("0x4bce40", 64) == []


def test_pass2e_repair_and_find_invalid_fr_jsonpaths(tmp_path: Path) -> None:
    import report_manifest as rm

    (tmp_path / "function_recovery.json").write_text(json.dumps({
        "deobfuscation": {"angr_fallback": {"func_count": 33, "result": "recovered"}},
        "synthesis": {"unified_names": {"foo": ["1"]}, "conflict_count": 0},
        "function_results": [],
    }), encoding="utf-8")

    md = (
        "- Recovered (source: deep_dive_agentic, query_or_table: function_recovery.json, "
        "row_or_rule: $.deobfuscation.angr_fallback.func_coun)\n"
        "- Conflicts (source: deep_dive_agentic, query_or_table: function_recovery.json, "
        "row_or_rule: $.conflicts)\n"
        "- Unified (source: deep_dive_agentic, query_or_table: function_recovery.json, "
        "row_or_rule: $.unified_names)\n"
        "- Bogus (source: deep_dive_agentic, query_or_table: function_recovery.json, "
        "row_or_rule: $.does_not_exist)\n"
    )
    fixed, repaired, invalid = rm.repair_and_find_invalid_fr_jsonpaths(md, tmp_path)
    assert "$.deobfuscation.angr_fallback.func_count" in fixed
    assert "$.synthesis.conflict_count" in fixed
    assert "$.synthesis.unified_names" in fixed
    assert len(repaired) == 3
    assert invalid == ["$.does_not_exist"]
