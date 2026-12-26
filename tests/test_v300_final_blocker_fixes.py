"""Focused unit tests for the final 6 v3.0.0 independent-audit blocker fixes."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from _layout import add_module_dir, resolve

add_module_dir("revai/v2_lib.py")

import deep_dive_agentic as DDA  # noqa: E402
import section_publisher as SP  # noqa: E402
import yara_gen_v2 as YG  # noqa: E402
from core.evidence_pack import (  # noqa: E402
    _YARA_NOISE_RULES,
    high_signal_yara_matches,
    is_catalog_signed_os_utility,
)
from core.tool_manifest import synthesize_verdict_v1  # noqa: E402


def test_noise_yara_rules_exclude_hasrichsignature_and_win_files_operation():
    for rule in ("hasrichsignature", "win_files_operation", "ispe32", "ispe64"):
        assert rule in _YARA_NOISE_RULES
    yara = {
        "matches": [
            {"rule": "HasRichSignature"},
            {"rule": "win_files_operation"},
            {"rule": "IsPE64"},
            {"rule": "Microsoft_Visual_Cpp_80"},
        ]
    }
    assert high_signal_yara_matches(yara) == []
    v1 = synthesize_verdict_v1({"yara": yara, "capa": {"top_rules": []}})
    assert v1["verdict"] != "malicious"
    assert "win_files_operation" not in " ".join(v1.get("findings") or [])
    assert "HasRichSignature" not in " ".join(v1.get("findings") or [])


def test_catalog_signed_os_utility_clears_notepad_but_never_trojanized_pe():
    malcat_notepad = {
        "file_summary": {
            "metadata": {
                "CompanyName": "Microsoft Corporation",
                "OriginalFilename": "NOTEPAD.EXE",
                "FileDescription": "Notepad",
            }
        }
    }
    generic_yara = {"matches": [{"rule": "HasRichSignature"}, {"rule": "win_files_operation"}]}
    assert is_catalog_signed_os_utility(
        {"verdict": "suspicious", "score": 35},
        malcat_notepad,
        generic_yara,
        winre_benign=True,
    ) is True

    # Never clear if post-cert overlay PE exists
    assert is_catalog_signed_os_utility(
        {"verdict": "malicious", "overlay_pe_evidence": {"post_cert_overlay": True}},
        malcat_notepad,
        generic_yara,
        winre_benign=True,
    ) is False

    # Never clear if explicit malware-family YARA fired
    fam_yara = {"matches": [{"rule": "RemcosRAT", "meta": {"severity": "high", "family": "remcos"}}]}
    assert is_catalog_signed_os_utility(
        {"verdict": "suspicious"},
        malcat_notepad,
        fam_yara,
        winre_benign=True,
    ) is False

    # Never clear if WinRE observed dynamic C2 or drops or implanted PE
    assert is_catalog_signed_os_utility(
        {"verdict": "suspicious"},
        malcat_notepad,
        generic_yara,
        winre_benign=True,
        dynamic_leads={"c2_endpoints": ["192.0.2.123:80"]},
    ) is False

    # Benign verdict -> stub informational rule with condition: false
    rule = YG.build_yara_rule(
        "Microsoft Windows Notepad",
        "da5807bb0997cc6b5132950ec87eda2b33b1ac4533cf1f7a22a6f3b576ed7c5b",
        ["shell\\osshell\\accesory\\notepad\\notepad.cpp", "Software\\Microsoft\\Notepad"],
        verdict_label="benign",
    )
    assert 'severity = "informational"' in rule
    assert 'quality = "stub"' in rule
    assert "\n        false\n" in rule


def test_go_microsoft_com_excluded_from_iocs(tmp_path: Path):
    sample = tmp_path / "notepad.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 64)
    iocs = YG.extract_iocs(
        "da5807bb" * 8,
        sample,
        {"verdict": "benign", "confidence": 35, "key_evidence": []},
        [
            "https://go.microsoft.com/fwlink/?LinkId=834783",
            "https://support.microsoft.com/en-us/windows",
            "http://evil-c2.invalid/gate.php",
        ],
    )
    assert "go.microsoft.com" not in iocs["domains"]
    assert "support.microsoft.com" not in iocs["domains"]
    assert "evil-c2.invalid" in iocs["domains"]


def test_packed_garbage_filter_and_overlay_rule_no_wrapper_padding():
    assert YG.is_generic_rule_string("yHDrrrrSLWD2`qry%") is True
    assert YG.is_generic_rule_string("i2222xMor2222~xnn") is True
    assert YG.is_generic_rule_string("dLM\"cNOF") is True
    assert YG.is_generic_rule_string("iuX9222sB") is True
    assert YG.is_generic_rule_string("(9hD9r W") is True
    # Valid malware indicators remain accepted
    assert YG.is_generic_rule_string("rifaien2-%s.exe") is False
    assert YG.is_generic_rule_string("http://wecan.hasthe.technology/upload") is False

    # Truncated URL prefix dropped when full URL is present
    kept = YG.distinctive_strings([
        "http://wecan.hasthe.techno",
        "http://wecan.hasthe.technology/upload",
        "survivalist.exe",
    ])
    assert "http://wecan.hasthe.techno" not in kept
    assert "http://wecan.hasthe.technology/upload" in kept

    # When $ovl0 is present and payload strings are empty/garbage, do NOT pad
    # with noisy compressed wrapper strings.
    rule = YG.build_yara_rule(
        "UPX trojanized host",
        "70b500bbfe9ffffd264112766be4df1d20f1d5b6e267f47d89af7688f8d49005",
        ["yHDrrrrSLWD2`qry%", "i2222xMor2222~xnn", "validwrapperstring123"],
        verdict_label="malicious",
        payload_strings=[],
        overlay_hex="88 9F 55 C5 C6 C5 C5 C5 C1 C5 C5 C5 3A 3A C5 C5",
    )
    assert "$ovl0 = {" in rule
    assert "yHDrrrrSLWD2" not in rule
    assert "validwrapperstring123" not in rule


def test_decompile_payload_falls_back_to_r2_disassembly_when_malcat_license_limited(monkeypatch, tmp_path: Path):
    payload = tmp_path / "unpacked.exe"
    payload.write_bytes(b"MZ" + b"\x00" * 64)

    monkeypatch.setattr(
        DDA,
        "malcat_analyze",
        lambda *a, **kw: {
            "license_limited": True,
            "license_status": "personal_use_only",
            "functions": [{"ea": 94784, "name": "sub_417040"}],
            "decompilations": {},
        },
    )
    seen_addrs: list = []

    def _fake_r2(path, function_addrs=None, timeout=60):
        seen_addrs.append(function_addrs)
        return {
            "r2_ok": True,
            "engine": "pdf (disasm)",
            "disassembly": {
                "0x417040": "push ebp\nmov ebp, esp\nret\n",
                "0x415230": "xor eax, eax\nret\n",
            },
        }

    monkeypatch.setattr(DDA, "r2_decompile", _fake_r2)
    tools_raw: dict = {}
    findings: dict = {}
    history: list = []
    DDA._decompile_payload(str(payload), "upx", tools_raw, findings, history)
    assert seen_addrs[0] == ["0x417040"]  # VA from sub_417040, NOT file offset 0x17240!
    assert findings["payload_decompilation"]["ok"] is True
    assert findings["payload_decompilation"]["engine"] == "r2_fallback"
    assert findings["payload_decompilation"]["functions_decompiled"] == 2
    assert len(tools_raw["payload_decompilation"]["decompilation_rows"]) == 2


def test_master_attach_verified_decodings_and_upgrade_truncated_url_with_ea(monkeypatch, tmp_path: Path):
    sha = "70b500bb" * 8
    cdir = tmp_path / sha
    cdir.mkdir(parents=True)
    (cdir / "verified_decodings.json").write_text(
        json.dumps({
            "verified": True,
            "algorithm": "xor",
            "key_hex": "c5",
            "source_va": "overlay+0x1de214",
            "overlay_bytes": 78275,
            "decoded_outputs": ["!This program cannot be run in DOS mode."],
        }),
        encoding="utf-8",
    )
    (cdir / "iocs.json").write_text(
        json.dumps({"urls": ["http://wecan.hasthe.technology/upload"]}),
        encoding="utf-8",
    )
    monkeypatch.setattr(SP, "case_dir", lambda _sha: cdir)

    md = "## Executive Summary\nTest.\n\n## 4. Static Analysis\nSee http://wecan.hasthe.techno@75362.\n"
    out = SP._attach_verified_decodings(md, sha)
    assert "overlay+0x1de214" in out
    assert "0xc5" in out
    upgraded = SP._upgrade_truncated_urls(out, sha)
    assert "http://wecan.hasthe.technology/upload@75362" in upgraded
    assert "wecan.hasthe.techno@" not in upgraded


def test_reconcile_deep_verdict_preserves_benign_notepad(monkeypatch, tmp_path: Path):
    import stage_orchestrator as SO

    sha = "da5807bb" * 8
    cdir = tmp_path / sha
    (cdir / "deep_dive").mkdir(parents=True)
    (cdir / "quick_scan").mkdir(parents=True)
    (cdir / "verdict.json").write_text(
        json.dumps({"verdict": "benign", "score": 12, "family_guess": "Microsoft Windows Notepad"}),
        encoding="utf-8",
    )
    (cdir / "deep_dive" / "05-deep-dive.json").write_text(
        json.dumps({"verdict": "suspicious", "confidence": 90}),
        encoding="utf-8",
    )
    (cdir / "quick_scan" / "00-tools-raw.json").write_text(
        json.dumps({
            "malcat": {"file_summary": {"metadata": {"VersionInfo::CompanyName": "Microsoft Corporation", "VersionInfo::OriginalFilename": "NOTEPAD.EXE"}}},
            "yara": {"matches": [{"rule": "HasRichSignature"}, {"rule": "win_files_operation"}]},
        }),
        encoding="utf-8",
    )
    monkeypatch.setattr(SO, "case_dir", lambda _sha: cdir)
    res = SO._reconcile_deep_verdict(sha)
    assert res["reason"] == "catalog_signed_os_utility_preserved_benign"
    assert json.loads((cdir / "verdict.json").read_text())["verdict"] == "benign"
    assert json.loads((cdir / "deep_dive" / "05-deep-dive.json").read_text())["verdict"] == "benign"


def test_revai_v300_files_are_lf_only():
    for rel in (
        "revai/core/evidence_pack.py",
        "revai/core/tool_manifest.py",
        "revai/ghidra_sql_client.py",
        "revai/deep_dive_agentic.py",
        "revai/yara_gen_v2.py",
        "revai/section_publisher.py",
        "revai/quick_scan_v2.py",
        "revai/stage_orchestrator.py",
    ):
        data = resolve(rel).read_bytes()
        assert b"\r\n" not in data, f"CRLF found in {rel}"
