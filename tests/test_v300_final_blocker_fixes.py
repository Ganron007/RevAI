"""v3.0.0 final audit blocker regression suite (RevAI).

Covers:
1. Blocker 1: generic capability/OS YARA rules (`win_files_operation`,
   `win_registry`, `IsPE*`, `MSVC_*`, bare `CADRE_v2_*`) never override a
   `benign` verdict; `benign` emits `quality="stub"`, `severity="informational"`,
   and `condition: false`.
2. Blocker 5: `iocs.json` rejects `.inl`/`.cpp`/`.pdb` source files and
   `schemas.microsoft.com`/`www.w3.org` from `domains`, always populates scalar
   `confidence`, bans MFC/CRT/format-placeholder boilerplate from YARA & Sigma,
   and prioritizes `verified_decodings.json` decoded payload strings over
   host vendor/MFC strings.
3. Malcat stderr `"PERSONAL use only"` sets `license_limited=True` and breaks
   out of the `fn_decompile` loop early.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

TESTS = Path(__file__).resolve().parent
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
from _layout import add_module_dir  # noqa: E402

for _rel in (
    "revai/core/evidence_pack.py",
    "revai/core/tool_manifest.py",
    "revai/core/llm_transport.py",
    "revai/yara_gen_v2.py",
    "revai/iocs.py",
):
    add_module_dir(_rel)


def test_generic_yara_rules_never_override_benign():
    import core.evidence_pack as ep

    verdict = {
        "verdict": "benign",
        "score": 10,
        "confidence": 90,
        "reasoning": "Microsoft Windows Notepad",
    }
    generic_rules = [
        {"rule": "win_files_operation", "meta": {}},
        {"rule": "win_registry", "meta": {}},
        {"rule": "win_mutex", "meta": {}},
        {"rule": "win_token", "meta": {}},
        {"rule": "win_hook", "meta": {}},
        {"rule": "win_private_profile", "meta": {}},
        {"rule": "pe_features", "meta": {}},
        {"rule": "anti_dbg", "meta": {}},
        {"rule": "screenshot", "meta": {}},
        {"rule": "keylogger", "meta": {}},
        {"rule": "IsPE64", "meta": {}},
        {"rule": "IsWindowsGUI", "meta": {}},
        {"rule": "HasDebugData", "meta": {}},
        {"rule": "HasDigitalSignature", "meta": {}},
        {"rule": "Microsoft_Visual_Cpp", "meta": {}},
        {"rule": "MSVC_CRT", "meta": {}},
        {"rule": "CADRE_v2_notepad_da5807bb0997", "meta": {}},
    ]
    out = ep.apply_yara_family_verdict_gate(dict(verdict), {"matches": generic_rules})
    assert out["verdict"] == "benign"
    assert not (out.get("accuracy_hold") or {}).get("yara_family_block")

    # Explicit malware family rule with high severity STILL overrides benign.
    fam = {"matches": [{"rule": "njrat_payload", "meta": {"severity": "high", "family": "njrat"}}]}
    out_fam = ep.apply_yara_family_verdict_gate(dict(verdict), fam)
    assert out_fam["verdict"] == "malicious"

    # Family tag overrides benign to suspicious even without high severity.
    tagged = {"matches": [{"rule": "custom_rule_x", "tags": ["family:agenttesla"], "meta": {}}]}
    out_tag = ep.apply_yara_family_verdict_gate(dict(verdict), tagged)
    assert out_tag["verdict"] == "suspicious"


def test_benign_yara_rule_emits_stub_false(tmp_path):
    import yara_gen_v2 as yg

    sample = tmp_path / "notepad.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 128)
    rule = yg.build_yara_rule(
        "notepad",
        "d" * 64,
        ["notepad.cpp", 'version="6.0.0.0"', "unique_benign_string_abcdef"],
        imphash="deadbeef" * 4,
        sample_path=sample,
        verdict_label="benign",
    )
    assert 'quality = "stub"' in rule
    assert 'severity = "informational"' in rule
    assert "        false\n" in rule
    assert "notepad.cpp" not in rule
    assert 'version="6.0.0.0"' not in rule
    assert "pe.imphash()" not in rule


def test_iocs_bans_source_headers_xml_ns_and_populates_confidence(tmp_path):
    import yara_gen_v2 as yg

    sample = tmp_path / "s.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 64)
    verdict = {"verdict": "malicious", "score": 85}  # no explicit confidence key
    iocs = yg.extract_iocs(
        "7" * 64,
        sample,
        verdict,
        [
            "afxwin1.inl",
            "afxwin2.inl",
            "appcore.cpp",
            "schemas.microsoft.com",
            "www.w3.org",
            "http://evil-c2.example.org/beacon",
            "ftp://%s:%s@%s",
        ],
    )
    domains_low = [d.lower() for d in iocs["domains"]]
    assert "afxwin1.inl" not in domains_low
    assert "afxwin2.inl" not in domains_low
    assert "appcore.cpp" not in domains_low
    assert "schemas.microsoft.com" not in domains_low
    assert "www.w3.org" not in domains_low
    assert "evil-c2.example.org" in domains_low
    assert not any("ftp://%s" in u.lower() for u in iocs["urls"])
    assert iocs["confidence"] == 85

    # Sigma CommandLine|contains must also reject boilerplate & format URLs.
    sigma = yg.build_sigma_rule(
        "whale",
        "7" * 64,
        ["afxwin1.inl", "appcore.cpp", "notepad.cpp", "ftp://%s:%s@%s", "real-evil-beacon-xyz123"],
        verdict_label="malicious",
    )
    assert "afxwin1.inl" not in sigma
    assert "appcore.cpp" not in sigma
    assert "notepad.cpp" not in sigma
    assert "ftp://%s" not in sigma


def test_verified_decodings_prioritized_over_vendor_strings(tmp_path):
    import yara_gen_v2 as yg

    case = tmp_path / "case"
    case.mkdir()
    sample = tmp_path / "trojan.exe"
    payload = b"MZ\x90\x00This program cannot be run\x00http://xor-payload-c2.test/gate.php\x00MY_UNIQUE_DROPPED_PAYLOAD_MARKER_99"
    xored = bytes(b ^ 0xC5 for b in payload)
    sample.write_bytes(b"MZ" + b"\x00" * 62 + xored)
    (case / "verified_decodings.json").write_text(
        json.dumps({
            "verified": True,
            "algorithm": "xor",
            "key_hex": "c5",
            "source_va": "overlay+0x40",
            "decoded_outputs": ["http://xor-payload-c2.test/gate.php", "MY_UNIQUE_DROPPED_PAYLOAD_MARKER_99"],
        }),
        encoding="utf-8",
    )
    p_strings, ovl_hex = yg.collect_verified_decoded_payload(case, sample)
    assert ovl_hex
    rule = yg.build_yara_rule(
        "whale_trojan",
        "7" * 64,
        ["whale_update.pdb", "afxwin1.inl", "appcore.cpp"],
        sample_path=sample,
        verdict_label="malicious",
        payload_strings=p_strings,
        overlay_hex=ovl_hex,
    )
    assert "whale_update.pdb" not in rule
    assert "afxwin1.inl" not in rule
    assert "appcore.cpp" not in rule
    assert "xor-payload-c2.test" in rule
    assert "$ovl0 = {" in rule


def test_malcat_stderr_personal_use_sets_license_limited(monkeypatch):
    import core.llm_transport as lt
    import core.tool_manifest as tm

    calls: list[str] = []

    class FakeCli:
        def __init__(self, *_a, **_kw):
            pass

        def _stderr_text(self):
            return "WARNING: fn_decompile is restricted for PERSONAL use only!\n"

        def call_tool(self, name, _args):
            calls.append(name)
            if name == "analyse_file":
                return {"analysis_id": 1}
            if name == "analyse_infos":
                return {"size": 100}
            if name == "fns_top_list":
                return [{"ea": 0x1000 + i, "name": f"sub_{i}"} for i in range(10)]
            if name == "fn_decompile":
                return ""
            return []

        def close(self):
            pass

    monkeypatch.setattr(lt, "McpJsonClient", FakeCli)
    out = tm.malcat_analyze("/tmp/dummy.exe", views=["functions", "decompile"])
    assert out["license_limited"] is True
    assert out["license_status"] == "personal_use_only"
    # Stops on the FIRST license-limited decompile instead of burning all 10.
    assert calls.count("fn_decompile") == 1


def test_revai_shared_iocs_bans_source_headers():
    import iocs as shared_iocs

    assert shared_iocs._is_noise_domain("schemas.microsoft.com") is True
    assert shared_iocs._is_noise_domain("www.w3.org") is True
    assert shared_iocs._is_noise_domain("afxwin1.inl") is True
    assert shared_iocs._is_noise_domain("appcore.cpp") is True
