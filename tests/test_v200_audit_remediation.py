"""Regression tests for the v2.0.0 Independent RE Quality Audit remediation (Track A)."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import patch

from _layout import ROOT, resolve

REVAI_CODE = resolve("revai/v2_lib.py").parent
for _p in (str(ROOT), str(REVAI_CODE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)


def _import_core(name: str):
    import importlib

    try:
        return importlib.import_module(f"revai.core.{name}")
    except ModuleNotFoundError:
        return importlib.import_module(f"core.{name}")


def test_a1_revai_tools_run_resolves_cli_in_subpackage_and_flat_layouts(tmp_path):
    tm = _import_core("tool_manifest")

    # Source / deployed layout: core/tool_manifest.py -> parent/cli.py
    pkg = tmp_path / "pkg"
    core = pkg / "core"
    core.mkdir(parents=True)
    fake_tm = core / "tool_manifest.py"
    fake_tm.write_text("# stub\n", encoding="utf-8")
    fake_cli = pkg / "cli.py"
    fake_cli.write_text(
        "import json, sys\nprint(json.dumps({'ok': True, 'argv': sys.argv[1:]}))\n",
        encoding="utf-8",
    )
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"MZ")

    with patch.object(tm, "__file__", str(fake_tm)):
        res = tm._revai_tools_run("sec", str(sample), 30)
    assert res.get("ok") is True
    assert res.get("engine") == "revai_tools_sec"


def test_a1_signature_match_and_ui_dist_check_parent_first():
    tm_src = resolve("revai/core/tool_manifest.py").read_text(encoding="utf-8")
    assert 'Path(__file__).resolve().parent.parent / "signatures"' in tm_src
    ctx_src = resolve("revai/routes/_ctx.py").read_text(encoding="utf-8")
    assert 'Path(__file__).resolve().parent.parent / "ui"' in ctx_src


def test_a2_winre_runner_harvests_pe_sieve_and_filters_noise_endpoints(tmp_path):
    import winre_runner

    sha = "a" * 64
    pack = tmp_path / "winre_logs" / sha / "dynamic"
    proc_dir = pack / "dynamic" / "memory" / "process_3356"
    proc_dir.mkdir(parents=True)
    (proc_dir / "3500000.shc").write_bytes(b"\x90" * 128)
    (proc_dir / "72630000.frida-agent.dll").write_bytes(b"MZ" * 64)
    (proc_dir / "scan_report.json").write_text(json.dumps({
        "scanned": {"total": 33, "modified": {"total": 9, "patched": 2, "implanted_shc": 7}},
    }), encoding="utf-8")
    (proc_dir / "dump_report.json").write_text(json.dumps({
        "dumps": [
            {"module": "3500000", "dump_file": "3500000.shc", "is_shellcode": 1},
            {"module": "72630000", "dump_file": "72630000.frida-agent.dll", "is_shellcode": 0},
        ],
    }), encoding="utf-8")
    (pack / "META.json").write_text(json.dumps({"sha256": sha, "run_id": "run-1", "mode": "dynamic"}), encoding="utf-8")
    (pack / "dynamic" / "META.json").write_text(json.dumps({"sha256": sha, "run_id": "run-1"}), encoding="utf-8")
    (pack / "dynamic" / "STAGE.json").write_text(json.dumps({"ok": True, "run_id": "run-1", "detonation_ran": True}), encoding="utf-8")
    (pack / "correlation.json").write_text(json.dumps({
        "run_id": "run-1",
        "revai_leads": {
            "schema": "winre-revai-leads/v1",
            "run_id": "run-1",
            "sha256": sha,
            "unpacked_dumps": [],
            "c2_endpoints": [
                "1.77.168.192.in-addr.arpa",
                "251.0.0.224.in-addr.arpa",
                "_remotepairing._tcp.local",
                "ecs.office.com",
                "wecan.hasthe.technology",
                "192.0.2.123:80",
            ],
            "frida_decoded_strings": ["rifaien2-abc.exe"],
            "runtime_apis": ["connect"],
            "dropped_files": [],
            "attributed_writes": [],
        },
    }), encoding="utf-8")

    case = tmp_path / "case"
    case.mkdir()
    (case / "dynamic-analysis-status.json").write_text("{}", encoding="utf-8")

    res = winre_runner.ingest_winre_feedback(
        sha, tmp_path / "winre_logs", expected_run_id="run-1", target_case_dir=case,
    )
    assert res["ok"] is True
    assert res["pe_sieve_summary"]["modified"] == 9
    assert res["pe_sieve_summary"]["implanted_shc"] == 7
    # `.shc` is categorised as a shellcode blob, never in staged PE dumps.
    names = [d["relative_path"] for d in res["staged_dumps"]]
    assert "unpack/3500000.shc" not in names
    assert all("frida-agent" not in n for n in names)
    shc_names = [d["relative_path"] for d in res["shellcode_blobs"]]
    assert "shellcode/3500000.shc" in shc_names
    assert res["shellcode_blobs"][0]["is_shellcode"] is True
    assert res["shellcode_blobs"][0]["dump_kind"] == "shellcode"
    c2 = res["leads"]["c2_endpoints"]
    assert "wecan.hasthe.technology" in c2
    assert "192.0.2.123:80" in c2
    assert all(".in-addr.arpa" not in e and ".local" not in e for e in c2)
    das = json.loads((case / "dynamic-analysis-status.json").read_text(encoding="utf-8"))
    assert das["pe_sieve_summary"]["modified"] == 9


def test_a2_boilerplate_function_filter():
    import agentic_recover_v4 as ar

    assert ar.is_boilerplate_function("__security_init_cookie") is True
    assert ar.is_boilerplate_function("curl_easy_perform") is True
    assert ar.is_boilerplate_function("llist_remove") is True
    assert ar.is_boilerplate_function("install_lcss_service") is False
    assert ar.is_boilerplate_function("FUN_00402cc0") is False


def test_a3_floss_none_guard_and_url_preservation():
    _collect_floss_strings = _import_core("tool_manifest")._collect_floss_strings

    data = {
        "strings": {
            "static_strings": [
                None,
                {"string": None},
                {"string": "http://wecan.hasthe.technology/upload"},
                "valid_indicator_string_123",
            ]
        }
    }
    sample, per_cat, total, _stats = _collect_floss_strings(data, max_strings=20)
    assert total == 2
    assert "http://wecan.hasthe.technology/upload" in sample


def test_a3_yara_sigma_ioc_hygiene_and_severity_tiers(tmp_path):
    import yara_gen_v2 as yg
    import iocs as iocs_mod

    assert yg.is_generic_rule_string("!This program cannot be run in DOS mode.") is True
    assert yg.is_generic_rule_string("C2345678C9:;<=>?@AB") is True
    assert yg.is_generic_rule_string("()*+,-./C") is True
    assert yg.is_generic_rule_string("ftp@example.com") is True
    assert yg.is_generic_rule_string("SOFTWARE\\Classes") is True
    assert yg.is_generic_rule_string("KERNEL32.DLL") is True
    assert yg.is_generic_rule_string("rifaien2-%s.exe") is False

    sample = tmp_path / "s.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 64)
    benign_yar = yg.build_yara_rule(
        "whale_updater", "b" * 64,
        ["C2345678C9:;<=>?@AB", "ftp@example.com", "KERNEL32.DLL"],
        verdict_label="benign", sample_path=sample,
    )
    assert 'severity = "informational"' in benign_yar
    assert "C2345678" not in benign_yar

    mal_sigma = yg.build_sigma_rule(
        "testfam", "c" * 64,
        [
            "!This program cannot be run in DOS mode.",
            "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            "http://wecan.hasthe.technology/upload",
        ],
        verdict_label="malicious",
    )
    assert "level: high" in mal_sigma
    assert "DOS mode" not in mal_sigma
    assert "HKLM\\\\SOFTWARE" not in mal_sigma
    assert "wecan.hasthe.technology/upload" in mal_sigma

    extracted = iocs_mod.extract_iocs(
        b"http://wecan.hasthe.technology/upload ftp@example.com SOFTWARE\\Classes"
    )
    assert any("wecan[.]hasthe[.]technology/upload" in u for u in extracted["urls"])
    assert not extracted["emails"]
    assert not extracted["registry_keys"]


def test_a3_attack_guardrails_normalize_capa_rules():
    _tm = _import_core("tool_manifest")
    _normalize_capa_rules = _tm._normalize_capa_rules
    _PE_IMPORT_SIGNALS = _tm._PE_IMPORT_SIGNALS

    payload = {
        "rules": {
            "contain obfuscated stackstrings": {
                "meta": {"attack": [{"id": "T1027.005", "subtechnique": "Indicator Removal from Tools"}]},
            },
            "accept command line arguments": {
                "meta": {"attack": [{"id": "T1059", "technique": "Command and Scripting Interpreter"}]},
            },
        }
    }
    norm = _normalize_capa_rules(payload)
    assert norm["contain obfuscated stackstrings"]["attack"][0]["id"] == "T1027"
    assert norm["accept command line arguments"]["attack"] == []
    sig_map = {api: attacks for api, _label, attacks in _PE_IMPORT_SIGNALS}
    assert sig_map["VirtualAlloc"] == []
    assert sig_map["VirtualProtect"] == []
    assert "T1055" in sig_map["VirtualAllocEx"]
    assert "T1055" in sig_map["WriteProcessMemory"]


def test_a2_resolve_unpacked_recovery_target(tmp_path):
    import agentic_recover_v4 as ar

    case = tmp_path / "case"
    dd = case / "deep_dive"
    dd.mkdir(parents=True)
    unpacked = tmp_path / "unpacked.exe"
    unpacked.write_bytes(b"MZ" + b"\x00" * 64)
    (dd / "01-tools-raw.json").write_text(json.dumps({
        "payload_sql": {"payload_path": str(unpacked)},
    }), encoding="utf-8")
    assert ar.resolve_unpacked_recovery_target(case) == str(unpacked)


def test_a4_sanitize_report_markdown_strips_jsonpath_h1_and_closes_tables():
    sanitize_report_markdown = _import_core("evidence_pack").sanitize_report_markdown

    raw = (
        "# Real Heading\n"
        "# $.malcat.file_summary\n"
        "# deep_dive/01-tools-raw.json\n"
        "| col1 | col2\n"
        "```\n# $.keep_inside_fence\n```\n"
    )
    clean = sanitize_report_markdown(raw)
    assert "# Real Heading" in clean
    assert "\n# $.malcat.file_summary" not in clean
    assert "\n# deep_dive/01-tools-raw.json" not in clean
    assert "| col1 | col2 |" in clean
    assert "# $.keep_inside_fence" in clean


def test_a2_pe_sieve_root_report_fallback_and_master_v3_surface(tmp_path):
    import section_publisher as sp
    import winre_runner

    sha = "f" * 64
    pack = tmp_path / "winre_logs" / sha / "dynamic"
    mem = pack / "dynamic" / "memory"
    mem.mkdir(parents=True)
    (mem / "pe_sieve_report.json").write_text(json.dumps({
        "scan_report": {
            "pid": 2144,
            "scanned": {
                "total": 3,
                "modified": {"total": 0, "patched": 0, "implanted_shc": 0},
            },
        }
    }), encoding="utf-8")
    (pack / "META.json").write_text(json.dumps({"sha256": sha, "run_id": "run-root", "mode": "dynamic"}), encoding="utf-8")
    (pack / "dynamic" / "META.json").write_text(json.dumps({"sha256": sha, "run_id": "run-root"}), encoding="utf-8")
    (pack / "dynamic" / "STAGE.json").write_text(json.dumps({"ok": True, "run_id": "run-root", "detonation_ran": True}), encoding="utf-8")
    (pack / "correlation.json").write_text(json.dumps({
        "run_id": "run-root",
        "revai_leads": {"schema": "winre-revai-leads/v1", "run_id": "run-root", "sha256": sha, "unpacked_dumps": []},
    }), encoding="utf-8")

    case = tmp_path / "case"
    case.mkdir()
    res = winre_runner.ingest_winre_feedback(
        sha, tmp_path / "winre_logs", expected_run_id="run-root", target_case_dir=case,
    )
    assert res["pe_sieve_summary"]["scan_reports_count"] == 1
    assert res["pe_sieve_summary"]["scanned"] == 3
    block = winre_runner.format_runtime_leads_prompt_block(res["leads"])
    assert "pe-sieve memory scan: scanned=3, modified=0" in block

    with patch.object(sp, "case_dir", return_value=case):
        md = "# Master\n\n## 5. Behavioral Analysis\n\nExisting text.\n"
        out = sp._attach_pe_sieve_summary(md, sha)
    assert "pe-sieve memory scan:" in out
    assert "scanned=3, modified=0" in out
    assert "row_or_rule: $.pe_sieve_summary" in out
