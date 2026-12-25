"""Regression pins for verified_decodings source + deterministic IoC provenance fixes."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS))
from _layout import resolve, source  # noqa: E402

sys.path.insert(0, str(resolve("revai/entailment.py").parent))
import entailment as E  # noqa: E402
import iocs as iocs_mod  # noqa: E402
import report_quality as rq  # noqa: E402


def test_verified_decodings_registered_as_stage_source_artifact():
    for alias in ("decoder_verify", "verified_decodings", "verified_decodings.json"):
        rels = E._SOURCE_ARTIFACTS[alias]
        assert "decoder_verify/verified_decodings.json" in rels
        assert "verified_decodings.json" in rels
    for rel in ("verified_decodings.json", "decoder_verify/verified_decodings.json"):
        assert rel in E._EVIDENCE_ARTIFACTS
        assert rel in E._PRIMARY_EVIDENCE_ARTIFACTS


def test_verified_decodings_source_resolves_when_artifact_exists(tmp_path):
    (tmp_path / "verified_decodings.json").write_text(
        json.dumps({"decoded_outputs": ["!This program cannot be run in DOS mode."]}),
        encoding="utf-8",
    )
    ok, how = E._source_resolves("verified_decodings", tmp_path, "")
    assert ok is True
    assert how == "artifact:verified_decodings.json"
    cands = E._source_artifact_candidates("verified_decodings", "verified_decodings.json", tmp_path)
    assert any(p.name == "verified_decodings.json" for p in cands)
    # No fuzzy typo aliases: a misspelled engine must not resolve.
    assert E._source_resolves("verified_decodngs", tmp_path, "")[0] is False


def test_iocs_provenance_grounds_defanged_urls_and_stays_strict(tmp_path):
    dd = tmp_path / "deep_dive"
    dd.mkdir()
    (dd / "01-tools-raw.json").write_text(json.dumps({
        "xml": "http://schemas.microsoft.com/SMI/2005/WindowsSettings",
        "url": "http://whale.naver.com0",
    }), encoding="utf-8")
    (tmp_path / "iocs.json").write_text(json.dumps({
        "domains": ["schemas[.]microsoft[.]com"],
        "urls": [
            "http[:]//schemas[.]microsoft[.]com/SMI/2005/WindowsSettings",
            "http[:]//whale[.]naver[.]com",
            "http[:]//invented[.]example[.]invalid/x",
        ],
    }), encoding="utf-8")
    res = rq.verify_iocs_provenance(tmp_path)
    assert res["ok"] is False
    assert [u["value"] for u in res["ungrounded"]] == ["http[:]//invented[.]example[.]invalid/x"]


def test_iocs_valid_ip_rejects_manifest_version_quads():
    assert iocs_mod._valid_ip("5.1.0.0") is False
    assert iocs_mod._valid_ip("6.0.0.0") is False
    assert iocs_mod._valid_ip("192.168.1.1") is True


def test_iocs_extract_rejects_binary_noise_and_replacement_urls():
    data = (
        b"\xf0V.iO\xbc"
        b" http://wecan.hasthe.techno\xff\xff\xff\xfflogy/upload "
        b" http://good.example.com/path "
    )
    res = iocs_mod.extract_iocs(data)
    assert not any("v[.]io" in d for d in res["domains"]), res["domains"]
    assert not any("\ufffd" in u for u in res["urls"]), res["urls"]
    assert any("good[.]example[.]com/path" in u for u in res["urls"]), res["urls"]


def test_yara_gen_prefers_full_url_and_skips_truncated_prefix(tmp_path):
    import yara_gen_v2 as yg

    sample = tmp_path / "s.bin"
    sample.write_bytes(b"MZ" + b"\x00" * 32)
    strings = [
        "http://wecan.hasthe.techno",
        "http://wecan.hasthe.technology/upload",
        "rifaien2-%s.exe",
    ]
    out = yg.extract_iocs("a" * 64, sample, None, strings)
    assert out["urls"] == ["http://wecan.hasthe.technology/upload"], out["urls"]
    assert "wecan.hasthe.techno" not in out["domains"], out["domains"]
    assert "wecan.hasthe.technology" in out["domains"], out["domains"]


def test_collect_strings_reads_unpacked_payload_strings(monkeypatch, tmp_path):
    import yara_gen_v2 as yg

    sha = "b" * 64
    case = tmp_path / "case"
    (case / "quick_scan").mkdir(parents=True)
    (case / "deep_dive").mkdir(parents=True)
    (case / "quick_scan" / "00-tools-raw.json").write_text(json.dumps({
        "floss": {"strings": ["http://wecan.hasthe.techno"]},
    }), encoding="utf-8")
    (case / "deep_dive" / "01-tools-raw.json").write_text(json.dumps({
        "payload_feedback": {"tools": {"floss": {"strings": [
            "rifaien2-%s.exe",
            "http://wecan.hasthe.technology/upload",
        ]}}},
    }), encoding="utf-8")
    monkeypatch.setattr(yg, "case_dir", lambda _sha: case)

    def _boom(*_args, **_kwargs):
        raise RuntimeError("ghidra down")

    monkeypatch.setattr(yg, "get_ghidra_sql_client", _boom)
    strings = yg.collect_strings("sess", None, None, sha)
    assert "http://wecan.hasthe.technology/upload" in strings
    assert "http://wecan.hasthe.techno" not in strings


def test_iocs_provenance_grounds_json_escaped_registry_key(tmp_path):
    dd = tmp_path / "deep_dive"
    dd.mkdir()
    (dd / "01-tools-raw.json").write_text(json.dumps({
        "raw": "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Lcss\\Start",
    }), encoding="utf-8")
    (tmp_path / "iocs.json").write_text(json.dumps({
        "registry_keys": [
            "SYSTEM\\CurrentControlSet\\Services\\Lcss",
            "SYSTEM\\CurrentControlSet\\Services\\Invented",
        ],
    }), encoding="utf-8")
    res = rq.verify_iocs_provenance(tmp_path)
    assert res["ok"] is False
    assert [u["value"] for u in res["ungrounded"]] == [
        "SYSTEM\\CurrentControlSet\\Services\\Invented"
    ]


def test_behavioural_model_clipping_keeps_indicator_tokens_whole():
    import behavioural_model as BM

    long_obs = (
        "ghidra_decompile 0x402754 (FUN_00402754, VA 4204372): calls "
        "FUN_00401c00 install check; loops 4 drop paths with GetFileAttributesW "
        "and calls FUN_0040293c on missing files; RegQueryValueExW(HKLM\\...\\Services\\Lcss, L\"Start"
    )
    model = {
        "capabilities": [{
            "title": "Persistence",
            "provenance": "observed",
            "determination": long_obs,
        }],
        "observations": [{
            "domain": "persistence",
            "engine": "ghidra_decompile",
            "table": "",
            "text": long_obs,
        }],
    }
    out = BM.format_behavioural_model(model)
    assert not re.search(r"HKLM\\\.\.\.\\Se(?![A-Za-z])", out), out
    assert "..." in out


def test_report_defs_evidence_clip_does_not_split_registry_path():
    import importlib

    try:
        rd = importlib.import_module("revai.core.report_defs")
    except ModuleNotFoundError:
        rd = importlib.import_module("core.report_defs")
    long_obs = (
        "ghidra_decompile 0x402754 (FUN_00402754, VA 4204372): calls "
        "FUN_00401c00 install check; loops 4 drop paths with GetFileAttributesW "
        "and calls FUN_0040293c on missing files; RegQueryValueExW(HKLM\\...\\Services\\Lcss, L\"Start"
    )
    clipped = rd._clip_evidence_text(long_obs, 200)
    assert len(clipped) <= 200
    assert clipped.endswith("...")
    assert not re.search(r"HKLM\\\.\.\.\\Se(?![A-Za-z])", clipped), clipped


def test_pe_sieve_summary_attached_even_with_passing_tool_mention(tmp_path):
    import section_publisher as sp

    sha = "c" * 64
    case = tmp_path / sha
    case.mkdir()
    (case / "winre_runtime_leads.json").write_text(json.dumps({
        "pe_sieve_summary": {
            "scanned": 36, "modified": 14, "patched": 6, "implanted_shc": 8,
            "scan_reports_count": 3,
            "dumped_files": [{"name": "3550000.shc", "relative_path": "unpack/3550000.shc"}],
        }
    }), encoding="utf-8")
    md = (
        "# Master\n\n## 5. Behavioral Analysis\n\n"
        "runtime: WINRE Frida/pe-sieve lead list of runtime-resolved APIs.\n"
    )
    import unittest.mock as mock
    with mock.patch.object(sp, "case_dir", return_value=case):
        out = sp._attach_pe_sieve_summary(md, sha)
        again = sp._attach_pe_sieve_summary(out, sha)
    assert "pe-sieve memory scan:" in out
    assert "scanned=36, modified=14" in out
    assert "implanted_shc=8" in out
    assert "3550000.shc" in out
    assert "row_or_rule: $.pe_sieve_summary" in out
    assert again == out  # no duplicate when the real summary is present
    # The technical assembly calls the same attachment helper.
    assert "tech_md = _attach_pe_sieve_summary(tech_md, sha)" in source(
        "revai/section_publisher.py")


def test_entailment_registers_winre_runtime_leads_source():
    for alias in ("winre_runtime_leads", "winre_runtime_leads.json"):
        assert "winre_runtime_leads.json" in E._SOURCE_ARTIFACTS[alias]
    assert "winre_runtime_leads.json" in E._EVIDENCE_ARTIFACTS
    assert "winre_runtime_leads.json" in E._PRIMARY_EVIDENCE_ARTIFACTS


def test_prepare_unpacked_recovery_session_registers_queryable_session(
    monkeypatch, tmp_path
):
    import agentic_recover_v4 as ar
    import intake_v2

    sha = "e" * 64
    dump_sha = "f" * 64
    sid = f"ghidra-unpacked-{sha[:12]}-{dump_sha[:12]}"
    gpr_root = tmp_path / "gpr"
    gpr = gpr_root / f"{sid}.gpr"
    gpr.parent.mkdir(parents=True)
    gpr.write_bytes(b"x")
    sess_dir = tmp_path / "sessions"
    sess_dir.mkdir()
    payload = tmp_path / "unpacked.exe"
    payload.write_bytes(b"MZ")
    monkeypatch.setattr(intake_v2, "GPR_ROOT", gpr_root)
    monkeypatch.setattr(intake_v2, "SESSIONS_DIR", sess_dir)
    monkeypatch.setattr(
        intake_v2, "index_unpacked_dump_with_ghidra",
        lambda _sha, _p: {"ok": True, "session_id": sid, "sha256": dump_sha},
    )
    out = ar.prepare_unpacked_recovery_session(sha, str(payload))
    assert out and out["session_id"] == sid
    sfile = sess_dir / f"{dump_sha[:12]}.json"
    assert sfile.is_file()
    doc = json.loads(sfile.read_text(encoding="utf-8"))
    assert doc["gpr_path"] == str(gpr)
    assert doc["sha256"] == sha
    assert doc["program_name"] == "unpacked.exe"
    assert doc["payload_session"] is True


def test_upgrade_truncated_urls_replaces_only_prefix_with_complete_url(
    monkeypatch, tmp_path
):
    import section_publisher as sp

    sha = "a" * 64
    case = tmp_path / sha
    (case / "deep_dive").mkdir(parents=True)
    (case / "iocs.json").write_text(json.dumps({
        "urls": ["http://wecan.hasthe.technology/upload"],
    }), encoding="utf-8")
    (case / "deep_dive" / "01-tools-raw.json").write_text(json.dumps({
        "payload_feedback": {"tools": {"floss": {"strings": [
            "http://wecan.hasthe.technology/upload",
        ]}}},
    }), encoding="utf-8")
    monkeypatch.setattr(sp, "case_dir", lambda _sha: case)
    md = (
        "FLOSS saw http://wecan.hasthe.techno from packed bytes.\n"
        "Full URL: http://wecan.hasthe.technology/upload\n"
        "Other: http://other.example.test/path\n"
    )
    out = sp._upgrade_truncated_urls(md, sha)
    assert not re.search(r"wecan\.hasthe\.techno(?!logy)", out), out
    assert out.count("http://wecan.hasthe.technology/upload") == 2
    assert "http://other.example.test/path" in out
    assert "report_markdown = _upgrade_truncated_urls(report_markdown, sha)" in source(
        "revai/section_publisher.py")
    assert "tech_md = _upgrade_truncated_urls(tech_md, sha)" in source(
        "revai/section_publisher.py")


def _minimal_pe_bytes() -> bytes:
    buf = bytearray(0x100)
    buf[0:2] = b"MZ"
    buf[0x3C:0x40] = (0x40).to_bytes(4, "little")
    buf[0x40:0x44] = b"PE\x00\x00"
    return bytes(buf)


def test_index_unpacked_dump_skips_minidumps_and_raw_shellcode(tmp_path):
    import intake_v2

    assert intake_v2.is_pe_binary(tmp_path / "missing.bin") is False
    dmp = tmp_path / "sample.exe.dmp"
    dmp.write_bytes(b"MDMP" + b"\x00" * 120)
    shc = tmp_path / "c0000.shc"
    shc.write_bytes(b"\x90" * 128)
    pe = tmp_path / "payload.exe"
    pe.write_bytes(_minimal_pe_bytes())
    assert intake_v2.is_pe_binary(dmp) is False
    assert intake_v2.is_pe_binary(shc) is False
    assert intake_v2.is_pe_binary(pe) is True
    res = intake_v2.index_unpacked_dump_with_ghidra("a" * 64, dmp)
    assert res["ok"] is False
    assert res["skipped"] is True
    assert res["reason"] == "not_pe_binary"


def test_ingest_winre_feedback_skips_dmp_staging_and_dedupes(tmp_path):
    import hashlib

    import winre_runner as wr

    sha = "a" * 64
    logs = tmp_path / "winre_logs"
    case = tmp_path / "case"
    dyn = logs / sha / "dynamic"
    mem = dyn / "dynamic" / "memory"
    (mem / "process_1").mkdir(parents=True)
    (mem / "hollows_hunter" / "process_1").mkdir(parents=True)
    pe = _minimal_pe_bytes()
    for d in (mem / "process_1", mem / "hollows_hunter" / "process_1"):
        (d / "unpacked_oep.bin").write_bytes(pe)
    dmp = mem / "sample.exe.dmp"
    dmp.write_bytes(b"MDMP" + b"\x00" * 256)
    pe_sha = hashlib.sha256(pe).hexdigest()
    dmp_sha = hashlib.sha256(dmp.read_bytes()).hexdigest()
    (dyn / "META.json").write_text(json.dumps({"run_id": "r1", "sha256": sha}), encoding="utf-8")
    (dyn / "correlation.json").write_text(json.dumps({
        "schema": "winre-correlation/v1",
        "run_id": "r1",
        "revai_leads": {
            "schema": "winre-revai-leads/v1",
            "run_id": "r1",
            "sha256": sha,
            "unpacked_dumps": [
                {"path": "dynamic/memory/process_1/unpacked_oep.bin", "sha256": pe_sha,
                 "va": "0x401200", "source_tool": "x64dbg_oep"},
                {"path": "dynamic/memory/hollows_hunter/process_1/unpacked_oep.bin",
                 "sha256": pe_sha, "va": "0x401200", "source_tool": "x64dbg_oep"},
                {"path": "dynamic/memory/sample.exe.dmp", "sha256": dmp_sha,
                 "source_tool": "memory_dump"},
            ],
            "c2_endpoints": [],
            "frida_decoded_strings": [],
            "runtime_apis": [],
            "dropped_files": [],
            "attributed_writes": [],
        },
    }), encoding="utf-8")
    res = wr.ingest_winre_feedback(sha, logs, expected_run_id="r1", target_case_dir=case)
    assert res["ok"] is True
    rels = [d["relative_path"] for d in res["staged_dumps"]]
    assert rels == ["unpack/unpacked_oep.bin"]
    assert not (case / "unpack" / "sample.exe.dmp").exists()
    dumped = res["pe_sieve_summary"]["dumped_files"]
    assert any(d.get("name") == "sample.exe.dmp" for d in dumped)


def test_winre_dumps_do_not_claim_unpacked_when_sample_not_packed():
    import agentic_langgraph as alg

    ctx = alg._unpacked_image_context({
        "winre_unpacked_dumps": [{
            "source_tool": "pe_sieve",
            "relative_path": "unpack/100000.bin",
            "va": "0x100000",
        }],
    })
    assert "This sample is PACKED" not in ctx
    assert "WINRE RUNTIME MEMORY DUMPS" in ctx
    assert "100000.bin" in ctx
    # `.shc` shellcode blobs are never presented as a PE/unpacked primary image.
    assert alg._unpacked_image_context({
        "winre_unpacked_dumps": [{
            "source_tool": "pe_sieve",
            "relative_path": "unpack/100000.shc",
            "is_shellcode": True,
            "dump_kind": "shellcode",
        }],
    }) == ""
    # A real unpack pass still yields the packed/unpacked authoritative context.
    ctx2 = alg._unpacked_image_context({
        "unpack_pass": {"ok": True},
        "checklist_upx_unpack": {"upx_ok": False},
    })
    assert "This sample is PACKED" in ctx2
    # A minidump-only list is not an unpacked image at all.
    assert alg._unpacked_image_context({
        "winre_unpacked_dumps": [{"relative_path": "unpack/sample.exe.dmp"}],
    }) == ""


def test_frida_harness_procmon_rows_excluded_from_evidence_and_reports():
    import importlib

    import section_publisher as sp

    try:
        ep = importlib.import_module("revai.core.evidence_pack")
    except ModuleNotFoundError:
        ep = importlib.import_module("core.evidence_pack")
    noise_path = "C:\\Users\\Flare-VM\\AppData\\Local\\Temp\\frida-abc\\x86\\symsrv.dll"
    assert ep._is_frida_harness_path(noise_path) is True
    assert ep._is_frida_harness_path("C:\\Windows\\System32\\evil.dll") is False
    lines = ep._format_sample_procmon_events({"procmon_sample_events": [
        {"row": 1, "pid": 2, "operation": "CreateFile", "path": noise_path,
         "result": "SUCCESS", "detail": ""},
        {"row": 2, "pid": 2, "operation": "CreateFile",
         "path": "C:\\Windows\\System32\\evil.dll", "result": "SUCCESS", "detail": ""},
    ]})
    body = "\n".join(lines)
    assert "symsrv.dll" not in body
    assert "evil.dll" in body
    md = f"keep me\n- `CreateFile` `{noise_path}` (result=SUCCESS)\nkeep2\n"
    out = sp._strip_frida_harness_noise(md)
    assert "symsrv.dll" not in out
    assert "keep me" in out and "keep2" in out


def test_yara_gen_filters_short_punctuation_fragments():
    import yara_gen_v2 as yg

    for junk in ("t'QQhh0B", ":/tbPPj/R", "8[uqQQj%P", "<itk<ntA<g"):
        assert yg.is_generic_rule_string(junk) is True, junk
    assert yg.is_generic_rule_string("rifaien2-%s.exe") is False
    assert yg.is_generic_rule_string("http://wecan.hasthe.technology/upload") is False


def test_reconcile_deep_verdict_syncs_verdict_json_when_deep_is_more_severe(
    monkeypatch, tmp_path
):
    import stage_orchestrator as so

    sha = "d" * 64
    case = tmp_path / sha / "agentic"
    (case / "deep_dive").mkdir(parents=True)
    (case / "verdict.json").write_text(
        json.dumps({"verdict": "suspicious", "score": 58}), encoding="utf-8"
    )
    (case / "deep_dive" / "05-deep-dive.json").write_text(
        json.dumps({"verdict": "malicious", "confidence": 70}), encoding="utf-8"
    )
    monkeypatch.setattr(so, "case_dir", lambda _sha: case)
    res = so._reconcile_deep_verdict(sha)
    assert res["ok"] is True and res["changed"] is True
    assert res["from"] == "suspicious" and res["to"] == "malicious"
    v = json.loads((case / "verdict.json").read_text(encoding="utf-8"))
    assert v["verdict"] == "malicious"
    assert v["verdict_reconciled"]["from"] == "suspicious"
    deep = json.loads((case / "deep_dive" / "05-deep-dive.json").read_text(encoding="utf-8"))
    assert deep["verdict"] == "malicious"
    again = so._reconcile_deep_verdict(sha)
    assert again["changed"] is False
