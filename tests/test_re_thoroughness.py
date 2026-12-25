"""Regression pins for core RE thoroughness and skill grounding in deep_dive."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _layout import resolve  # noqa: E402

_CODE_DIR = resolve("revai/v2_lib.py").parent
if str(_CODE_DIR) not in sys.path:
    sys.path.insert(0, str(_CODE_DIR))
if str(ROOT / "revai") not in sys.path and (ROOT / "revai").is_dir():
    sys.path.insert(0, str(ROOT / "revai"))


def test_stage_orchestrator_uses_auto_intake_mode_by_default(monkeypatch, tmp_path):
    """Unconditional `--mode large` forced Ghidra `-noanalysis` on 96 KB PEs."""
    import stage_orchestrator as so

    sample = tmp_path / "tiny.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 128)
    monkeypatch.delenv("CADRE_INTAKE_MODE", raising=False)
    monkeypatch.setattr(so, "update_session", lambda sha, fields: {})

    captured = {}

    class _FakeOrch:
        def __init__(self):
            self.sha = "a" * 64
            self.sample = sample

        def _run(self, name, cmd, timeout):
            captured["name"] = name
            captured["cmd"] = cmd
            return {"ok": True}

    out = so.StageRunner.run_intake(_FakeOrch())
    assert out.get("ok") is True
    assert captured["name"] == "run_intake"
    assert "--mode" in captured["cmd"]
    mode_val = captured["cmd"][captured["cmd"].index("--mode") + 1]
    assert mode_val == "auto"

    monkeypatch.setenv("CADRE_INTAKE_MODE", "large")
    so.StageRunner.run_intake(_FakeOrch())
    assert captured["cmd"][captured["cmd"].index("--mode") + 1] == "large"


def test_checklist_digest_does_not_starve_on_large_yara():
    """Large YARA output used to consume the whole 3,500-char findings preview."""
    import agentic_langgraph as alg

    huge_yara = {
        "rule_count": 20,
        "matches": [{"rule": f"Rule_{i}", "blob": "X" * 600} for i in range(20)],
    }
    findings = {
        "checklist_yara_scan": huge_yara,
        "checklist_capa_analyze": {
            "rule_count": 12,
            "top_rules": [{"name": "create service", "attack": [{"id": "T1543.003"}]}],
        },
        "checklist_pe_import_signals": {
            "import_count": 115,
            "signals": [{"label": "create_service", "api_match": "CreateService"}],
        },
        "checklist_floss_extract": {
            "string_count": 300,
            "strings": [r"SYSTEM\CurrentControlSet\Services\Lcss"],
        },
        "checklist_malcat_analyze": {
            "file_summary": {"type": "PE", "architecture": "X86", "file_size": 96256, "entropy": 6.87},
            "functions": [{"ea": 4096, "name": "jmp_advapi32.CreateServiceW"}, {"ea": 5000, "name": "sub_401388"}],
            "anomalies": [{"name": "overlay"}],
            "decompile_coverage": {"decompiled": 2, "enumerated": 2},
        },
        "checklist_revai_tools_sinks": {
            "sink_count": 1,
            "sinks": [{"api": "VirtualAlloc", "address": "0x401200", "function": "sub_401100"}],
        },
        "auto_ghidra_query_0": {
            "rows": [{"name": "entry", "addr": "0x401000", "size": 250}],
        },
        "auto_ida_query_0": {
            "rows": [{"name": "sub_401388", "addr": "4199304", "size": 412}],
        },
    }
    digest = alg._checklist_digest(findings)
    assert "capa:" in digest and "T1543.003" in digest
    assert "pe_imports:" in digest and "create_service" in digest
    assert "floss:" in digest and "Lcss" in digest
    assert "malcat:" in digest and "sub_401388" in digest
    assert "sinks:" in digest and "VirtualAlloc" in digest
    assert "ghidra_top_funcs:" in digest and "0x401000" in digest
    assert "ida_top_funcs:" in digest and "4199304" in digest


def test_malcat_decompile_prioritizes_real_functions_over_jmp_thunks(monkeypatch):
    """IAT jmp_* stubs must not crowd out real subroutines under a function cap."""
    import v2_lib

    decompiled = []

    class _FakeCli:
        def call_tool(self, tool, arguments):
            if tool == "analyse_file":
                return {"analysis_id": 1}
            if tool == "fns_top_list":
                return (
                    [{"ea": 44000 + i, "name": f"jmp_kernel32.Func{i}"} for i in range(10)]
                    + [{"ea": 4096, "name": "sub_401000"}, {"ea": 8192, "name": "EntryPoint"}]
                )
            if tool == "fn_decompile":
                decompiled.append(arguments["ea"])
                return f"void fn_{arguments['ea']}(void) {{}}"
            return None

        def close(self):
            pass

    monkeypatch.setenv("REVAI_DECOMPILE_MAX_FUNCS", "2")
    monkeypatch.setattr(v2_lib, "McpJsonClient", lambda *a, **k: _FakeCli())
    out = v2_lib.malcat_analyze("/x/sample.exe", views=["functions", "decompile"], profile="deep")
    assert set(decompiled) == {4096, 8192}, f"thunks displaced real subroutines: {decompiled}"
    assert out["decompile_coverage"]["decompiled"] == 2


def test_all_skills_advertised_for_load_skill():
    import agentic_langgraph as alg
    import deep_dive_agentic as dda
    import skills

    expected = set(skills.list_skills())
    assert expected == {
        "ghidra-sql-recipes",
        "obfuscation-recognition",
        "re-methodology",
        "report-evidence-methodology",
        "unpack-and-verify",
        "verdict-calibration",
    }
    schema_desc = alg.LoadSkillArgs.model_fields["skill"].description
    tool_desc = alg._TOOL_DOC["load_skill"]
    dda_desc = dda.TOOL_DESCRIPTIONS["load_skill"]
    for name in expected:
        assert name in schema_desc, f"{name} missing from LoadSkillArgs"
        assert name in tool_desc, f"{name} missing from _TOOL_DOC"
        assert name in dda_desc, f"{name} missing from TOOL_DESCRIPTIONS"


def test_agentic_deep_dive_sets_generous_domain_step_budget(monkeypatch):
    import os
    import deep_dive_agentic as dda
    import agentic_langgraph as alg

    captured = {}
    monkeypatch.delenv("REVAI_DOMAIN_STEP_BUDGET", raising=False)
    monkeypatch.delenv("REVAI_DEEP_DIVE_GRAPH", raising=False)
    monkeypatch.setattr(
        alg, "run_langgraph_deep_dive",
        lambda sha, max_steps=120, helpers=None: (
            captured.update({"budget": os.environ.get("REVAI_DOMAIN_STEP_BUDGET")})
            or {"verdict": "malicious", "confidence": 80, "summary": "ok", "key_evidence": ["x"]}
        ),
    )
    dda.agentic_deep_dive("a" * 64)
    assert captured["budget"] == "12"


def test_domain_final_answer_includes_verdict_calibration_and_digest(monkeypatch):
    import agentic_langgraph as alg

    prompts = []

    def _fake_judge(prompt, model=None):
        prompts.append(prompt)
        return json.dumps({
            "verdict": "malicious",
            "confidence": 85,
            "summary": "Dropper verified across decompiled routines.",
            "key_evidence": ["capa rule T1543.003"],
        })

    monkeypatch.setattr(alg, "llm_judge", _fake_judge)
    per_domain = {
        "surface": {"status": "understood", "tool_calls_used": 6,
                    "answer": "EntryPoint -> sub_401564", "evidence": ["ghidra_decompile:0x401564"]},
    }
    out = alg._domain_final_answer(
        per_domain,
        {"_coerce_final_answer": lambda d: json.loads(d) if isinstance(d, str) else d},
        "mock-model",
        digest="capa: rule_count=32 top_rules=['install service']",
    )
    assert out.get("verdict") == "malicious"
    assert len(prompts) == 1
    assert "verdict-calibration" in prompts[0]
    assert "behavioral-intent evidence" in prompts[0].lower() or "behavioural-intent evidence" in prompts[0].lower()
    assert "capa: rule_count=32" in prompts[0]
    assert "ghidra_decompile:0x401564" in prompts[0]


def test_resolve_sample_from_corpus_handles_missing_session(monkeypatch, tmp_path):
    import hashlib
    import stage_orchestrator as so

    data = b"MZ" + b"\x90" * 64
    sha = hashlib.sha256(data).hexdigest()
    sample_dir = tmp_path / "corpus" / "samples" / sha
    sample_dir.mkdir(parents=True)
    # Place IDA sidecar ahead alphabetically to verify sidecars are ignored
    (sample_dir / "a_s03.exe.i64").write_bytes(b"ida")
    target = sample_dir / "s03.exe"
    target.write_bytes(data)

    monkeypatch.setattr(so, "LOGS_DIR", tmp_path / "logs")
    found = so._resolve_sample_from_corpus(sha)
    assert found == target


def test_orch_live_payload_does_not_bleed_other_mode_winre_error(monkeypatch, tmp_path):
    import app as app_mod

    sha = "b" * 64
    (tmp_path / sha / "ui").mkdir(parents=True)
    monkeypatch.setattr(app_mod, "LOGS_DIR", tmp_path)
    monkeypatch.setattr(
        app_mod,
        "_winre_live",
        lambda s, mode=None: {
            "run": {"mode": "agentic", "state": "failed", "rc": 1},
        },
    )
    payload = app_mod.orch_live_payload(sha, mode="ui")
    assert payload.get("tools") == []


def test_get_stage_env_does_not_force_max_reasoning(monkeypatch):
    """Empty UI llm_reasoning must inherit llm.env or stay unset, never force 'max'."""
    import app as app_mod

    monkeypatch.setattr(app_mod, "load_config", lambda: {"llm_reasoning": ""})
    monkeypatch.setenv("REVAI_LLM_REASONING", "low")
    env_with_file = app_mod.get_stage_env({})
    assert env_with_file.get("REVAI_LLM_REASONING") == "low"

    monkeypatch.delenv("REVAI_LLM_REASONING", raising=False)
    env_unset = app_mod.get_stage_env({})
    assert "REVAI_LLM_REASONING" not in env_unset

    # And on DeepRelay, unset REVAI_LLM_REASONING sends no reasoning_effort (provider default)
    import urllib.request
    import v2_lib

    bodies = []

    class _Resp:
        def read(self):
            return json.dumps({"choices": [{"message": {"content": "{\"ok\": true}"}, "finish_reason": "stop"}]}).encode()
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False

    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout=None: bodies.append(json.loads(req.data.decode())) or _Resp())
    monkeypatch.setattr(v2_lib, "llm_budget_acquire", lambda *_a, **_kw: 0)
    monkeypatch.setenv("REVAI_LLM_API_URL", "https://api.deeprelay.ai/v1")
    monkeypatch.setenv("REVAI_LLM_API_KEY", "test-key")
    monkeypatch.setenv("REVAI_LLM_MODEL", "deeprelay/deepseek-v4.1-flash")
    monkeypatch.setenv("REVAI_LLM_STREAM", "0")
    monkeypatch.delenv("REVAI_LLM_PLANNER_REASONING", raising=False)
    v2_lib.llm_judge("Return only {\"ok\": true}", max_retries=1)
    assert len(bodies) == 1
    assert "reasoning_effort" not in bodies[0]
    assert "thinking" not in bodies[0]


def test_ghidra_decompile_falls_back_to_ghidrasql_pseudocode(monkeypatch):
    import v2_lib

    class _FakeClient:
        def ghidra_query(self, session_id, sql, max_rows=200, timeout=None):
            assert "FROM pseudocode" in sql
            assert "4211728" in sql
            return {
                "rows": [{
                    "func_addr": 4211728,
                    "func_name": "FUN_00404410",
                    "prototype": "void FUN_00404410(void)",
                    "text": "void FUN_00404410(void) { return; }",
                    "is_stale": 0,
                }]
            }

    monkeypatch.setattr(v2_lib, "GHIDRA_RPC_MCP", "/nonexistent/ghidra_rpc_mcp.py")
    monkeypatch.setattr(v2_lib, "load_session_for_id", lambda sid: {"sha256": "c" * 64, "sample_path": "/tmp/s03.exe"})
    monkeypatch.setattr(v2_lib, "get_ghidra_sql_client", _FakeClient)

    res = v2_lib.ghidra_decompile("ghidra-pe-" + "c" * 64, "FUN_00404410")
    assert res["decompilation"]["source"] == "ghidrasql.pseudocode"
    assert "FUN_00404410" in res["decompilation"]["pseudocode"]


def test_ghidra_schema_and_domain_max_tokens():
    import agentic_langgraph as AL
    import deep_dive_agentic as DDA

    assert "end_addr" in DDA.GHIDRA_SCHEMA
    assert "prototype" in DDA.GHIDRA_SCHEMA
    assert "arg_count" in DDA.GHIDRA_SCHEMA
    assert "function_calls" not in DDA.GHIDRA_SCHEMA
    assert "end_ea" not in DDA.GHIDRA_SCHEMA
    assert "param_count" not in DDA.GHIDRA_SCHEMA
    src = Path(AL.__file__).read_text(encoding="utf-8")
    assert "get_llm_chat_options(8192" in src


def test_calibrate_publish_claim_preserves_malicious_on_large_tools_results():
    import v2_lib

    tools = {
        "malcat": {"blob": "entropy " + ("x" * 210000)},
        "capa": {"rules": [{"name": "persist via Windows service", "namespace": "persistence"}]},
        "dynamic_pack": {"dns": ["evil-c2.example"]},
    }
    digest = v2_lib.format_tools_evidence_for_calibration(tools)
    pcal = v2_lib.calibrate_publish_claim(
        "malicious",
        quick_verdict={"verdict": "malicious"},
        deep_verdict={"verdict": "malicious"},
        evidence_text=digest,
    )
    assert pcal["verdict"] == "malicious", pcal
    assert pcal["changed"] is False

    # Protection-only tools output still caps to suspicious
    prot_digest = v2_lib.format_tools_evidence_for_calibration({
        "malcat": {"summary": "high entropy packed binary with xor loop"},
    })
    pcal_prot = v2_lib.calibrate_publish_claim(
        "malicious",
        quick_verdict={"verdict": "suspicious"},
        deep_verdict={"verdict": "suspicious"},
        evidence_text=prot_digest,
    )
    assert pcal_prot["verdict"] == "suspicious", pcal_prot
    assert pcal_prot["changed"] is True


def test_yara_gen_extract_iocs_filters_filenames_and_camelcase_symbols(tmp_path):
    import yara_gen_v2 as YG

    sample = tmp_path / "s.bin"
    sample.write_bytes(b"MZ" + b"\x00" * 64)
    strings = [
        "unm0ve.txt",
        "net.cpl",
        "xx.cpp",
        "xxtype.cpp",
        "tpClass.tpcFlags",
        "evil-c2.com",
        "c2.beacon-host.ORG",
    ]
    out = YG.extract_iocs("d" * 64, sample, None, strings)
    domains = set(out["domains"])
    assert "evil-c2.com" in domains
    assert "c2.beacon-host.ORG" in domains
    for bad in ("unm0ve.txt", "net.cpl", "xx.cpp", "xxtype.cpp", "tpClass.tpcFlags"):
        assert bad not in domains, f"non-domain leaked: {bad}"


def test_ghidra_writeback_readonly_writes_sidecar(monkeypatch, tmp_path):
    from ghidra_sql_client import GhidraSqlClient
    from recovery.ghidra_writeback import GhidraWriteback
    import v2_lib

    sha = "e" * 64
    case = tmp_path / "logs" / sha / "agentic"
    case.mkdir(parents=True)
    monkeypatch.setattr(v2_lib, "case_dir", lambda s: case)

    class _ReadOnlyWrapper:
        def __init__(self):
            self._client = GhidraSqlClient()

    wb = GhidraWriteback(_ReadOnlyWrapper(), f"ghidra-pe-{sha}", sha)
    summary = wb.apply([
        {"function_address": 4205760, "function_name": "install_lcss_service", "confidence": 0.9, "notes": "Service install"},
        {"function_address": 4200936, "function_name": "low_conf_helper", "confidence": 0.5},
    ])
    assert summary["error_count"] == 0, summary
    assert summary["applied_count"] == 1
    assert summary["mode"] == "sidecar_symbol_map"
    sidecar = Path(summary["sidecar_path"])
    assert sidecar.is_file()
    data = json.loads(sidecar.read_text(encoding="utf-8"))
    assert data["symbols"][0]["name"] == "install_lcss_service"


def test_deobfuscator_reads_entry_from_cff_log(tmp_path):
    from recovery.deobfuscator import DeobfuscatorPass

    pass_obj = DeobfuscatorPass(
        str(tmp_path / "s03.exe"),
        cff_candidates=[{"function": "FUN_0040b43a", "entry": "0x40b43a", "cff_score": "33"}],
    )
    flags = pass_obj.analyze({"address": 0x40b43a}, "")
    assert flags["is_cff_dispatcher"] is True
    assert flags["needs_deobfuscation"] is True


def test_unpack_oracle_detects_xor_pe_overlay(tmp_path):
    import struct
    import unpack_oracle as UO

    # Minimal valid-enough outer PE (headers + one .text raw section, no memory-only sections)
    def _mini_pe(code: bytes = b"\xC3" * 0x200) -> bytes:
        buf = bytearray(0x400)
        buf[0:2] = b"MZ"
        pe_off = 0x80
        buf[0x3C:0x40] = struct.pack("<I", pe_off)
        buf[pe_off:pe_off + 4] = b"PE\x00\x00"
        buf[pe_off + 4:pe_off + 6] = struct.pack("<H", 0x014C)
        buf[pe_off + 6:pe_off + 8] = struct.pack("<H", 1)
        buf[pe_off + 20:pe_off + 22] = struct.pack("<H", 0xE0)
        buf[pe_off + 22:pe_off + 24] = struct.pack("<H", 0x0102)
        opt = pe_off + 24
        buf[opt:opt + 2] = struct.pack("<H", 0x010B)
        buf[opt + 16:opt + 20] = struct.pack("<I", 0x1000)
        buf[opt + 28:opt + 32] = struct.pack("<I", 0x400000)
        buf[opt + 32:opt + 36] = struct.pack("<I", 0x1000)
        buf[opt + 36:opt + 40] = struct.pack("<I", 0x200)
        buf[opt + 56:opt + 60] = struct.pack("<I", 0x2000)
        buf[opt + 60:opt + 64] = struct.pack("<I", 0x200)
        sec = opt + 0xE0
        buf[sec:sec + 8] = b".text\x00\x00\x00"
        buf[sec + 8:sec + 12] = struct.pack("<I", len(code))
        buf[sec + 12:sec + 16] = struct.pack("<I", 0x1000)
        buf[sec + 16:sec + 20] = struct.pack("<I", len(code))
        buf[sec + 20:sec + 24] = struct.pack("<I", 0x200)
        buf[sec + 36:sec + 40] = struct.pack("<I", 0x60000020)
        buf[0x200:0x200 + len(code)] = code
        return bytes(buf)

    outer = _mini_pe()
    inner = _mini_pe(b"\x90" * 0x1000)  # >= 4096 bytes after headers
    xor_key = 0x5A
    sample = tmp_path / "overlay_xor.exe"
    sample.write_bytes(outer + bytes(b ^ xor_key for b in inner))

    res = UO._collect(str(sample), 5, 5)
    assert res["ok"] is True
    assert res["unpacked"] is True
    assert res["source"] == "pe_overlay"
    assert res["overlay"]["xor_key"] == "0x5a"


def test_orch_live_payload_surfaces_winre_in_ui_even_with_agentic_driver_mode(monkeypatch, tmp_path):
    import app as app_mod
    import v2_lib

    sha = "f" * 64
    ui_dir = tmp_path / sha / "ui"
    ui_dir.mkdir(parents=True)
    (ui_dir / "winre-run.json").write_text(json.dumps({"mode": "agentic", "state": "done", "rc": 0, "elapsed_s": 120.5}))
    monkeypatch.setattr(v2_lib, "LOGS_DIR", tmp_path)
    monkeypatch.setattr(app_mod, "LOGS_DIR", tmp_path)
    monkeypatch.setattr(app_mod, "case_dir", lambda s, mode=None: v2_lib.case_dir(s, mode))
    monkeypatch.setattr(
        app_mod,
        "_winre_live",
        lambda s, mode=None: {"run": {"mode": "agentic", "state": "done", "rc": 0, "elapsed_s": 120.5}},
    )
    payload = app_mod.orch_live_payload(sha, mode="ui")
    tools = [t.get("tool") for t in payload.get("tools", [])]
    assert "run_winre_dynamic" in tools


def test_check_quality_writes_to_mode_case_dir(monkeypatch, tmp_path):
    import stage_orchestrator as so
    import v2_lib

    sha = "a" * 64
    ui_dir = tmp_path / sha / "ui"
    (ui_dir / "deep_dive").mkdir(parents=True)
    (ui_dir / "deep_dive" / "agentic_deep_dive.json").write_text(
        json.dumps({"checklist_ok": True, "sql_deep_ok": True, "sql_deep_attempted": True})
    )
    monkeypatch.setenv("REVAI_RUN_MODE", "ui")
    monkeypatch.setattr(v2_lib, "LOGS_DIR", tmp_path)
    monkeypatch.setattr(so, "LOGS_DIR", tmp_path)
    monkeypatch.setattr(so, "case_dir", lambda s, mode=None: v2_lib.case_dir(s, mode))
    monkeypatch.setattr(so, "evaluate_sha_publish_quality", lambda ldir, s, case_root=None: {
        "ok": True, "issues": [], "checks": {"case_root": str(case_root)}, "models": {}
    })

    runner = so.StageRunner(sha, None, [])
    out = runner.check_quality()
    assert out["ok"] is True
    assert (ui_dir / "quality-gate.json").is_file()
    assert not (tmp_path / sha / "quality-gate.json").exists()


def test_app_intake_mode_winre_agentic_dbg_and_stage_order(monkeypatch):
    import app as app_mod

    assert "winre_dynamic" in app_mod.STAGE_ORDER
    assert app_mod.STAGE_ORDER.index("quick_scan") < app_mod.STAGE_ORDER.index("winre_dynamic") < app_mod.STAGE_ORDER.index("deep_dive")
    cmd = app_mod.build_stage_command("intake", "a" * 64, "/tmp/sample.exe")
    assert "--mode" in cmd and cmd[cmd.index("--mode") + 1] == "auto"
    env = app_mod.get_stage_env({"winre_agentic_dbg": True})
    assert env.get("REVAI_WINRE_AGENTIC_DBG") == "1"


def test_cff_loader_winre_dumps_and_manifest_digest(monkeypatch, tmp_path):
    import agentic_langgraph as AL
    import deep_dive_agentic as DDA

    sha = "b" * 64
    sid = f"ghidra-pe-{sha}"
    cff_log = tmp_path / "cff_detector.log"
    cff_log.write_text(
        f"ts=123\nsession_id={sid}\ncff_candidates=1\n---\nfunction=FUN_0040b43a entry=0x40b43a size=1156 cff_score=33\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("CFF_DETECTOR_LOG", str(cff_log))
    cands = DDA._load_cff_detector_candidates(sid, sha)
    assert len(cands) == 1 and cands[0]["entry"] == "0x40b43a"

    digest = AL._checklist_digest({
        "cff_candidates": cands,
        "checklist_diec": {"ok": True, "compiler": "Borland C++"},
    })
    assert "0x40b43a" in digest
    assert "Borland C++" in digest

    # WinRE PE dump detection
    sec_root = tmp_path / "winre_pack"
    (sec_root / "memory").mkdir(parents=True)
    valid_pe = bytearray(0x200)
    valid_pe[0:2] = b"MZ"
    valid_pe[0x3C:0x40] = (0x80).to_bytes(4, "little")
    valid_pe[0x80:0x84] = b"PE\x00\x00"
    (sec_root / "memory" / "good.bin").write_bytes(bytes(valid_pe))
    (sec_root / "memory" / "junk.bin").write_bytes(b"not a PE blob")
    dumps = DDA._extract_winre_pe_dumps({
        "present": True,
        "section_root": str(sec_root),
        "memory_dumps": ["memory/good.bin", "memory/junk.bin"],
    })
    assert len(dumps) == 1 and dumps[0].endswith("good.bin")
    # Memory minidumps (.dmp) are never PE images / never Ghidra targets.
    (sec_root / "memory" / "minidump.dmp").write_bytes(bytes(valid_pe))
    assert DDA._extract_winre_pe_dumps({
        "present": True,
        "section_root": str(sec_root),
        "memory_dumps": ["memory/minidump.dmp"],
    }) == []


def test_attach_function_recovery_and_report_artifacts(tmp_path):
    import v2_lib

    sha = "c" * 64
    case = tmp_path / sha / "ui"
    case.mkdir(parents=True)
    (case / "function_recovery.json").write_text(json.dumps({
        "sha256": sha,
        "triage": {"total_functions": 100, "analyzed_in_pipeline": 20},
        "coverage": {"tier_cap": 20, "max_funcs": 200},
        "function_results": [
            {"function_address": "4205760", "function_name": "install_lcss_service", "confidence": 0.95, "notes": "Creates Windows service"},
            {"function_address": "4200000", "function_name": "unknown_4200000", "confidence": 0.1},
        ],
    }), encoding="utf-8")
    md = "## 16. Author + Sign-off\n\n**[Note]** Signed.\n"
    out = v2_lib.attach_function_recovery(md, sha, logs_dir=case)
    assert "## Appendix: Recovered Functions (agentic_recover_v4)" in out
    assert "install_lcss_service" in out
    assert "unknown_4200000" not in out
    assert "$.function_results[0].function_name" in out

    for art in ("agentic_recovery/recovered-symbols.json", "artifact_gen/artifact-gen.json", "behavioural_model.json"):
        assert art in v2_lib.REPORT_INPUT_ARTIFACTS
    assert ("function_recovery.json", "function_results", "recovered functions") in v2_lib.SECTION_ROW_SOURCES["4. Static Code Analysis"]


def test_entailment_resolves_doubled_findings_hex_and_tls_sni(tmp_path):
    import entailment as E

    case = tmp_path / "case"
    (case / "deep_dive").mkdir(parents=True)
    # 1. Doubled findings.findings.correlation collapses cleanly
    dyn = {
        "dynamic_stage": {
            "findings": {
                "correlation": {"counts": {"unverifiable": 2}},
                "findings": {"network": {"lead_note": "ok"}},
            }
        },
        "network_intel": {
            "captures": [{
                "pcap": "packets.pcap",
                "padding": "A" * 4200,
                "filter_results": {"tls_sni": {"ok": True, "values": ["g.live.com"]}},
            }]
        },
    }
    (case / "deep_dive" / "02-dynamic-pack.json").write_text(json.dumps(dyn), encoding="utf-8")
    (case / "deep_dive" / "01-tools-raw.json").write_text(
        json.dumps({"malcat": {"functions": [{"ea": 4205760, "name": "fcn.00402cc0"}]}}),
        encoding="utf-8",
    )

    res_corr, diag_corr = E._ground_citation(
        {"source": "winre", "query": "deep_dive/02-dynamic-pack.json",
         "row": "$.dynamic_stage.findings.findings.correlation.counts.unverifiable"},
        case,
    )
    assert res_corr is not None and diag_corr["checks"]["literal_row_resolves"] is True
    assert "2" in res_corr["excerpt"]

    res_hex, diag_hex = E._ground_citation(
        {"source": "malcat", "query": "deep_dive/01-tools-raw.json", "row": "0x402cc0"},
        case,
    )
    assert res_hex is not None and diag_hex["checks"]["literal_row_resolves"] is True
    assert "00402cc0" in res_hex["excerpt"]

    res_cap, diag_cap = E._ground_citation(
        {"source": "winre", "query": "deep_dive/02-dynamic-pack.json",
         "row": "$.network_intel.captures[0]"},
        case,
    )
    assert res_cap is not None and diag_cap["checks"]["literal_row_resolves"] is True
    assert "g.live.com" in res_cap["excerpt"]
    assert "tls_sni" in res_cap["excerpt"]


def test_review_fixes_duplicate_short_hex_appendix_and_winre_dump_paths(tmp_path):
    import ast
    from _layout import resolve
    import report_quality, v2_lib, behavioural_model, entailment as E, deep_dive_agentic

    # 1. No duplicate function definitions for attach_function_recovery in v2_lib.py
    from _layout import source
    tree = ast.parse(source("revai/v2_lib.py"))
    defs = [n.name for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "attach_function_recovery"]
    assert len(defs) == 1

    # 2. Short 0x hex tokens (e.g. 0xa) must not match prose letter 'a'
    case = tmp_path / "case_hex"
    (case / "deep_dive").mkdir(parents=True)
    (case / "deep_dive" / "01-tools-raw.json").write_text(
        json.dumps({"malcat": {"note": "this is a sample string without addresses"}}),
        encoding="utf-8",
    )
    res_short, diag_short = E._ground_citation(
        {"source": "malcat", "query": "deep_dive/01-tools-raw.json", "row": "0xa"},
        case,
    )
    assert res_short is None and diag_short["checks"]["literal_row_resolves"] is False

    # 3. Master v2/v3 with Coverage & Behavioural Model (and NO ## Appendix:) passes uncited check
    cov_md = v2_lib.format_capability_coverage({
        "domains": {"surface": {"status": "understood", "provenance": "observed", "answer": "Imports CreateFileA.", "evidence": 1}},
        "domains_total": 1, "understood": ["surface"], "partial": [], "unknown": [],
        "provenance": {"observed": ["surface"], "inferred": [], "unknown": []},
        "provenance_counts": {"observed": 1, "inferred": 0, "unknown": 0}, "tool_calls_used": 1,
    })
    bm_md = behavioural_model.format_behavioural_model({
        "capabilities": [{"title": "Surface", "provenance": "observed", "determination": "Imports CreateFileA.", "citations": []}],
        "observations": [{"domain": "surface", "engine": "pefile", "table": "imports", "text": "CreateFileA"}],
        "objects": {"DLLs": ["kernel32.dll"]}, "provenance_counts": {"observed": 1, "inferred": 0, "unknown": 0}, "unknown": [],
    })
    md = (
        "# Executive Malware Report\n\n## Executive Summary\n\n"
        "Imports CreateFileA (source: deep_dive/01-tools-raw.json, query_or_table: imports, row_or_rule: 0).\n\n"
        + cov_md + "\n\n" + bm_md
    )
    ev = report_quality.evaluate_report_markdown(md, required_sections=["Executive Summary"], min_total_chars=50)
    assert ev["style"]["uncited_claim_count"] == 0

    # 4. _extract_winre_pe_dumps finds dumps relative to winre_pack["path"] (dyn) when section_root is parent
    sec = tmp_path / "winre_sec"
    dyn = sec / "dynamic"
    (dyn / "memory").mkdir(parents=True)
    pe_bytes = bytearray(0x200)
    pe_bytes[0:2] = b"MZ"
    pe_bytes[0x3C:0x40] = (0x80).to_bytes(4, "little")
    pe_bytes[0x80:0x84] = b"PE\x00\x00"
    dump_bin = dyn / "memory" / "0x400000.bin"
    dump_bin.write_bytes(bytes(pe_bytes))
    found = deep_dive_agentic._extract_winre_pe_dumps({
        "present": True,
        "path": str(dyn),
        "section_root": str(sec),
        "memory_dumps": ["memory/0x400000.bin"],
    })
    assert found == [str(dump_bin)]

