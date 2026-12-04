"""Regression pins for core RE thoroughness and skill grounding in deep_dive."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "revai"))
sys.path.insert(0, str(ROOT / "tests"))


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
