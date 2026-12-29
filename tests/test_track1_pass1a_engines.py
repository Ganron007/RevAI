"""Regression tests for Track 1 Pass 1A (Batch 1C engine/loop fixes)."""
from __future__ import annotations

import importlib.util
import struct
import sys
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from _layout import resolve  # noqa: E402

_CODE_DIR = resolve("revai/file_type.py").parent
if str(_CODE_DIR) not in sys.path:
    sys.path.insert(0, str(_CODE_DIR))


def _make_minimal_pe(machine: int = 0x014C, opt_magic: int = 0x10B, num_sections: int = 3) -> bytes:
    """Build a minimal structurally valid PE header (padded to 512 bytes)."""
    buf = bytearray(512)
    buf[0:2] = b"MZ"
    e_lfanew = 0x80
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    buf[e_lfanew:e_lfanew + 4] = b"PE\x00\x00"
    opt_size = 0xE0 if opt_magic == 0x10B else 0xF0
    struct.pack_into("<HH", buf, e_lfanew + 4, machine, num_sections)
    struct.pack_into("<HH", buf, e_lfanew + 20, opt_size, 0x0102)
    struct.pack_into("<H", buf, e_lfanew + 24, opt_magic)
    return bytes(buf)


def _load_invoke_z3():
    path = resolve("extensions/deobfuscation/invoke_z3_or_angr.py")
    spec = importlib.util.spec_from_file_location("invoke_z3_or_angr_p1a", path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_file_type_ignores_random_mz_bytes_in_pe(tmp_path: Path) -> None:
    import file_type

    outer = bytearray(_make_minimal_pe())
    # Inject several bare 2-byte "MZ" sequences mimicking random code/data bytes.
    outer.extend(b"\x00" * 4096)
    for pos in (1000, 1500, 2200, 3100, 3800):
        outer[pos:pos + 2] = b"MZ"
        outer[pos + 0x3C:pos + 0x40] = struct.pack("<I", 0x80)
        outer[pos + 0x80:pos + 0x84] = b"NOTP"
    sample = tmp_path / "single.exe"
    sample.write_bytes(bytes(outer))

    info = file_type.detect_file_type(str(sample))
    assert info["format"] == "pe"
    assert info.get("compound") is None
    assert info.get("embedded_pe_count") is None


def test_file_type_detects_real_embedded_pe_binder(tmp_path: Path) -> None:
    import file_type

    outer = _make_minimal_pe() + b"\x00" * 4096 + _make_minimal_pe(machine=0x8664, opt_magic=0x20B)
    sample = tmp_path / "binder.exe"
    sample.write_bytes(outer)

    info = file_type.detect_file_type(str(sample))
    assert info["format"] == "pe"
    assert info.get("compound") == "binder"
    assert info.get("embedded_pe_count") == 2
    assert info["embedded_pe_offsets"][0] == 0
    assert info["embedded_pe_offsets"][1] == 512 + 4096


def test_ida_sql_client_close_resolves_alias_keys() -> None:
    import ida_sql_client as isql

    sha = "a" * 64
    c = isql.IdaSqlClient.__new__(isql.IdaSqlClient)
    c._ensure_lock = threading.Lock()
    c._servers = {
        f"ghidra-pe-{sha}": {
            "proc": SimpleNamespace(pid=999999),
            "base_url": "http://127.0.0.1:19300",
            "sha": sha,
        }
    }
    with patch.object(isql.os, "getpgid", return_value=999999, create=True), patch.object(
        isql.os, "killpg", create=True
    ) as killpg, patch.object(isql.signal, "SIGKILL", 9, create=True):
        c.close(f"ida-{sha}")
        assert c._servers == {}
        killpg.assert_called_once()

    # Reverse alias: stored under ida-<sha>, closed via ghidra-pe-<sha>
    c._servers = {
        f"ida-{sha}": {
            "proc": SimpleNamespace(pid=888888),
            "base_url": "http://127.0.0.1:19301",
            "sha": sha,
        }
    }
    with patch.object(isql.os, "getpgid", return_value=888888, create=True), patch.object(
        isql.os, "killpg", create=True
    ) as killpg, patch.object(isql.signal, "SIGKILL", 9, create=True):
        c.close(f"ghidra-pe-{sha}")
        assert c._servers == {}
        killpg.assert_called_once()


def test_ghidra_sql_client_close_kills_and_cleans_locks(tmp_path: Path) -> None:
    import ghidra_sql_client as gsql

    gpr = tmp_path / "proj.gpr"
    gpr.write_text("", encoding="utf-8")
    lock1 = tmp_path / "proj.lock"
    lock2 = tmp_path / "proj.lock~"
    lock1.write_text("", encoding="utf-8")
    lock2.write_text("", encoding="utf-8")

    c = gsql.GhidraSqlClient.__new__(gsql.GhidraSqlClient)
    c._servers_lock = threading.RLock()
    entry = {"proc": SimpleNamespace(pid=12345), "gpr": str(gpr), "base_url": "http://127.0.0.1:18080"}
    c._servers = {"sid-1": entry, "sid-2": entry}
    gsql._SHARED_SERVERS[str(gpr)] = entry
    try:
        with patch.object(c, "_kill_pid") as kill_pid:
            # First close leaves sid-2 claiming the server -> must NOT kill yet.
            c.close("sid-1", kill=True)
            kill_pid.assert_not_called()
            assert lock1.exists()
            # Last close with kill=True drops final claim -> kills server & removes project locks.
            c.close("sid-2", kill=True)
            kill_pid.assert_called_once_with(12345)
            assert not lock1.exists()
            assert not lock2.exists()
    finally:
        gsql._SHARED_SERVERS.pop(str(gpr), None)


def test_schemas_ida_decompile_and_no_custom_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    import deep_dive_agentic as dda

    assert "v0.0.7" in dda.GHIDRA_SCHEMA
    assert "call_edges" in dda.GHIDRA_SCHEMA
    assert "callgraph_edges" not in dda.GHIDRA_SCHEMA

    assert "pseudocode" in dda.IDA_SCHEMA
    assert "ctree" in dda.IDA_SCHEMA
    assert "string_refs" not in dda.IDA_SCHEMA
    assert "ida_decompile" in dda.SQL_DEEP_TOOLS
    assert "ida_decompile" in dda.CODE_INSPECTION_TOOLS

    reg = dda.ToolRegistry()
    assert "ida_decompile" in reg.tools

    # Mock IDA pseudocode lookup by function name
    def fake_ida_query(ida_id, sql):
        if "FROM funcs" in sql:
            return {"rows": [{"addr": "4965792", "name": "main.isSandbox"}]}
        if "FROM pseudocode" in sql:
            return {"rows": [{"line_num": 1, "line": "int main_isSandbox() {"}, {"line_num": 2, "line": "  return 1; }"}]}
        return {"rows": []}

    monkeypatch.setattr(dda, "ida_query_remote", fake_ida_query)
    sess = {"ida_session_id": "ida-test", "sha256": "0" * 64}
    out = reg.call("ida_decompile", {"function_addr": "main.isSandbox"}, sess)
    assert out["decompilation"]["source"] == "idasql.pseudocode"
    assert "main_isSandbox" in out["decompilation"]["pseudocode"]
    assert out["decompilation"]["func_addr"] == hex(4965792)

    # Second call hits cache
    out2 = reg.call("ida_decompile", {"function_addr": "main.isSandbox"}, sess)
    assert out2.get("cached") is True

    # LangGraph exception MUST fail fast (no fallback to retired custom engine)
    import agentic_langgraph as alg

    monkeypatch.setenv("REVAI_AGENTIC_ENGINE", "langgraph")
    with patch.object(alg, "run_langgraph_deep_dive", side_effect=RuntimeError("boom")), patch.object(
        dda, "_agentic_deep_dive_custom", side_effect=AssertionError("custom must not run")
    ):
        with pytest.raises(RuntimeError, match="boom"):
            dda.agentic_deep_dive("0" * 64, max_steps=4)


def test_agentic_langgraph_load_skill_free_and_ida_routing_hint() -> None:
    import agentic_langgraph as alg

    assert "ida_decompile" in alg.AGENT_TOOL_NAMES
    assert "ida_decompile" in alg._ARG_MODELS

    class _DummyReg:
        tools = {"load_skill": True, "ida_query": True}

        def call(self, name, args, session):
            return {"ok": True, "tool": name}

    hist: list = []
    findings: dict = {}
    disc = {"budget": 2, "state": {"calls": 0, "redundant": 0, "seen": set()}}
    tools = {t.name: t for t in alg._build_lc_tools(_DummyReg(), {}, hist, findings, 4000, disc)}
    tools["load_skill"].invoke({"skill": "re-methodology"})
    tools["load_skill"].invoke({"skill": "obfuscation-recognition"})
    assert disc["state"]["calls"] == 0, "load_skill must not decrement analysis tool budget"

    tools["ida_query"].invoke({"sql": "SELECT 1"})
    assert disc["state"]["calls"] == 1

    # Routing hint when Ghidra has 0 funcs and IDA has >0 funcs
    hint = alg._engine_routing_hint(
        "0" * 64,
        findings={},
        session={"ida_session_id": "ida-1"},
        intake_validation={"tool_summaries": {"ghidra": {"funcs": 0}, "ida": {"funcs": 1886}}},
    )
    assert "Ghidra has 0 analyzed functions" in hint
    assert "ida_decompile" in hint


def test_invoke_z3_and_angr_fixes(tmp_path: Path) -> None:
    mod = _load_invoke_z3()
    mod.ENABLE_DEOBFUSCATION_PASS_DEFAULT = True

    # Empty claim must error (never default to True == True -> false unsat!)
    r_empty = mod.invoke_z3_or_angr("mba_identity", str(tmp_path), claim_text="   ")
    assert r_empty["result"] == "error"
    assert "required" in r_empty["evidence"].lower()

    # Injection / call rejected by AST whitelist
    r_bad = mod.invoke_z3_or_angr(
        "mba_identity", str(tmp_path), claim_text="__import__('os').system('id') == 0"
    )
    assert r_bad["result"] == "error"

    # Valid/invalid MBA if z3 is installed locally
    if importlib.util.find_spec("z3") is not None:
        r_true = mod.invoke_z3_or_angr("mba_identity", str(tmp_path), claim_text="(x^y) + 2*(x&y) == x+y")
        assert r_true["result"] == "unsat"
        r_false = mod.invoke_z3_or_angr("mba_identity", str(tmp_path), claim_text="(x^y) == x+y")
        assert r_false["result"] == "sat"

    # cff_dispatcher routes to invoke_angr when cff_deflatten is unavailable
    fake_sample = tmp_path / "s.exe"
    fake_sample.write_bytes(b"MZ")
    with patch.object(mod, "_cff_deflatten_available", return_value=(False, "jpype missing")), patch.object(
        mod,
        "invoke_angr",
        return_value=mod.DeobfuscationResult(tool="angr", claim_type="cff_dispatcher", result="recovered"),
    ) as mock_angr:
        r_cff = mod.invoke_z3_or_angr("cff_dispatcher", str(fake_sample))
        assert r_cff["tool"] == "angr"
        assert r_cff["result"] == "recovered"
        mock_angr.assert_called_once()


def test_intake_v2_suppresses_false_elf_and_deferred_malcat_warnings() -> None:
    import intake_v2

    class _FakeGh:
        def ghidra_query(self, sid, sql):
            if "imports" in sql:
                return {"rows": [{"cnt": 0}]}
            if "data_items" in sql:
                return {"rows": [{"cnt": 6}]}
            if "funcs" in sql:
                return {"rows": [{"cnt": 143}]}
            return {"rows": [{"cnt": 21}]}

        def close_all(self):
            pass

    class _FakeIda:
        def ida_query(self, sid, sql):
            if "imports" in sql:
                return {"rows": [{"cnt": 0}]}
            if "funcs" in sql:
                return {"rows": [{"cnt": 145}]}
            return {"rows": [{"cnt": 104}]}

        def close_all(self):
            pass

    sess = {
        "session_id": "ghidra-elf-test",
        "ida_session_id": "ida-test",
        "file_type": {"format": "elf"},
    }
    with patch.object(intake_v2, "get_ghidra_sql_client", return_value=_FakeGh()), patch.object(
        intake_v2, "get_ida_sql_client", return_value=_FakeIda()
    ):
        rep = intake_v2.validate_engine_outputs(
            "0" * 64, sess, {"skipped": True, "reason": "deferred"}
        )
    assert rep["warnings"] == [], rep["warnings"]
