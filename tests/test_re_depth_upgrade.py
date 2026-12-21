"""Unit tests for RE-2 depth upgrades (domain graph defaults, tiered caps, pagination, surface floor)."""
from __future__ import annotations

import pytest

from _layout import add_module_dir

add_module_dir("revai/domain_graph.py")
import domain_graph as dg  # noqa: E402
import deep_dive_agentic as dda  # noqa: E402
import agentic_langgraph as alg  # noqa: E402
import v2_lib  # noqa: E402


def test_domain_graph_defaults_on_and_opt_out(monkeypatch):
    monkeypatch.delenv("REVAI_DOMAIN_GRAPH", raising=False)
    assert dg.domain_graph_enabled() is True
    for off in ("0", "false", "no", "off", " FALSE "):
        monkeypatch.setenv("REVAI_DOMAIN_GRAPH", off)
        assert dg.domain_graph_enabled() is False
    monkeypatch.setenv("REVAI_DOMAIN_GRAPH", "1")
    assert dg.domain_graph_enabled() is True


def test_domain_step_budget_defaults_to_8_and_scales_limit(monkeypatch):
    monkeypatch.delenv("REVAI_DOMAIN_STEP_BUDGET", raising=False)
    monkeypatch.delenv("REVAI_DOMAIN_MAX_STEPS", raising=False)
    budget = dg.domain_step_budget()
    assert budget == 8
    assert alg._domain_recursion_limit(budget) >= 100


def test_tiered_tool_result_caps():
    assert dda.MAX_TOOL_RESULT_CHARS == 4000
    assert dda.MAX_FINDINGS_CHARS == 12000
    for tool_name in (
        "ghidra_decompile",
        "r2_decompile",
        "ida_query",
        "ghidra_query",
        "malcat_analyze",
        "dotnet_analyze",
    ):
        assert tool_name in dda.CODE_INSPECTION_TOOLS
        assert alg.TOOL_RESULT_CHARS[tool_name] == 12000
    assert alg.TOOL_RESULT_CHARS["load_skill"] == 6000


def test_ghidra_decompile_pagination_args_and_slicing():
    schema = alg.GhidraDecompileArgs(function_addr="0x401000")
    assert schema.line_offset == 0
    assert schema.max_lines == 250

    sample_code = "\n".join(f"line_{i}" for i in range(10))
    page1, meta1 = v2_lib.paginate_decompilation_text(sample_code, line_offset=0, max_lines=4)
    assert page1 == "line_0\nline_1\nline_2\nline_3"
    assert meta1["total_lines"] == 10
    assert meta1["has_more"] is True
    assert meta1["next_line_offset"] == 4

    page2, meta2 = v2_lib.paginate_decompilation_text(sample_code, line_offset=8, max_lines=4)
    assert page2 == "line_8\nline_9"
    assert meta2["has_more"] is False
    assert meta2["next_line_offset"] is None


def test_surface_decompile_floor_blocks_zero_decompile_understood():
    class _FakeRegistry:
        tools = {"ghidra_decompile": object()}

        def __init__(self):
            self.called = []

        def call(self, name, args, session):
            self.called.append((name, args))
            return {"decompilation": {"function": args["function_addr"], "pseudocode": "int main() { return 0; }"}}

    reg = _FakeRegistry()
    entry = {"status": dg.STATUS_UNDERSTOOD, "answer": "looked at imports", "reason": ""}
    findings = {
        "auto_ghidra_query_0": {
            "rows": [
                {"name": "thunk_FUN_1", "addr": "0x400500", "size": 4},
                {"name": "entry", "addr": "0x401000", "size": 200},
                {"name": "FUN_00401200", "addr": "0x401200", "size": 500},
            ]
        }
    }
    history = []
    out = alg._apply_surface_decompile_floor(
        entry,
        decompiler_available=True,
        node_records=[],
        registry=reg,
        session={"ghidra_session_id": "sid"},
        findings=findings,
        history=history,
    )
    assert out["status"] == dg.STATUS_PARTIAL
    assert out["surface_decompile_floor_triggered"] is True
    assert out["decompile_followup_attempted"] is True
    assert "0x401000" in out["decompiled_functions"]
    assert "0x400500" not in out["decompiled_functions"]
    assert len(reg.called) >= 1
