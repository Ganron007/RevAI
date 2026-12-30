#!/usr/bin/env python3
"""
agentic_langgraph.py — LangGraph ReAct engine for large-mode deep dive.

Called from deep_dive_agentic.py when REVAI_AGENTIC_ENGINE=langgraph (default).
Reuses the same ToolRegistry + checklist + SQL seed + honesty finalize path.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Callable

sys.path.insert(0, "/opt/scripts")

from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.tools import StructuredTool
from langchain_openai import ChatOpenAI
from langgraph.prebuilt import create_react_agent
from pydantic import BaseModel, Field

from skills import skill_grounding_block as _skill_grounding_block  # noqa: E402
from domain_graph import (  # noqa: E402
    DOMAINS,
    domain_graph_enabled,
    domain_step_budget,
)
from report_quality import VERDICT_CALIBRATION_CONTRACT  # noqa: E402
from v2_lib import (  # noqa: E402
    case_dir,
    ensure_pipeline_runtime_env,
    get_llm_chat_options,
    get_llm_temperature,
    get_planner_model,
    get_verdict_model,
    load_session,
    llm_judge,
    normalize_llm_json,
    llm_usage_journal,
)


class _UsageCallback(BaseCallbackHandler):
    """Journal planner-loop LLM usage and stream tool progress as JSONL.

    Progress is what makes the ReAct loop observable while it runs: one line per
    tool start/end and LLM turn, tailed by the Console's live poller. Writing is
    best-effort - a progress failure must never break a run.
    """

    def __init__(self, model: str, progress_path: Path | None = None) -> None:
        self.model = model
        self.progress_path = progress_path
        self._run_names: dict[str, str] = {}

    def _progress(self, entry: dict) -> None:
        if self.progress_path is None:
            return
        try:
            entry["ts"] = time.time()
            with self.progress_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, default=str) + "\n")
        except Exception:
            pass

    def on_llm_end(self, response, **kwargs) -> None:  # noqa: ARG002
        try:
            token_usage = getattr(response, "llm_output", None) or {}
            usage = token_usage.get("token_usage") or {}
            # LangChain may expose usage_metadata on generations (newer versions)
            if not usage:
                gen = (response.generations or [[]])[0]
                if gen:
                    usage = (getattr(gen[0], "generation_info", None) or {}).get(
                        "token_usage"
                    ) or {}
            if usage:
                llm_usage_journal(
                    model=self.model,
                    response={"usage": usage, "model": self.model},
                    stage="deep_dive_planner",
                    note="langgraph-chatopenai",
                )
            self._progress({"event": "llm_end", "model": self.model,
                            "tokens": usage or {}})
        except Exception:
            pass

    def on_tool_start(self, serialized, input_str, **kwargs) -> None:
        try:
            name = (serialized or {}).get("name") if isinstance(serialized, dict) else None
            run_id = str(kwargs.get("run_id") or "")
            if run_id:
                self._run_names[run_id] = name or "?"
            self._progress({"event": "tool_start", "tool": name,
                            "input": str(input_str)[:300]})
        except Exception:
            pass

    def on_tool_end(self, output, **kwargs) -> None:
        try:
            run_id = str(kwargs.get("run_id") or "")
            self._progress({"event": "tool_end",
                            "tool": self._run_names.pop(run_id, None),
                            "output_chars": len(str(output))})
        except Exception:
            pass


# Tools the LangGraph agent may call after the deterministic checklist.
# Checklist already covered static scanners; agent focuses on SQL deep RE + optional extras.
AGENT_TOOL_NAMES = [
    "ghidra_query",
    "ida_query",
    "ghidra_decompile",
    "ida_decompile",
    "pe_import_signals",
    "capa_analyze",
    "floss_extract",
    "malcat_analyze",
    "yara_scan",
    "speakeasy_emulate",
    "r2_decompile",
    "z3_solve",
    "angr_analyze",
    "api_lookup",
    "compare_files",
    # load_skill MUST stay in this list. The system prompt tells the model to load
    # a procedure before doing the work it covers; a tool the prompt names but the
    # graph does not bind cannot execute (the provider rejects the unbound function
    # name), so the step is consumed, the procedure never arrives, and the agent
    # falls back to recall -- the exact failure the skills layer exists to prevent.
    "load_skill",
]

#: Per-tool result caps. Code-inspection tools receive 12,000 chars so
#: decompilations and SQL rows are not prematurely cut; skills receive 6,000
#: chars; other tools use `max_chars` (default 4,000).
TOOL_RESULT_CHARS = {
    "load_skill": 6000,
    "ghidra_decompile": 12000,
    "ida_decompile": 12000,
    "r2_decompile": 12000,
    "ida_query": 12000,
    "ghidra_query": 12000,
    "malcat_analyze": 12000,
    "dotnet_analyze": 12000,
}


class GhidraQueryArgs(BaseModel):
    sql: str = Field(..., description="SQL against Ghidra tables (funcs, strings, imports, ...)")
    max_rows: int = Field(50, description="Max rows to return")


class IdaQueryArgs(BaseModel):
    sql: str = Field(..., description="SQL against IDA tables")


class GhidraDecompileArgs(BaseModel):
    function_addr: str = Field(..., description="Function address, e.g. 0x401000")
    line_offset: int = Field(0, description="Starting line index for paginated pseudocode")
    max_lines: int = Field(250, description="Maximum pseudocode lines to return per call")


class IdaDecompileArgs(BaseModel):
    function_addr: str = Field(..., description="Function address (e.g. 0x4bc5a0 or 4965792) or IDA function name (e.g. main.isSandbox)")
    line_offset: int = Field(0, description="Starting line index for paginated pseudocode")
    max_lines: int = Field(250, description="Maximum pseudocode lines to return per call")


class EmptyArgs(BaseModel):
    pass


class MalcatArgs(BaseModel):
    profile: str = Field("deep", description="triage|deep")


class Z3SolveArgs(BaseModel):
    claim_text: str = Field("", description="MBA identity claim to verify, e.g. x^y + 2*(x&y) == x+y")
    timeout: int = Field(60, description="Timeout in seconds")


class AngrAnalyzeArgs(BaseModel):
    timeout: int = Field(120, description="Timeout in seconds")


class ApiLookupArgs(BaseModel):
    api: str = Field("", description="API symbol as a disassembler shows it, e.g. ZwOpenProcess")
    query: str = Field("", description="Free-text search instead of a symbol, e.g. 'process hollowing'")
    limit: int = Field(10, description="Max search results")


class CompareFilesArgs(BaseModel):
    b: str = Field(..., description="Path to the second file (e.g. an extracted payload)")
    a: str = Field("", description="Reference file; defaults to the analyzed sample")


class LoadSkillArgs(BaseModel):
    skill: str = Field(
        ...,
        description=(
            "Procedure to load, by name: re-methodology, unpack-and-verify, "
            "obfuscation-recognition, ghidra-sql-recipes, verdict-calibration, "
            "report-evidence-methodology. "
            "An unknown name is an error -- do not substitute a guess."
        ),
    )


_ARG_MODELS: dict[str, type[BaseModel]] = {
    "ghidra_query": GhidraQueryArgs,
    "ida_query": IdaQueryArgs,
    "ghidra_decompile": GhidraDecompileArgs,
    "ida_decompile": IdaDecompileArgs,
    "malcat_analyze": MalcatArgs,
    "z3_solve": Z3SolveArgs,
    "angr_analyze": AngrAnalyzeArgs,
    "api_lookup": ApiLookupArgs,
    "compare_files": CompareFilesArgs,
    "load_skill": LoadSkillArgs,
}

#: Model-facing descriptions where the generic "Run tool X" text is not enough.
_TOOL_DOC = {
    "ida_decompile": (
        "Fetch Hex-Rays C pseudocode from IDA's `pseudocode` table (~0.02s). "
        "Args: function_addr (hex/decimal addr or IDA name like main.isSandbox), "
        "line_offset, max_lines. Prefer this over reading raw `instructions` "
        "assembly whenever IDA is loaded."
    ),
    "api_lookup": (
        "Offline Windows-API grounding: what an API does and how malware abuses it "
        "(reference text, curated malicious-use notes, malapi.io attack categories). "
        "Args: api (symbol as a disassembler shows it - A/W, Nt/Zw, __imp_, @N all fold) "
        "OR query (free-text search). Call this before describing any Windows API's "
        "behaviour; if it reports no entry, say it was not found."
    ),
    "compare_files": (
        "Compare two binaries structurally (loader vs payload, packed vs unpacked): "
        "sizes, imphash equality, shared/unique sections with entropy deltas, import "
        "overlap, exact 64-byte chunk containment. Args: b (second file path); a "
        "defaults to the analyzed sample. Facts only - do not claim a family from it."
    ),
    "load_skill": (
        "Load a reverse-engineering PROCEDURE by name and follow it: re-methodology, "
        "unpack-and-verify, obfuscation-recognition, ghidra-sql-recipes, "
        "verdict-calibration, report-evidence-methodology. Returns the cited, "
        "versioned procedure text in full. "
        "Load the procedure BEFORE attempting the work it covers -- a procedure "
        "recalled from memory is not evidence. Load verdict-calibration before "
        "rendering any judgment. Args: skill (name, required). An unknown name is an "
        "error; do not substitute a guess."
    ),
}


def _truncate(s: str, n: int) -> str:
    if len(s) <= n:
        return s
    return s[:n] + f"... (truncated {len(s) - n} chars)"


def _checklist_digest(findings: dict, max_chars: int = 8000) -> str:
    """Build a dense, balanced summary of ALL deterministic checklist & seed outputs.

    Raw `json.dumps(findings)` truncated at 3,500 chars was 100% consumed by
    YARA match metadata, hiding capa, pe_imports, floss, malcat, sinks, and
    function seeds from every domain node and the final verdict judge.
    """
    if not isinstance(findings, dict) or not findings:
        return "(none)"
    parts: list[str] = []

    yr = findings.get("checklist_yara_scan")
    if isinstance(yr, dict):
        matches = [str(m.get("rule") or "") for m in (yr.get("matches") or []) if isinstance(m, dict)]
        parts.append(f"yara: rule_count={yr.get('rule_count')} rules={matches[:20]}")

    ca = findings.get("checklist_capa_analyze")
    if isinstance(ca, dict):
        rules = []
        for r in (ca.get("top_rules") or [])[:25]:
            if isinstance(r, dict):
                att = [a.get("id") for a in (r.get("attack") or []) if isinstance(a, dict) and a.get("id")]
                rules.append(f"{r.get('name')}{'[' + ','.join(att) + ']' if att else ''}")
        parts.append(f"capa: rule_count={ca.get('rule_count')} top_rules={rules}")

    pe = findings.get("checklist_pe_import_signals")
    if isinstance(pe, dict):
        sigs = [f"{s.get('label')}({s.get('api_match')})" for s in (pe.get("signals") or []) if isinstance(s, dict)]
        parts.append(f"pe_imports: import_count={pe.get('import_count')} signals={sigs[:15]}")

    fl = findings.get("checklist_floss_extract")
    if isinstance(fl, dict):
        slist = [str(s) for s in (fl.get("strings") or [])[:30]]
        parts.append(f"floss: total={fl.get('string_count')} top_strings={slist}")

    mc = findings.get("checklist_malcat_analyze")
    if isinstance(mc, dict):
        fs = mc.get("file_summary") if isinstance(mc.get("file_summary"), dict) else {}
        fns = [f for f in (mc.get("functions") or []) if isinstance(f, dict)]
        real_fns = [f"{f.get('name')}@{hex(int(f['ea'])) if isinstance(f.get('ea'), int) else f.get('ea')}"
                    for f in fns if not str(f.get("name") or "").lower().startswith(("jmp_", "__imp_"))][:20]
        anoms = [str(a.get("name") or a) for a in (mc.get("anomalies") or [])[:12]]
        cov = mc.get("decompile_coverage") or {}
        consts = (mc.get("constants") or [])[:15]
        parts.append(
            f"malcat: type={fs.get('type')} arch={fs.get('architecture')} size={fs.get('file_size')} "
            f"entropy={fs.get('entropy')} decomp={cov.get('decompiled')}/{cov.get('enumerated')} "
            f"real_funcs={real_fns} anomalies={anoms} constants={consts}"
        )

    pk = findings.get("checklist_packer")
    if isinstance(pk, dict):
        parts.append(f"packer: label={pk.get('label')} score={pk.get('score')} hint={pk.get('embedded_payload_hint')}")
    up = findings.get("checklist_upx_unpack")
    if isinstance(up, dict) and (up.get("is_packed") or up.get("upx_ok")):
        parts.append(f"upx: is_packed={up.get('is_packed')} upx_ok={up.get('upx_ok')}")
    up_pass = findings.get("unpack_pass")
    if isinstance(up_pass, dict) and up_pass:
        parts.append(f"unpack_pass: ok={up_pass.get('ok')} out={up_pass.get('payload_path') or up_pass.get('error')}")
    if isinstance(findings.get("unpacked_payload"), dict):
        parts.append(f"unpacked_payload: {findings['unpacked_payload']}")

    r2 = findings.get("checklist_r2_decompile")
    if isinstance(r2, dict):
        parts.append(f"r2_decomp: ok={r2.get('r2_ok')} engine={r2.get('engine')} funcs={r2.get('functions_attempted')}")

    sk = findings.get("checklist_revai_tools_sinks")
    if isinstance(sk, dict):
        sinks = [f"{s.get('api')}@{s.get('address')}({s.get('function')})" for s in (sk.get("sinks") or [])[:15] if isinstance(s, dict)]
        parts.append(f"sinks: count={sk.get('sink_count')} sites={sinks}")

    sc = findings.get("checklist_revai_tools_sec")
    if isinstance(sc, dict):
        sec_flags = [f"{f.get('name')}={f.get('present')}" for f in (sc.get("findings") or []) if isinstance(f, dict)]
        parts.append(f"mitigations: {sec_flags}")

    for k in ("anti_analysis_signals", "dynamic_resolve_sites", "emulation_oracle", "cff_candidates"):
        v = findings.get(k)
        if v:
            parts.append(f"{k}: {_truncate(json.dumps(v, default=str), 450)}")

    for k in ("checklist_diec", "checklist_lief", "checklist_findcrypt", "checklist_ilspy", "checklist_pycdc"):
        v = findings.get(k)
        if isinstance(v, dict) and v and not v.get("skipped") and not v.get("unavailable"):
            parts.append(f"{k[len('checklist_'):]}: {_truncate(json.dumps(v, default=str), 450)}")

    sp = findings.get("checklist_speakeasy_emulate")
    if isinstance(sp, dict):
        parts.append(f"speakeasy: ok={sp.get('speakeasy_ok')} apis={len(sp.get('api_calls') or [])} events={len(sp.get('key_events') or [])}")

    for seed_k, label in (("auto_ghidra_query_0", "ghidra_top_funcs"),
                          ("auto_ida_query_0", "ida_top_funcs")):
        sd = findings.get(seed_k)
        if isinstance(sd, dict) and sd.get("rows"):
            rows = sd.get("rows") or []
            fpreview = [f"{r.get('name') or r.get('func_name')}@{r.get('addr') or r.get('func_addr')}(sz={r.get('size')})"
                        for r in rows[:20] if isinstance(r, dict)]
            parts.append(f"{label}: total_shown={len(rows)} top={fpreview}")

    return _truncate("\n".join(parts), max_chars)


def _domain_guidance(key: str, unpack_present: bool) -> str:
    """Domain-specific RE procedure + skill guidance before investigating."""
    lines: list[str] = []
    if key == "surface":
        lines.append(
            "- Call `load_skill` for `re-methodology` and `ghidra-sql-recipes` BEFORE writing SQL or decompiling"
            + ("; also load `unpack-and-verify` since packer/unpack indicators exist." if unpack_present else ".")
        )
        lines.append(
            "- Locate entry point + top non-thunk functions, then DECOMPILE the entry point and top 2-3 substantial functions (`ghidra_decompile`, `ghidra_query SELECT text FROM pseudocode WHERE func_addr=...`, or `ida_query` / `r2_decompile`)."
        )
    elif key in ("evasion", "crypto"):
        lines.append(
            "- If anti-analysis, packing, high entropy, encoded strings/blobs, or obfuscation appear, call `load_skill('obfuscation-recognition')` first, then inspect the flagged functions' decompilation/instructions and run `z3_solve`/`angr_analyze` if MBA or CFF is present."
        )
        lines.append(
            "- Whenever XOR, RC4, AES, stackstring, base64, or custom decoding appears in decompiled code or FLOSS/capa signals, emit a structured `decoder_hypotheses` list in your finding JSON (`algorithm`, `source_va`, `key_hint`, `input_ref`, `expected_kind`) so `decoder_verify.py` (RE-3) can execute and verify deterministically."
        )
    else:
        lines.append(
            "- Imports and strings alone are LEADS, not proof. Trace matching strings/imports through `xrefs` / `string_refs` / `call_edges` to their calling functions, then DECOMPILE/DISASSEMBLE those callers (`ghidra_decompile`, `ghidrasql` `pseudocode`, `ida_query` `instructions`, or `r2_decompile`) and verify API semantics with `api_lookup`."
        )
    lines.append(
        "- Do NOT call `load_skill('verdict-calibration')` inside a domain node — verdict calibration runs during final synthesis after all domains finish."
    )
    return "\n".join(lines)


def _domain_prior_context(prior: dict[str, dict], max_chars: int = 2400) -> str:
    """Share concise earlier-domain discoveries (e.g. surface entry/functions) forward."""
    if not prior:
        return ""
    rows = []
    for k, v in prior.items():
        if not isinstance(v, dict):
            continue
        ans = str(v.get("answer") or "").strip()
        if not ans:
            continue
        ev = ", ".join(str(x) for x in (v.get("evidence") or [])[:4])
        rows.append(f"- {k} [{v.get('status')}]: {ans[:350]}" + (f" | ev: {ev[:160]}" if ev else ""))
    if not rows:
        return ""
    return "## Earlier domain discoveries (for cross-reference)\n" + _truncate("\n".join(rows), max_chars) + "\n\n"


def _build_lc_tools(registry: Any, session: dict, history: list, findings: dict,
                    max_chars: int, discipline: dict | None = None) -> list:
    """Build LangGraph StructuredTools.

    `discipline` (optional) carries the agent-loop discipline helpers shared
    with the custom engine: redundant-call detection (Feature 2) and budget
    warnings (Feature 1, delivered via the tool's returned output, which the
    model reads as a ToolMessage on its next turn).
    """
    discipline = discipline or {}
    _loop_flag = discipline.get("_loop_flag") or (lambda name: True)
    _call_signature = discipline.get("_call_signature")
    _call_with_tool_retry = discipline.get("_call_with_tool_retry")
    budget = discipline.get("budget")            # tool-call budget (int) or None
    state = discipline.setdefault("state", {"calls": 0, "redundant": 0, "seen": set()})
    tools = []

    def _budget_note() -> str:
        """Feature 1: convergence warning keyed to remaining tool calls."""
        if not budget or not _loop_flag("REVAI_BUDGET_WARNINGS"):
            return ""
        remaining = budget - state["calls"]
        if remaining <= 0:
            return "\n[BUDGET] tool budget exhausted — submit your final answer now."
        if remaining <= 2:
            return f"\n[BUDGET CRITICAL] {remaining} tool call(s) left — prepare your final answer NOW."
        if state["calls"] == max(1, budget // 2):
            return f"\n[BUDGET] half of tool budget used ({state['calls']}/{budget}) — prioritize."
        return ""

    def _make(name: str) -> Callable:
        model = _ARG_MODELS.get(name, EmptyArgs)

        def _runner(**kwargs):
            # Feature 2: redundant-call detection — identical (tool,args) skipped.
            # `load_skill` has its own session-scoped cache reply (`already_loaded=true`)
            # so repeated methodology loads get a concise pointer instead of an error.
            if name != "load_skill" and _call_signature is not None and _loop_flag("REVAI_REDUNDANT_NUDGE"):
                sig = _call_signature(name, kwargs or {})
                if sig in state["seen"]:
                    state["redundant"] += 1
                    history.append({
                        "step": len(history) + 1,
                        "tool": name,
                        "args": kwargs or {},
                        "reason": "langgraph tool call (redundant, skipped)",
                        "error": "redundant tool call (identical to a previous call)",
                        "engine": "langgraph",
                    })
                    print(f"[agentic_langgraph] REDUNDANT {name} skipped "
                          f"(total redundant={state['redundant']})", flush=True)
                    return (
                        "[REDUNDANT] This exact call was already made — reuse its earlier "
                        "output instead of repeating it. " + _budget_note()
                    )
                state["seen"].add(sig)

            # Meta/methodology lookup (`load_skill`) must NOT consume the
            # domain analysis tool budget — otherwise loading methodology
            # exhausts a domain node before it inspects code.
            if name != "load_skill":
                state["calls"] += 1
            else:
                _skill_name = str((kwargs or {}).get("skill") or (kwargs or {}).get("name") or "").strip()
                _loaded = state.setdefault("loaded_skills", set())
                if _skill_name and _skill_name in _loaded:
                    return (
                        f"[load_skill] already_loaded=true skill={_skill_name!r} "
                        "(reuse the procedure already loaded in this session)."
                        + _budget_note()
                    )
                if _skill_name:
                    _loaded.add(_skill_name)
            # A skill is a procedure document, not a query result: it needs its
            # own (larger) cap or the stop-conditions section -- the part that says
            # when to stop digging -- is the part that gets cut. See TOOL_RESULT_CHARS.
            _cap = TOOL_RESULT_CHARS.get(name, max_chars)
            if _call_with_tool_retry is not None:
                result = _call_with_tool_retry(registry, name, kwargs or {}, session)
            else:
                result = registry.call(name, kwargs or {}, session)
            err = result.get("error") if isinstance(result, dict) else None
            history.append({
                "step": len(history) + 1,
                "tool": name,
                "args": kwargs or {},
                "reason": "langgraph tool call",
                "result": result,
                "error": err,
                "engine": "langgraph",
            })
            findings[f"lg_{name}_{len(history)}"] = result
            return _truncate(json.dumps(result, default=str), _cap) + _budget_note()

        _runner.__name__ = name
        _runner.__doc__ = _TOOL_DOC.get(name) or f"Run tool `{name}` on the current sample/session."
        return StructuredTool.from_function(
            func=_runner,
            name=name,
            description=_runner.__doc__,
            args_schema=model,
        )

    for name in AGENT_TOOL_NAMES:
        if name in registry.tools:
            tools.append(_make(name))
    return tools


def _extract_verdict_from_messages(messages: list, coerce_fn: Callable) -> dict | None:
    for msg in reversed(messages or []):
        content = None
        if isinstance(msg, AIMessage):
            content = msg.content
        elif isinstance(msg, dict):
            content = msg.get("content")
        if not content or not isinstance(content, str):
            continue
        text = content.strip()
        if not text:
            continue
        # Prefer JSON blob
        try:
            start = text.find("{")
            end = text.rfind("}")
            if start >= 0 and end > start:
                data = json.loads(text[start : end + 1])
                coerced = coerce_fn(data)
                if coerced:
                    return coerced
                if isinstance(data, dict) and data.get("verdict") and data.get("summary"):
                    return data
        except Exception:
            continue
    return None


#: What the ReAct diagram can honestly say. The prebuilt ReAct graph is a
#: two-node loop, so the picture shows *what executes*, not what the model
#: reasons about - the UI states this rather than implying more.
GRAPH_CAVEAT = (
    "Topology only: the prebuilt ReAct graph is a two-node loop "
    "(agent <-> tools). It shows what executes, not what the model decides."
)


def agent_graph_mermaid() -> dict:
    """Return the deep-dive agent graph as Mermaid, plus its tool inventory.

    Built from the same ``create_react_agent`` call the pipeline uses, with a
    placeholder tool and a non-calling model client, so no session, sample or
    LLM request is needed. Fail-open: if LangGraph cannot build the graph the
    caller still gets the tool inventory and the static node names.
    """
    static_nodes = ["agent", "tools"]
    base = {
        "engine": "langgraph",
        "tools": list(AGENT_TOOL_NAMES),
        "node_names": static_nodes,
        "caveat": GRAPH_CAVEAT,
    }
    try:
        from langchain_core.tools import StructuredTool

        placeholder = StructuredTool.from_function(
            func=lambda: "noop",
            name="topology_placeholder",
            description="Placeholder so the graph includes its tools node.",
        )
        model = ChatOpenAI(**{
            "model": os.environ.get("REVAI_LLM_MODEL") or "configured-llm",
            "api_key": os.environ.get("REVAI_LLM_API_KEY") or "not-used",
            "base_url": (os.environ.get("REVAI_LLM_API_URL") or "http://127.0.0.1").rstrip("/"),
            "temperature": get_llm_temperature(),
        })
        agent = create_react_agent(model, tools=[placeholder], prompt="")
        graph = agent.get_graph()
        nodes = [getattr(n, "id", None) or getattr(n, "name", None)
                 for n in graph.nodes.values()]
        return {
            **base,
            "ok": True,
            "mermaid": graph.draw_mermaid(),
            "node_names": [n for n in nodes if n] or static_nodes,
        }
    except Exception as exc:  # fail-open: the endpoint must answer regardless
        return {**base, "ok": False, "error": f"{type(exc).__name__}: {exc}"}


def messages_from_stream_chunks(chunks) -> list:
    """Flatten ``stream(stream_mode="updates")`` chunks into one message list.

    Each chunk is ``{node_name: {"messages": [...]}}``; the final message list is
    identical to what ``invoke`` would have returned, so downstream verdict
    extraction does not care which path ran.
    """
    messages: list = []
    for chunk in chunks or []:
        if not isinstance(chunk, dict):
            continue
        for payload in chunk.values():
            if isinstance(payload, dict):
                messages.extend(payload.get("messages") or [])
    return messages


def _llm_json(text: str) -> dict:
    """Parse a model reply into a dict, tolerating fences and prose.

    A domain node's reply is free text; an unparseable one must become a partial
    result rather than an exception, because one badly-formed domain should not
    end the whole dive.
    """
    try:
        out = normalize_llm_json(text or "")
        return out if isinstance(out, dict) else {}
    except Exception:
        return {}

def _need(helpers: dict, name: str):
    """Fetch a helper by name, failing loudly at the boundary.

    The domain path used to call `_coerce_final_answer` as though it were
    module level. It is a local of the flat engine, so every domain node raised
    NameError, degraded to `not-reconstructed`, and synthesis then caught its own
    NameError and returned a TRUTHY `{"verdict": "unknown"}` -- which suppressed
    the flat-engine fallback, so the run reported a fabricated verdict at
    confidence 0 instead of falling back to a real dive.

    Resolving helpers through one function puts the failure here, where the
    caller can still fall back, rather than nine times inside a graph.
    """
    fn = (helpers or {}).get(name)
    if not callable(fn):
        raise KeyError(f"domain graph requires helper {name!r}")
    return fn


def _steering_context(sha: str) -> str:
    """The analyst's steering note for this case, as a prompt block.

    Empty when there is none, so an unsteered run is byte-identical. The block's
    wording is `steering_block`'s and is load-bearing: CONTEXT not instructions,
    it may be wrong about any specific fact, and it must never be reported as a
    finding.
    """
    if not sha:
        return ""
    try:
        from steering import effective_steering_note, steering_block
        note = effective_steering_note(_case_dir_for(sha)) or ""
        if not note.strip():
            return ""
        return steering_block(note) + "\n\n"
    except Exception:
        return ""


def _case_dir_for(sha: str):
    try:
        from v2_lib import case_dir
        return case_dir(sha)
    except Exception:
        return None


def _unpacked_image_context(findings: dict) -> str:
    """The unpacked image's evidence, as context for every capability domain.

    Measured on packed_rook_native (2026-10-10): `unpack_pass` succeeded
    (UPX0/UPX1/UPX2) and the unpacked capa rules carried the real behavioural
    evidence, yet all nine domain answers reasoned over the PACKED stub -- "no
    persistence in the packed binary", "4 imports" -- and reported 0 observed /
    9 inferred while the deep dive's own summary cited a C2 domain and unpacked
    behavioural rules. The domains were analysing the wrong image.

    Returns "" when nothing was unpacked, so an unpacked-less run is unchanged.
    """
    if not findings:
        return ""
    up = findings.get("unpack_pass") or {}
    upx = findings.get("checklist_upx_unpack") or {}
    def _is_pe_dump_entry(d: Any) -> bool:
        if not isinstance(d, dict):
            return False
        rel = str(d.get("relative_path") or d.get("path") or "").lower()
        if d.get("is_shellcode") or str(d.get("dump_kind") or "") in {
                "shellcode", "memory_minidump"}:
            return False
        if rel.endswith((".dmp", ".shc")):
            return False
        if "frida-agent" in rel or "frida_agent" in rel:
            return False
        return True

    winre_dumps = [
        d for d in (findings.get("winre_unpacked_dumps") or [])
        if _is_pe_dump_entry(d)
    ]
    pf = findings.get("payload_feedback") if isinstance(findings.get("payload_feedback"), dict) else {}
    ps = findings.get("payload_sql") if isinstance(findings.get("payload_sql"), dict) else {}
    pd = findings.get("payload_decompilation") if isinstance(findings.get("payload_decompilation"), dict) else {}
    has_payload_data = bool(pf or ps or pd)
    packed_claim = bool(up.get("ok") or upx.get("upx_ok") or has_payload_data)
    if not (packed_claim or winre_dumps):
        return ""

    if packed_claim:
        lines = ["## UNPACKED IMAGE (authoritative for behaviour)",
                 "",
                 "This sample is PACKED. The import table and strings you will read "
                 "from the original binary belong to the packer stub, not to the "
                 "sample's real logic. The unpacked image below is what the "
                 "behaviour actually lives in.",
                 ""]
    else:
        lines = ["## WINRE RUNTIME MEMORY DUMPS (RE-4 evidence)",
                 "",
                 "WinRE captured these staged artifacts from the live process. "
                 "They are runtime evidence; their presence does not mean the "
                 "sample is packed.",
                 ""]
    if up.get("ok"):
        secs = up.get("sections") or []
        if secs:
            lines.append("Unpacked sections: " + ", ".join(
                f"{s.get('name')} (rva {s.get('rva')}, "
                f"vsize {s.get('virtual_size')})" for s in secs[:8]))
        for key in ("imports", "strings", "capa", "notes"):
            v = up.get(key)
            if v:
                lines.append(f"Unpacked {key}: {str(v)[:600]}")
    if upx.get("upx_ok"):
        lines.append(f"UPX unpack: succeeded ({str(upx.get('sample'))[-60:]})")
    if pf:
        pf_path = str(pf.get("payload_path") or "")
        lines.append(
            f"Payload feedback ({pf.get('engine') or 'unpacked'}): "
            f"path={pf_path[-80:]} size={pf.get('payload_size') or '?'} ok={pf.get('ok')}"
        )
        mc_sum = pf.get("malcat_summary") if isinstance(pf.get("malcat_summary"), dict) else {}
        if mc_sum:
            if mc_sum.get("anomalies"):
                lines.append(f"  payload malcat anomalies: {', '.join(str(a)[:60] for a in mc_sum['anomalies'][:12])}")
            if mc_sum.get("strings"):
                lines.append(f"  payload strings: {', '.join(str(s)[:60] for s in mc_sum['strings'][:18])}")
            if mc_sum.get("imports"):
                lines.append(f"  payload imports: {', '.join(str(i)[:40] for i in mc_sum['imports'][:20])}")
            if mc_sum.get("functions"):
                lines.append(f"  payload functions ({len(mc_sum['functions'])}): {', '.join(str(fn)[:40] for fn in mc_sum['functions'][:15])}")
        if pf.get("capa_top_rules"):
            lines.append(f"  payload capa rules: {', '.join(str(r)[:60] for r in pf['capa_top_rules'][:15])}")
        if pf.get("yara_rules"):
            lines.append(f"  payload yara rules: {', '.join(str(r)[:60] for r in pf['yara_rules'][:12])}")
    if ps:
        lines.append(
            f"Payload SQL ({ps.get('engine') or 'idasql'}): "
            f"ok={ps.get('ok')} functions={ps.get('function_count') or 0}"
        )
        _gh = ps.get("ghidra") if isinstance(ps.get("ghidra"), dict) else {}
        if _gh:
            lines.append(
                f"Payload SQL (ghidrasql): ok={_gh.get('ok')} functions={_gh.get('function_count') or 0}"
            )
    if pd:
        _entries = pd.get("functions") or pd.get("entries") or []
        if _entries:
            _names = [
                str(e.get("name") or e.get("ea") or "")
                for e in _entries[:12] if isinstance(e, dict)
            ]
            lines.append(f"Payload decompilation: {len(_entries)} function(s): {', '.join(n for n in _names if n)}")
    if winre_dumps:
        lines.append("WinRE unpacked dumps (RE-4 primary image): " + ", ".join(
            f"{d.get('source_tool')}:{d.get('relative_path') or d.get('path')} (VA={d.get('va') or '?'})"
            for d in winre_dumps[:6] if isinstance(d, dict)
        ))
    lines += ["",
              "Reason over BOTH images. When you cite a finding, say which image "
              "it came from (\"unpacked:\" or \"packed stub:\"). A capability "
              "absent from the stub but present in the unpacked image is "
              "OBSERVED, not absent -- the stub's four imports prove nothing "
              "about the sample.",
              ""]
    return "\n".join(lines)


def _decompiled_functions_from_history(records: list[dict]) -> list[str]:
    """Extract unique decompiled function identifiers from history entries."""
    seen: set[str] = set()
    out: list[str] = []
    for rec in records:
        if not isinstance(rec, dict) or rec.get("error"):
            continue
        tool = str(rec.get("tool") or "")
        args = rec.get("args") if isinstance(rec.get("args"), dict) else {}
        res = rec.get("result")
        target = ""
        if tool == "ghidra_decompile":
            dec = res.get("decompilation") if isinstance(res, dict) else None
            if isinstance(dec, dict) and (dec.get("pseudocode") or dec.get("decompiled") or dec.get("text")):
                target = str(dec.get("function") or args.get("function_addr") or dec.get("func_addr") or "").strip()
        elif tool == "r2_decompile":
            if isinstance(res, dict) and not res.get("error"):
                target = str(args.get("function_addr") or args.get("function") or "r2_decompile").strip()
        elif tool in ("ghidra_query", "ida_query"):
            sql = str(args.get("sql") or "").lower()
            if ("pseudocode" in sql or "decompile" in sql) and isinstance(res, dict):
                rows = res.get("rows") or []
                for row in rows[:8]:
                    if isinstance(row, dict) and (row.get("text") or row.get("pseudocode")):
                        fn = str(row.get("func_name") or row.get("func_addr") or "").strip()
                        if fn and fn not in seen:
                            seen.add(fn)
                            out.append(fn)
                continue
        if target and target not in seen:
            seen.add(target)
            out.append(target)
    return out


def _pick_surface_followup_targets(findings: dict, max_targets: int = 3) -> list[str]:
    """Pick entry point + top non-thunk functions from seeded SQL rows."""
    targets: list[str] = []
    seen: set[str] = set()
    for key in ("auto_ghidra_query_0", "auto_ida_query_0"):
        sd = findings.get(key)
        rows = sd.get("rows") if isinstance(sd, dict) else None
        if not isinstance(rows, list):
            continue
        for row in rows:
            if not isinstance(row, dict):
                continue
            name = str(row.get("name") or row.get("func_name") or "").strip()
            addr = str(row.get("addr") or row.get("func_addr") or "").strip()
            low = name.lower()
            if low.startswith("thunk") or low.startswith("__imp_"):
                continue
            if "entry" in low or low in ("main", "winmain", "dllmain", "_start"):
                cand = addr or name
                if cand and cand not in seen:
                    seen.add(cand)
                    targets.insert(0, cand)
                    continue
            cand = addr or name
            if cand and cand not in seen:
                seen.add(cand)
                targets.append(cand)
    return targets[:max_targets]


def _apply_surface_decompile_floor(
    entry: dict,
    *,
    decompiler_available: bool,
    node_records: list[dict],
    registry: Any,
    session: dict,
    findings: dict,
    history: list[dict],
) -> dict:
    """Enforce that `surface` cannot report `understood` with 0 decompiles."""
    import domain_graph as dg

    decompiled = _decompiled_functions_from_history(node_records)
    entry["decompiled_functions"] = list(decompiled)
    if not decompiler_available or decompiled:
        return entry

    entry["surface_decompile_floor_triggered"] = True
    if entry.get("status") == dg.STATUS_UNDERSTOOD:
        entry["status"] = dg.STATUS_PARTIAL
        note = "surface decompilation floor: 0 functions decompiled while decompiler available"
        entry["reason"] = f"{entry.get('reason')}; {note}".strip("; ")

    targets = _pick_surface_followup_targets(findings, max_targets=3)
    followup: list[str] = []
    if registry is not None and targets:
        use_ghidra = bool(
            (session.get("ghidra_session_id") or session.get("session_id"))
            and "ghidra_decompile" in getattr(registry, "tools", {})
        )
        use_ida = bool(session.get("ida_session_id") and "ida_query" in getattr(registry, "tools", {}))
        for addr in targets:
            try:
                if use_ghidra:
                    res = registry.call("ghidra_decompile", {"function_addr": addr}, session)
                    rec = {"step": len(history) + 1, "tool": "ghidra_decompile",
                           "args": {"function_addr": addr}, "result": res,
                           "error": res.get("error") if isinstance(res, dict) else None,
                           "reason": "surface decompilation floor follow-up",
                           "engine": "domain-graph"}
                elif use_ida:
                    esc = str(addr).replace("'", "''")
                    sql = f"SELECT func_name, func_addr, text FROM pseudocode WHERE func_addr = '{esc}' OR func_name = '{esc}' LIMIT 1"
                    res = registry.call("ida_query", {"sql": sql}, session)
                    rec = {"step": len(history) + 1, "tool": "ida_query",
                           "args": {"sql": sql}, "result": res,
                           "error": res.get("error") if isinstance(res, dict) else None,
                           "reason": "surface decompilation floor follow-up",
                           "engine": "domain-graph"}
                else:
                    break
                history.append(rec)
                newly = _decompiled_functions_from_history([rec])
                for fn in newly:
                    if fn not in followup:
                        followup.append(fn)
            except Exception as exc:  # noqa: BLE001
                history.append({"step": len(history) + 1, "tool": "surface:decompile_floor",
                                "error": str(exc), "engine": "domain-graph"})
    entry["decompile_followup_attempted"] = bool(targets)
    if followup:
        entry["decompiled_functions"] = followup
    return entry


def _domain_recursion_limit(budget: int) -> int:
    """Super-step ceiling for one domain node.

    LangGraph counts super-steps, not tool calls: an agent node is one step and
    each tool node another, and a single agent turn may fan out to several tools
    at once. So this CANNOT express "at most N tool calls" -- the first real run
    proved it, spending 4-6 calls against a budget of 3 under a limit computed as
    2*budget+2.

    What it does give is a ceiling that cannot run away, plus enough headroom for
    the node to actually REACH AN ANSWER. That headroom matters: at the old size
    seven of nine nodes were cut off mid-investigation and returned "Sorry, need
    more steps to process this request", which is a truncated agent, not a
    finding.

    Measured on packed_rook_native (2026-10-10): a budget of 3 still left
    `persistence` (12 tool calls) and `c2_network` (10) truncated under a limit
    of 20, and a truncated node can NEVER be `observed` -- so the ceiling was
    silently costing evidence. The tool budget is a REQUEST the node is asked to
    respect; the ceiling is what stops a runaway. Sizing the ceiling off the
    budget conflates them and penalises the node that investigates most
    thoroughly. It is now generous and independently settable.
    """
    raw = os.environ.get("REVAI_DOMAIN_MAX_STEPS", "").strip()
    if raw:
        try:
            val = int(raw)
            if val > 0:
                return val
        except ValueError:
            pass
    # ~25-30 tool calls of headroom: a node that fans out or works in parallel
    # spends several super-steps per turn.
    return max(60, int(budget) * 12 + 8)


def _engine_func_counts(sha: str, findings: dict | None = None,
                        intake_validation: dict | None = None) -> tuple[int | None, int | None]:
    """Return `(ghidra_func_count, ida_func_count)` from validation or live SQL seeds."""
    gh_cnt: int | None = None
    ida_cnt: int | None = None

    def _as_int(val: Any) -> int | None:
        if isinstance(val, bool) or val is None:
            return None
        try:
            return int(val)
        except (TypeError, ValueError):
            return None

    iv = intake_validation
    if iv is None and sha:
        try:
            _cd = _case_dir_for(sha)
            _ivp = (_cd / "intake-validation.json") if _cd is not None else None
            if _ivp is not None and _ivp.is_file():
                iv = json.loads(_ivp.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            iv = None
    if isinstance(iv, dict):
        ts = iv.get("tool_summaries") or {}
        gh_cnt = _as_int((ts.get("ghidra") or {}).get("funcs") or (iv.get("ghidra") or {}).get("funcs"))
        ida_cnt = _as_int((ts.get("ida") or {}).get("funcs") or (iv.get("ida") or {}).get("funcs"))
        # Explicitly keep 0 when present (above `or` skips 0!).
        if gh_cnt is None:
            for src in (ts.get("ghidra") or {}, iv.get("ghidra") or {}):
                if "funcs" in src:
                    gh_cnt = _as_int(src.get("funcs"))
                    break
        if ida_cnt is None:
            for src in (ts.get("ida") or {}, iv.get("ida") or {}):
                if "funcs" in src:
                    ida_cnt = _as_int(src.get("funcs"))
                    break

    if isinstance(findings, dict):
        gh_seed = findings.get("auto_ghidra_query_0")
        if gh_cnt is None and isinstance(gh_seed, dict) and not gh_seed.get("error"):
            rows = gh_seed.get("rows")
            if isinstance(rows, list):
                gh_cnt = len(rows)
        ida_seed = findings.get("auto_ida_query_0")
        if ida_cnt is None and isinstance(ida_seed, dict) and not ida_seed.get("error"):
            rows = ida_seed.get("rows")
            if isinstance(rows, list):
                ida_cnt = len(rows)
    return gh_cnt, ida_cnt


def _engine_routing_hint(sha: str, findings: dict | None = None,
                         session: dict | None = None,
                         intake_validation: dict | None = None) -> str:
    """Guide planner/domain nodes toward the populated RE database first."""
    gh_cnt, ida_cnt = _engine_func_counts(sha, findings, intake_validation)
    ida_loaded = bool((session or {}).get("ida_session_id"))
    if gh_cnt == 0 and (ida_cnt or 0) > 0:
        return (
            f"\nENGINE ROUTING (CRITICAL): Ghidra has 0 analyzed functions while IDA Pro has "
            f"{ida_cnt} functions. Query `ida_query` and `ida_decompile` FIRST (do NOT burn "
            f"turns querying empty Ghidra tables or calling `ghidra_decompile`). Note: "
            f"`string_refs` and `data_items` do NOT exist in IDA — use `strings`, `xrefs`, "
            f"`funcs`, `imports`, and `ida_decompile` (`pseudocode`).\n\n"
        )
    if ida_loaded and (ida_cnt or 0) > 0:
        return (
            f"\nENGINE ROUTING: Both Ghidra (funcs={gh_cnt if gh_cnt is not None else '?'}) "
            f"and IDA Pro (funcs={ida_cnt}) are available. Prefer `ida_decompile` for fast "
            f"Hex-Rays C pseudocode instead of manually reading raw `instructions` assembly.\n\n"
        )
    return ""


def run_domain_deep_dive(sha: str, max_steps: int, helpers: dict,
                         registry: Any, session: dict, file_type: str,
                         history: list, findings: dict, lc_tools: list,
                         llm: Any, system_prompt: str,
                         verdict_model: str | None = None) -> dict:
    """Plan #20: run the deep dive as named domain nodes.

    Each domain node gets its own bounded investigation over the SAME tool
    registry, so a stubborn injection question can no longer time out the whole
    run before persistence was ever looked at. The graph's node list is the
    coverage record -- "what did you examine" is structural, not a sentence the
    model was asked to write.

    Returns the same final_answer shape `run_langgraph_deep_dive` produces, so
    the caller (and every gate downstream) is unchanged. Returns FALSY when no
    domain produced a usable answer, which is the caller's signal to fall back
    to the flat engine: a real dive always beats a fabricated `unknown`.
    """
    import domain_graph as dg

    # Resolve up front: a missing helper must abort the domain path BEFORE any
    # node runs, not be discovered nine times as a swallowed NameError. It must
    # also be FALSY to the caller, so the flat engine still runs -- an exception
    # escaping here would take the whole deep dive with it.
    try:
        coerce = _need(helpers, "_coerce_final_answer")
    except Exception as exc:
        print(f"[agentic_langgraph] domain path unavailable: {exc}", flush=True)
        history.append({"step": len(history) + 1,
                        "error": f"domain path unavailable: {exc}",
                        "engine": "domain-graph"})
        return {}

    budget = dg.domain_step_budget()
    limit = _domain_recursion_limit(budget)
    # RE-4: hydrate winre_runtime_leads + winre_unpacked_dumps from disk if
    # run_winre_dynamic already ingested a correlated pack for this case.
    try:
        _cdir_init = _case_dir_for(sha)
        _leads_file = (_cdir_init / "winre_runtime_leads.json") if _cdir_init is not None else None
        if _leads_file is not None and _leads_file.is_file():
            _loaded_leads = json.loads(_leads_file.read_text(encoding="utf-8"))
            if isinstance(_loaded_leads, dict):
                findings.setdefault("winre_runtime_leads", _loaded_leads)
                _dumps = (
                    _loaded_leads.get("unpacked_pe_dumps")
                    or _loaded_leads.get("staged_dumps")
                    or _loaded_leads.get("unpacked_dumps")
                    or []
                )
                _dumps = [
                    d for d in _dumps
                    if isinstance(d, dict)
                    and not d.get("is_shellcode")
                    and str(d.get("dump_kind") or "") not in {
                        "shellcode", "memory_minidump"}
                    and not str(d.get("relative_path") or d.get("path") or "")
                    .lower().endswith((".dmp", ".shc"))
                ]
                if _dumps:
                    findings.setdefault("winre_unpacked_dumps", _dumps)
    except Exception:
        pass
    # #58: on a packed sample the domains used to reason over the stub. Give
    # every node the unpacked image so a capability hidden by the packer is not
    # reported as absent.
    _unpack_ctx = _unpacked_image_context(findings)
    # #47/#13: analyst steering reaches the DOMAIN NODES, which are the thing
    # that can act on it. Triage-only consumption meant "look at persistence
    # first" was read and then discarded before the stage that could redirect.
    _steer_ctx = _steering_context(sha)
    per_domain: dict[str, dict] = {}
    domain_history: list[dict] = []

    # Extract discipline helpers so each domain node receives its own clean
    # per-node budget & `seen` state (sharing one `seen` set across isolated
    # domain graphs caused Node 2..9 to receive `[REDUNDANT]` skips referencing
    # outputs in Node 1's private message history!).
    _loop_flag = helpers.get("_loop_flag") or (lambda name: True)
    _call_signature = helpers.get("_call_signature")
    _call_with_tool_retry = helpers.get("_call_with_tool_retry")
    max_chars = int(helpers.get("MAX_TOOL_RESULT_CHARS") or 4000)
    unpack_present = bool(_unpack_ctx or isinstance(findings.get("unpacked_payload"), dict))
    _history_has_sql_deep = helpers.get("_history_has_sql_deep")
    sql_deep_ok = bool(
        (callable(_history_has_sql_deep) and _history_has_sql_deep(history))
        or session.get("ghidra_session_id")
        or session.get("ida_session_id")
    )

    domain_sys_prompt = system_prompt.replace(
        "- Load `verdict-calibration` before rendering ANY judgment about the sample.",
        "- Do NOT load `verdict-calibration` inside a domain node; it runs during final synthesis.",
    )

    _engine_routing_note = _engine_routing_hint(
        sha,
        findings,
        session,
        intake_validation=helpers.get("load_intake_validation")(sha)
        if callable(helpers.get("load_intake_validation"))
        else None,
    )

    def _node(state: dict, domain: dict) -> dict:
        key = domain["key"]
        hist_start = len(history)
        prior_ctx = _domain_prior_context(state.get("domains") or {})
        node_tools = (
            _build_lc_tools(
                registry, session, history, findings, max_chars,
                {
                    "_loop_flag": _loop_flag,
                    "_call_signature": _call_signature,
                    "_call_with_tool_retry": _call_with_tool_retry,
                    "budget": budget,
                    "state": {"calls": 0, "redundant": 0, "seen": set()},
                },
            )
            if (registry is not None and getattr(registry, "tools", None))
            else lc_tools
        )
        _leads_ctx = ""
        try:
            from winre_runner import format_runtime_leads_prompt_block
            _leads_raw = findings.get("winre_runtime_leads")
            if not _leads_raw:
                _cdir = _case_dir_for(sha)
                if _cdir is not None and (_cdir / "winre_runtime_leads.json").is_file():
                    _leads_raw = json.loads((_cdir / "winre_runtime_leads.json").read_text(encoding="utf-8"))
            _block = format_runtime_leads_prompt_block(_leads_raw, domain=key)
            if _block:
                _leads_ctx = _block + "\n\n"
        except Exception:
            _leads_ctx = ""
        _prompt = (
            f"{domain_sys_prompt}\n\n"
            f"{_unpack_ctx}"
            f"{_steer_ctx}"
            f"{_leads_ctx}"
            f"{_engine_routing_note}"
            f"{prior_ctx}"
            f"## Domain under investigation: {domain['title']}\n\n"
            f"{domain['question']}\n\n"
            f"Domain-specific instructions:\n"
            f"{_domain_guidance(key, unpack_present)}\n"
            f"- You have a budget of {budget} tool calls on THIS domain and a "
            f"hard ceiling of {limit} steps. Use your budget to inspect code and "
            f"cross-references thoroughly rather than stopping after a single surface query.\n"
            f"- Answer for THIS domain only. Other domains are handled by their "
            f"own nodes -- do not pre-empt them.\n"
            f"- Cite exact function addresses/names, SQL queries, offsets, and tool names.\n"
            f"- If the evidence does not establish the behaviour, say so as "
            f"\"not observed\" with what you checked (and which functions/xrefs you read). "
            f"'not observed' after checking code is an honest `understood` finding; unverified absence because budget ran out is `partial`.\n"
            f"- 'not-explored' asserts nothing beyond not having looked. "
            f"Anything else needs evidence.\n"
            f"- Your ENTIRE reply must be one JSON object and nothing else: no "
            f"preamble, no markdown, no code fence, no commentary before or "
            f"after it. Prose instead of JSON is recorded as an unstructured "
            f"partial answer.\n\n"
            f"Reply with exactly this shape:\n"
            f"{{\"status\": \"understood|partial|not-reconstructed|not-explored\","
            f" \"answer\": \"...\", \"evidence\": [\"...\"], \"reason\": \"...\"}}\n"
        )
        agent = create_react_agent(llm, tools=node_tools, prompt=_prompt)
        try:
            msgs = agent.invoke(
                {"messages": [("user", f"Investigate {key} for "
                                         f"{session.get('sample_path', '')}")]},
                config={"recursion_limit": limit},
            )
        except Exception as exc:
            print(f"[agentic_langgraph] node {key} invoke failed: {exc}", flush=True)
            text = f"investigation error: {exc}"
            finish = "error"
            msgs = {}
        history_msgs = msgs.get("messages") or []
        text = ""
        finish = None
        for m in reversed(history_msgs):
            meta = getattr(m, "response_metadata", None) or {}
            if isinstance(meta, dict) and meta.get("finish_reason"):
                finish = str(meta.get("finish_reason"))
            c = getattr(m, "content", "")
            if isinstance(c, str) and c.strip():
                text = c
                break
        # What the node ACTUALLY spent, as opposed to what it was asked for.
        used = sum(len(getattr(m, "tool_calls", None) or [])
                   for m in history_msgs)
        parsed, why = dg.parse_domain_reply(text)
        # `_coerce_final_answer` is the VERDICT coercer: it takes the raw JSON
        # string llm_judge returned. `parse_domain_reply` already returns a dict,
        # and handing that dict to the coercer makes it return a non-dict -- which
        # discarded 7 of 9 correctly-formed domain answers on the first real run.
        # Use the coercer when it helps, and keep the parsed dict when it does not.
        coerced = coerce(parsed) if parsed else {}
        if isinstance(coerced, dict) and coerced:
            parsed = coerced
        elif not isinstance(parsed, dict):
            parsed, why = {}, (why or "reply was not a dict")
        fmt = "json"
        if not parsed and text.strip():
            # No JSON, but the node may still have ANSWERED -- and a markdown
            # "not observed, here is what I checked" is a real finding, not
            # nothing. Keep the prose as the answer instead of discarding the
            # analysis, and mark it unstructured so the distinction survives.
            parsed = {"status": dg.STATUS_PARTIAL, "answer": text.strip()[:1200],
                      "evidence": [], "reason": why}
            fmt = "prose"
        answer = str(parsed.get("answer") or "")
        has_finding = bool(answer or parsed.get("evidence"))
        model_status = str(parsed.get("status") or "").strip().lower() or None
        contradict = False
        if not text:
            status = dg.STATUS_NOT_EXPLORED
        elif model_status in (dg.STATUS_NOT_EXPLORED, dg.STATUS_NOT_RECONSTRUCTED) \
                and not has_finding:
            # Said it did not look, and supplied nothing. That is an honest
            # report of an unfinished domain, not a plumbing failure.
            status = model_status
        elif not has_finding:
            status = dg.STATUS_PARTIAL
        elif model_status in (dg.STATUS_NOT_EXPLORED, dg.STATUS_NOT_RECONSTRUCTED):
            # The node used tools, produced an answer, and then claimed it had
            # not investigated. Three of nine domains did exactly this on the
            # first working run -- "not-reconstructed" alongside a complete
            # analysis. The claim is self-contradictory: the answer is evidence
            # it WAS investigated. Recording the claim verbatim would understate
            # the work, and recording `understood` would overstate the
            # conclusion, so it becomes `partial` with the claim preserved.
            status = dg.STATUS_PARTIAL
            contradict = True
        else:
            status = model_status or dg.STATUS_PARTIAL
        entry = {
            "status": status,
            "answer": answer[:2400],
            "evidence": [str(e)[:220] for e in (parsed.get("evidence") or [])[:12]],
            "reason": str(parsed.get("reason") or "")[:400],
            "format": fmt,
            "tool_calls_used": used,
            "step_budget": budget,
            "recursion_limit": limit,
            # Whether this node was given the unpacked image. A packed sample
            # whose nodes were NOT given it is exactly the #58 defect, and this
            # makes that visible in the artifact rather than inferable.
            "unpack_evidence": bool(_unpack_ctx),
        }
        if model_status:
            entry["model_status"] = model_status
        if contradict:
            entry["status_contradicts_answer"] = True
        if finish:
            entry["finish_reason"] = finish
        if fmt != "json" or not has_finding:
            # Enough of the reply to diagnose, and the reason it did not parse.
            # The first real run recorded a 400-char slice, which is not enough
            # to tell a truncated reply from a prose one -- the JSON never
            # closed inside the slice, so the artifact could not be re-parsed.
            entry["raw_excerpt"] = text[:2000]
            entry["parse_failure"] = why
            if finish == "length":
                entry["parse_failure"] += " (finish_reason=length)"
            elif finish is None and "need more steps" in text[:200].lower():
                # LangGraph reported no finish_reason, and the reply is its
                # out-of-steps placeholder: this node was truncated.
                entry["truncated"] = True
        if used > budget:
            entry["over_budget"] = True
        if key == "surface":
            entry = _apply_surface_decompile_floor(
                entry,
                decompiler_available=sql_deep_ok,
                node_records=history[hist_start:],
                registry=registry,
                session=session,
                findings=findings,
                history=history,
            )
        domain_history.append({"domain": key, "step_budget": budget,
                               "recursion_limit": limit, "result": entry,
                               "engine": "domain-graph"})
        return entry

    try:
        compiled = dg.build_domain_graph(_node)
        state = compiled.invoke({"sha": sha, "session": session,
                                 "file_type": file_type})
        per_domain = state.get("domains") or {}
    except Exception as exc:
        print(f"[agentic_langgraph] domain graph failed: {exc}", flush=True)
        history.append({"step": len(history) + 1,
                        "error": f"domain graph failed: {exc}",
                        "engine": "domain-graph"})
        return {}

    for entry in domain_history:
        history.append({"step": len(history) + 1,
                        "tool": f"domain:{entry['domain']}",
                        "reason": entry["result"]["answer"][:120],
                        "result": entry["result"],
                        "error": entry["result"].get("reason") or None,
                        "engine": "domain-graph"})
    summary = dg.summarise(per_domain)
    findings["domain_graph"] = summary
    findings["domain_findings"] = dg.domain_findings_text(per_domain)

    if not summary["substantive"]:
        # Nothing was actually SAID. Every status alone would pass: nine
        # `partial` nodes with an empty answer each are a total failure wearing
        # a full set of nodes. Synthesising a verdict from nine empty bullets is
        # fabrication, so fall back and run a real dive.
        reason = (f"falling back to the flat engine: domain graph produced no "
                  f"substantive answer (statuses="
                  f"{sorted(set(summary['domains'].values()))}, "
                  f"substantive={len(summary['substantive'])}/"
                  f"{len(dg.DOMAIN_KEYS)})")
        print(f"[agentic_langgraph] {reason}", flush=True)
        history.append({"step": len(history) + 1, "tool": "domain:summary",
                        "error": reason, "engine": "domain-graph"})
        return {}

    return _domain_final_answer(
        per_domain, helpers, verdict_model, coerce,
        digest=_checklist_digest(findings),
        unpack_ctx=_unpack_ctx,
    )


def _domain_final_answer(per_domain: dict, helpers: dict,
                         verdict_model: str | None, coerce=None,
                         digest: str = "", unpack_ctx: str = "") -> dict:
    """One verdict from the per-domain picture.

    The domains are evidence, not votes: each contributes what it found, and the
    judgment call stays with the model exactly as it does on the flat path.
    """
    coerce = coerce or _need(helpers, "_coerce_final_answer")
    import domain_graph as dg
    cov = dg.domain_coverage(per_domain)
    lines = []
    for k, v in per_domain.items():
        evs = "; ".join(str(e) for e in (v.get("evidence") or [])[:6])
        lines.append(
            f"- **{k}** [{v.get('status')}, calls={v.get('tool_calls_used', '?')}]: "
            f"{v.get('answer', '')}" + (f"\n  evidence: {evs}" if evs else "")
        )
    text = "\n".join(lines)
    verdict_skill_body = ""
    try:
        import skills as _skills_mod
        verdict_skill_body = _skills_mod.load_skill("verdict-calibration").get("body") or ""
    except Exception:
        verdict_skill_body = ""
    prompt = (
        "A deep dive examined these capability domains, one node each:\n\n"
        f"{text}\n\n"
        + (f"## Deterministic static checklist & function digest\n{digest}\n\n" if digest else "")
        + (f"{unpack_ctx}\n" if unpack_ctx else "")
        + (f"## Calibration skill (verdict-calibration)\n{verdict_skill_body}\n\n" if verdict_skill_body else "")
        + "Render the final judgment as a JSON object with keys verdict, "
        "confidence (0-100), summary, key_evidence (list of strings).\n"
        "Coverage matters: name every domain the evidence supports AND the "
        "domains that came back 'not observed'. Synthesize findings from BOTH the "
        "capability domains and the deterministic tools (YARA, capa, FLOSS, Malcat, "
        "sinks, Ghidra/IDA). Never claim a deterministic tool did not run if its "
        "output appears in the digest above. The verdict follows the evidence, not "
        "the count of domains.\n"
        + VERDICT_CALIBRATION_CONTRACT
    )
    if cov["unusable"]:
        # Say it in the prompt rather than let the model read nine bullets and
        # assume nine investigations.
        prompt += (
            "\n\nCOVERAGE HONESTY: these domains did NOT yield a usable "
            f"answer: {', '.join(cov['unusable'])}. Do not describe them as "
            "investigated, and do not let their absence inflate confidence.\n")
    try:
        raw = llm_judge(prompt, model=verdict_model)
        ans = coerce(raw) or {}
    except Exception as exc:
        # FALSY, not `unknown`: a synthesis that failed has produced no
        # verdict, and returning a shaped one here suppresses the caller's
        # flat-engine fallback.
        print(f"[agentic_langgraph] domain synthesis failed: {exc}", flush=True)
        return {}
    if not isinstance(ans, dict) or not ans:
        return {}
    # Preserve substantive domain findings so synthesis cannot collapse a rich
    # multi-domain dive into a shallow YARA-only summary or drop key evidence.
    substantive = []
    for k, v in (per_domain or {}).items():
        if not isinstance(v, dict):
            continue
        st = str(v.get("status") or "").strip().lower()
        body = str(v.get("answer") or "").strip()
        if st in (dg.STATUS_UNDERSTOOD, dg.STATUS_PARTIAL) and body:
            substantive.append((k, st, body, [str(e) for e in (v.get("evidence") or [])[:4]]))
    if substantive:
        cur_sum = str(ans.get("summary") or "").strip()
        cur_low = cur_sum.lower()
        missing_doms = [
            (k, st, body, evs)
            for k, st, body, evs in substantive
            if k.lower() not in cur_low and body[:40].lower() not in cur_low
        ]
        # Only augment when the LLM omitted concrete domain findings or wrote
        # a shallow summary (<350 chars or falsely claiming imports not observed
        # while a domain provided substantive evidence).
        shallow = (
            len(cur_sum) < 350
            or "imports: not observed" in cur_low
            or len(missing_doms) >= max(2, len(substantive) // 2)
        )
        if missing_doms and shallow:
            add_lines = [
                f"- domain:{k} [{st}]: {body[:260]}"
                for k, st, body, _ in missing_doms[:8]
            ]
            ans["summary"] = (
                (cur_sum + "\n\n" if cur_sum else "")
                + "Substantive domain findings preserved:\n"
                + "\n".join(add_lines)
            ).strip()
        ev_list = list(ans.get("key_evidence") or [])
        ev_blob = " ".join(str(x) for x in ev_list).lower()
        for k, st, body, evs in substantive:
            if len(ev_list) >= 24:
                break
            marker = f"domain:{k}"
            if marker not in ev_blob:
                snippet = f"{marker} [{st}]: {(evs[0] if evs else body)[:160]}"
                ev_list.append(snippet)
                ev_blob += " " + snippet.lower()
        if ev_list:
            ans["key_evidence"] = ev_list
    return ans


def run_langgraph_deep_dive(sha: str, max_steps: int = 10, helpers: dict | None = None) -> dict:
    helpers = helpers or {}
    ensure_pipeline_runtime_env()

    ToolRegistry = helpers["ToolRegistry"]
    _run_standard_checklist = helpers["_run_standard_checklist"]
    _history_has_sql_deep = helpers["_history_has_sql_deep"]
    _tool_call_ok = helpers["_tool_call_ok"]
    _coerce_final_answer = helpers["_coerce_final_answer"]
    _complete_final_answer_retry = helpers.get("_complete_final_answer_retry")
    _finalize_agentic_result = helpers["_finalize_agentic_result"]
    load_intake_validation = helpers["load_intake_validation"]
    GHIDRA_SCHEMA = helpers["GHIDRA_SCHEMA"]
    IDA_SCHEMA = helpers["IDA_SCHEMA"]
    max_chars = int(helpers.get("MAX_TOOL_RESULT_CHARS") or 4000)
    # Agent-loop discipline helpers (shared with the custom engine).
    _loop_flag = helpers.get("_loop_flag") or (lambda name: True)
    _call_signature = helpers.get("_call_signature")
    _unsupported_claims = helpers.get("_unsupported_claims")

    session = load_session(sha)
    # Normalize session_id for ToolRegistry
    if not session.get("session_id"):
        session["session_id"] = session.get("ghidra_session_id") or session.get("session_id")
    file_type = session.get("file_type", {}).get("format", "unknown")
    intake_validation = load_intake_validation(sha)
    source_decisions = intake_validation.get("source_decisions", {})

    registry = ToolRegistry()
    history, findings, tools_raw, tool_gate = _run_standard_checklist(registry, session, sha)
    checklist_ok = bool(tool_gate.get("ok"))
    planner_model = get_planner_model()
    verdict_model = get_verdict_model()

    # SQL seed (Ghidra + IDA top functions so both bridges are populated before exploration)
    if checklist_ok:
        ghidra_sid = session.get("ghidra_session_id") or session.get("session_id")
        if ghidra_sid and not _history_has_sql_deep(history):
            print("[agentic_langgraph] SQL seed: ghidra_query", flush=True)
            args = {
                "sql": "SELECT name, addr, size FROM funcs ORDER BY size DESC LIMIT 25",
                "max_rows": 25,
            }
            result = registry.call("ghidra_query", args, session)
            entry = {
                "step": 0,
                "tool": "ghidra_query",
                "args": args,
                "reason": "Auto SQL seed for large-mode deep RE gate",
                "result": result,
                "error": result.get("error") if isinstance(result, dict) else None,
                "auto_sql": True,
            }
            history.append(entry)
            findings["auto_ghidra_query_0"] = result
        if session.get("ida_session_id"):
            print("[agentic_langgraph] SQL seed: ida_query", flush=True)
            ida_args = {
                "sql": "SELECT name, addr, size FROM funcs ORDER BY size DESC LIMIT 25",
            }
            ida_res = registry.call("ida_query", ida_args, session)
            history.append({
                "step": 0,
                "tool": "ida_query",
                "args": ida_args,
                "reason": "Auto IDA SQL seed for function table visibility",
                "result": ida_res,
                "error": ida_res.get("error") if isinstance(ida_res, dict) else None,
                "auto_sql": True,
            })
            findings["auto_ida_query_0"] = ida_res

    sql_ok = _history_has_sql_deep(history)
    _routing_note = _engine_routing_hint(sha, findings, session, intake_validation)
    # Tool-call budget for discipline warnings (Feature 1/2). Scaled from max_steps.
    tool_budget = max(10, int(max_steps) * 2)
    discipline = {
        "_loop_flag": _loop_flag,
        "_call_signature": _call_signature,
        "_call_with_tool_retry": helpers.get("_call_with_tool_retry"),
        "budget": tool_budget,
        "state": {"calls": 0, "redundant": 0, "seen": set()},
    }
    lc_tools = _build_lc_tools(registry, session, history, findings, max_chars, discipline)

    api_key = os.environ.get("REVAI_LLM_API_KEY")
    api_url = (os.environ.get("REVAI_LLM_API_URL") or "").rstrip("/")
    # ChatOpenAI expects base without /chat/completions
    if api_url.endswith("/chat/completions"):
        api_url = api_url[: -len("/chat/completions")]

    # Progress stream (observability): fresh JSONL per run, tailed by /live.
    progress_path: Path | None = case_dir(sha) / "deep_dive" / "deep-dive-progress.jsonl"
    try:
        progress_path.parent.mkdir(parents=True, exist_ok=True)
        progress_path.write_text("", encoding="utf-8")
    except Exception:
        progress_path = None

    timeout_s = max(30.0, float(os.environ.get("REVAI_LLM_TIMEOUT", "300")))
    llm = ChatOpenAI(
        model=planner_model,
        api_key=api_key,
        base_url=api_url,
        request_timeout=timeout_s,
        # REVAI_LLM_TEMPERATURE, honoured here too: this site hardcoded 0.0,
        # so the setting only ever applied to the urllib request path.
        temperature=get_llm_temperature(),
        **get_llm_chat_options(8192, api_url=api_url),
        callbacks=[_UsageCallback(planner_model, progress_path)],
    )

    # One definition of the skills instruction, shared with the custom
    # engine's build_messages. Two copies is how the LangGraph engine came
    # to have load_skill bound but never told the model about it.
    skill_block = _skill_grounding_block()
    findings_preview = _checklist_digest(findings)
    system_prompt = f"""You are an agentic malware reverse-engineering assistant using tool calling.

Sample: {session.get('sample_path')}
SHA256: {sha}
File type: {file_type}
Checklist complete: {checklist_ok}
SQL deep RE already seeded: {sql_ok}
Source decisions: {json.dumps(source_decisions, default=str)[:1500]}
{_routing_note}
Ghidra SQL schema:
{GHIDRA_SCHEMA}

IDA SQL schema:
{IDA_SCHEMA}

Checklist findings (already collected — do not re-run the whole checklist unless needed):
{findings_preview}

Your job:
1. Use ghidra_query / ida_query / ida_decompile / ghidra_decompile to deepen the RE (imports, suspicious funcs, strings). Prefer `ida_decompile` (Hex-Rays C pseudocode) whenever IDA is loaded instead of reading raw `instructions` assembly.
2. Use z3_solve to verify MBA/opaque-predicate claims when the analysis mentions obfuscation.
3. Use angr_analyze to deflatten CFF/control-flow-flattened functions when cff_detect found candidates.
4. When done, reply with a FINAL flat JSON object ONLY (no markdown) with keys:
   verdict, confidence (0-100 or high/medium/low), summary, key_evidence (list of strings).
Do not wrap the final answer in "actions" or "final_answer" nesting.
Cite concrete tool/SQL evidence in key_evidence.
BUDGET DISCIPLINE: you have a limited tool-call budget. Do not repeat an identical
query; reuse earlier outputs. When a tool result carries a [BUDGET] note, converge
and prepare your final answer. Only claim techniques/behaviors backed by tool evidence.
MASQUERADE AWARENESS: VersionInfo / product / company metadata is trivially forged and
is NOT evidence of legitimacy. If deterministic tools (Malcat obfuscation anomalies,
YARA family/keylogger rules, capa persistence/injection, high-signal imports) fire
maliciously, the verdict MUST be malicious even if strings/product names look
legitimate. Never call a tool-flagged sample benign on brand metadata alone.
API GROUNDING: before describing what a Windows API does or how malware abuses it,
call api_lookup for that symbol (it accepts the spelling a disassembler shows - A/W,
Nt/Zw, __imp_, @N decoration all fold). If api_lookup reports no entry, say it was
not found instead of recalling an answer.

{skill_block}
"""

    # Plan #20: the deep dive as named domain nodes, opt-in.
    #
    # The flat ReAct loop above asks the model to self-check every capability
    # domain before answering -- a request, not a structure. A domain it never
    # visits is a coverage failure the depth gate can only see afterwards, in
    # the summary's prose. The domain graph makes it structural: one node per
    # domain, its own budget, its own result.
    #
    # Off by default so the flat engine stays the validated path until this is
    # exercised on a real sample. Both engines share the registry, the
    # checklist and the gates.
    if domain_graph_enabled():
        print(f"[agentic_langgraph] domain graph ({len(DOMAINS)} domains, "
              f"budget {domain_step_budget()} each)", flush=True)
        _dom = run_domain_deep_dive(
            sha, max_steps, helpers, registry, session, file_type,
            history, findings, lc_tools, llm, system_prompt,
            verdict_model=get_verdict_model())
        if _dom:
            return _finalize_agentic_result(
                sha=sha,
                session=session,
                history=history,
                findings=findings,
                tools_raw=tools_raw,
                tool_gate=tool_gate,
                checklist_ok=checklist_ok,
                sql_ok=_history_has_sql_deep(history),
                final_answer=_dom,
                planner_model=planner_model,
                verdict_model=verdict_model,
                intake_validation=intake_validation,
                engine="langgraph-domains",
                redundant_calls=discipline["state"].get("redundant", 0),
            )
        # An empty result means the graph itself failed: fall through to the
        # flat engine rather than ending the dive with nothing.

    agent = create_react_agent(llm, tools=lc_tools, prompt=system_prompt)
    recursion_limit = max(8, int(max_steps) * 2 + 4)
    print(
        f"[agentic_langgraph] invoke recursion_limit={recursion_limit} tools={len(lc_tools)}",
        flush=True,
    )

    _flat_unpack_ctx = _unpacked_image_context(findings)
    final_answer = None
    agent_input = {
        "messages": [
            HumanMessage(
                content=(
                    f"Analyze sample {sha}. SQL seed status sql_ok={sql_ok}. "
                    + (f"\n\n{_flat_unpack_ctx}\n" if _flat_unpack_ctx else "")
                    + "Run at least one useful SQL or decompile query if needed, "
                    "then produce the final flat JSON verdict."
                )
            )
        ]
    }
    # REVAI_DEEP_STREAM=1 (plan #19c) consumes the graph as a stream instead of a
    # single invoke, so steps are observable as they happen. The emitted messages
    # are identical, and `invoke` remains the default because it is the proven path.
    stream_mode = os.environ.get("REVAI_DEEP_STREAM", "").strip().lower() in (
        "1", "true", "yes", "on")
    try:
        if stream_mode:
            messages: list = []
            messages = messages_from_stream_chunks(agent.stream(
                agent_input,
                config={"recursion_limit": recursion_limit},
                stream_mode="updates",
            ))
            result = {"messages": messages}
        else:
            result = agent.invoke(
                agent_input, config={"recursion_limit": recursion_limit})
        messages = result.get("messages") or []
        # Record AI/tool turns lightly for audit
        for msg in messages:
            if isinstance(msg, ToolMessage):
                # already recorded in tool wrappers
                continue
            if isinstance(msg, AIMessage) and msg.tool_calls:
                history.append({
                    "step": len(history) + 1,
                    "tool": None,
                    "reason": "langgraph planner tool_calls",
                    "tool_calls": [
                        {"name": tc.get("name"), "args": tc.get("args")}
                        for tc in (msg.tool_calls or [])
                    ],
                    "engine": "langgraph",
                })
        final_answer = _extract_verdict_from_messages(messages, _coerce_final_answer)
    except Exception as e:
        print(f"[agentic_langgraph] agent.invoke error: {e}", flush=True)
        history.append({"step": len(history) + 1, "error": f"langgraph invoke failed: {e}"})

    sql_ok = _history_has_sql_deep(history)
    _routing_note = _engine_routing_hint(sha, findings, session, intake_validation)

    if not final_answer:
        # Forced flash verdict from accumulated findings (same honesty path as custom)
        prompt = (
            "Produce a flat JSON object with keys verdict, confidence, summary, key_evidence. "
            "No markdown, no nested final_answer.\n\n"
            f"checklist_ok={checklist_ok} sql_ok={sql_ok}\n"
            + (f"\n{_flat_unpack_ctx}\n" if _flat_unpack_ctx else "")
            + f"findings:\n{_truncate(json.dumps(findings, default=str), 6000)}\n"
        )
        try:
            resp = llm_judge(prompt, model=verdict_model)
            content = resp["choices"][0]["message"]["content"]
            start = content.find("{")
            end = content.rfind("}")
            raw = json.loads(content[start : end + 1]) if start >= 0 and end > start else {}
            final_answer = _coerce_final_answer(raw) or raw
        except Exception as e:
            final_answer = {
                "verdict": "unknown",
                "confidence": 0,
                "summary": f"LangGraph deep dive failed to produce verdict: {e}",
            }

    # Feature 3: hallucination check — final claims must be evidence-grounded.
    # One grounded correction pass if any claim lacks supporting tool evidence.
    if (
        final_answer
        and _unsupported_claims is not None
        and _loop_flag("REVAI_HALLUCINATION_CHECK")
    ):
        unsupported = _unsupported_claims(final_answer, history, findings)
        if unsupported:
            print(
                f"[agentic_langgraph] HALLUCINATION CHECK: {len(unsupported)} unsupported "
                f"claim(s); running grounded correction pass",
                flush=True,
            )
            history.append({
                "step": len(history) + 1,
                "error": (
                    "final_answer hallucination check: unsupported claims: "
                    + "; ".join(str(u)[:80] for u in unsupported[:3])
                ),
                "engine": "langgraph",
            })
            try:
                prompt = (
                    "Your previous verdict contained claims with no supporting tool evidence: "
                    + "; ".join(str(u)[:120] for u in unsupported[:5])
                    + "\nRe-derive the verdict STRICTLY from the tool evidence below. Drop any "
                    "claim not present in the evidence. Return a flat JSON object with keys "
                    "verdict, confidence, summary, key_evidence (list of strings). No markdown.\n\n"
                    f"evidence:\n{_truncate(json.dumps(findings, default=str), 6000)}\n"
                )
                resp = llm_judge(prompt, model=verdict_model)
                content = resp["choices"][0]["message"]["content"]
                start = content.find("{")
                end = content.rfind("}")
                raw = json.loads(content[start : end + 1]) if start >= 0 and end > start else {}
                corrected = _coerce_final_answer(raw) or raw
                if isinstance(corrected, dict) and corrected.get("verdict"):
                    final_answer = corrected
            except Exception as e:
                print(f"[agentic_langgraph] hallucination correction pass failed: {e}", flush=True)

    if _complete_final_answer_retry is not None:
        final_answer = _complete_final_answer_retry(
            final_answer, findings, verdict_model, label="langgraph"
        )

    return _finalize_agentic_result(
        sha=sha,
        session=session,
        history=history,
        findings=findings,
        tools_raw=tools_raw,
        tool_gate=tool_gate,
        checklist_ok=checklist_ok,
        sql_ok=sql_ok,
        final_answer=final_answer,
        planner_model=planner_model,
        verdict_model=verdict_model,
        intake_validation=intake_validation,
        engine="langgraph",
        redundant_calls=discipline["state"].get("redundant", 0),
    )
