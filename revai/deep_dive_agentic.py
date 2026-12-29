#!/usr/bin/env python3
"""
deep_dive_agentic.py — Agentic LLM-driven deep dive for large mode.

Engines (REVAI_AGENTIC_ENGINE):
  langgraph — LangChain tools + LangGraph create_react_agent (default)
  custom    — JSON planner loop (stopgap / fallback)

Flow for both engines:
  TOOL_MANIFEST checklist → SQL seed → agent loop → honesty gates → artifacts

Planner = configured via REVAI_LLM_PLANNER_MODEL; final verdict / judgment = REVAI_LLM_VERDICT_MODEL.
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, "/opt/scripts")
from ghidra_sql_client import get_ghidra_sql_client  # noqa: E402
from v2_lib import (  # noqa: E402
    LOGS_DIR,
    case_dir,
    calibrate_verdict,
    calibration_evidence_text,
    capa_analyze,
    pe_import_signals,
    dotnet_analyze,
    ensure_pipeline_runtime_env,
    evaluate_deep_coverage,
    evaluate_tool_checklist,
    floss_extract,
    frida_static_probe,
    ghidra_decompile,
    get_planner_model,
    get_llm_api_url,
    get_verdict_model,
    ida_query_remote,
    is_transient_failure,
    _is_agnes_api,
    llm_judge,
    load_session,
    malcat_analyze,
    olevba_analyze,
    peepdf_analyze,
    package_stage_evidence,
    require_execution_context,
    r2_decompile,
    run_profile,
    scdbg_emulate,
    shellcode_extract,
    stamp_case_artifact,
    speakeasy_emulate,
    tool_applies_to_format,
    tool_result_ok,
    revai_tools_sec,
    revai_tools_sinks,
    revai_tools_audit,
    upx_unpack,
    run_post_upx_second_pass,
    xor_string_search,
    yara_scan,
    _decompile_budget,
)
from packer_intake import run_packer_scan  # noqa: E402
from report_quality import VERDICT_CALIBRATION_CONTRACT  # noqa: E402
import api_lookup  # noqa: E402
import binary_diff  # noqa: E402
import skills  # noqa: E402
import importlib.util  # noqa: E402


def _deobfuscation_dir_candidates() -> list[Path]:
    """Candidate directories for the deobfuscation extension (one helper).

    Repo layout keeps it at `extensions/deobfuscation`; the VM flat install
    puts it at `/opt/revai/deobfuscation` (not `/opt/extensions/...`).
    """
    candidates: list[Path] = []
    env_dir = os.environ.get("REVAI_DEOBFUSCATION_DIR", "").strip()
    if env_dir:
        candidates.append(Path(env_dir))
    candidates.extend([
        Path("/opt/revai/deobfuscation"),
        Path(__file__).resolve().parent.parent / "extensions" / "deobfuscation",
        Path(__file__).resolve().parent / "extensions" / "deobfuscation",
        Path("/opt/scripts/extensions/deobfuscation"),
        Path.home() / "RevAI" / "extensions" / "deobfuscation",
    ])
    out: list[Path] = []
    seen: set[str] = set()
    for c in candidates:
        key = str(c)
        if key not in seen:
            seen.add(key)
            out.append(c)
    return out


def _load_deobfuscation_module():
    """Return (module, None) or (None, error naming every candidate path)."""
    env_dir = os.environ.get("REVAI_DEOBFUSCATION_DIR", "").strip()
    ordered: list[Path] = []
    if env_dir:
        ordered.append(Path(env_dir))
    ordered.extend(_deobfuscation_dir_candidates())
    seen: set[str] = set()
    candidates: list[Path] = []
    for cand in ordered:
        key = str(cand)
        if key not in seen:
            seen.add(key)
            candidates.append(cand)
    if not env_dir:
        try:
            from extensions.deobfuscation import invoke_z3_or_angr as iza  # type: ignore
            return iza, None
        except Exception:
            pass
    for cand in candidates:
        mod_path = cand / "invoke_z3_or_angr.py"
        if mod_path.is_file():
            try:
                mod_name = "revai_invoke_z3_or_angr"
                spec = importlib.util.spec_from_file_location(mod_name, mod_path)
                if spec is None or spec.loader is None:
                    continue
                mod = importlib.util.module_from_spec(spec)
                # Python 3.12+ @dataclass looks up sys.modules[cls.__module__]
                # during exec_module; registering before exec avoids
                # AttributeError: 'NoneType' object has no attribute '__dict__'.
                sys.modules[mod_name] = mod
                try:
                    spec.loader.exec_module(mod)
                except Exception:
                    sys.modules.pop(mod_name, None)
                    raise
                return mod, None
            except Exception as exc:
                return None, (f"invoke_z3_or_angr import failed from {mod_path}: "
                              f"{type(exc).__name__}: {exc}")
    return None, ("invoke_z3_or_angr not found; candidates="
                  + ", ".join(str(c) for c in candidates))

#: Agentic deep-dive step budget.
#:
#: RC-90: this was 16, and a 16-step budget cannot do real reverse engineering
#: on a packed sample -- the checklist alone (10 required tools) consumes most
#: of it, leaving nothing to unpack the payload and decompile it. Measured on
#: S2 `f18d3493ba43` (detonation #17): 29 tool calls, 14 non-bootstrap, and the
#: unpacked payload never analysed at all. The operator's directive is that the
#: RE must be done properly, so the budget is now generous by default.
#:
#: "Unlimited" is bounded by the stage wall clock rather than by an arbitrary
#: step count: REVAI_STAGE_TIMEOUT_DEEP_DIVE (default 14,400 s) is the hard
#: stop, and a step that hangs is stopped by its own tool timeout. 120 steps
#: at the measured ~15-30 s/step is well inside that, so the practical bound is
#: time, not steps -- which is the right bound for "as much as needed".
MAX_STEPS = int(os.environ.get("REVAI_DEEP_MAX_STEPS") or "120")
#: RC-90b: how many of the unpacked payload's functions to decompile.
#:
#: Malcat's deep profile caps this at 3, which recovered 3 of the payload's 30
#: enumerated functions on the run that exposed the gap. Decompiling the
#: payload is deterministic (it runs in `_decompile_payload`, not on model
#: request), so the cap is about cost, not coverage: each `fn_decompile` is one
#: MCP call and the payload's functions are already ranked by Malcat, so the
#: top N are the substantial ones. 30 covers everything Malcat enumerates.
PAYLOAD_DECOMPILE_TOP_N = int(
    os.environ.get("REVAI_PAYLOAD_DECOMPILE_TOP_N") or "30")
MAX_TOOL_RESULT_CHARS = 4000
MAX_CODE_TOOL_RESULT_CHARS = 12000
CODE_INSPECTION_TOOLS = frozenset({
    "ghidra_decompile",
    "ida_decompile",
    "r2_decompile",
    "ida_query",
    "ghidra_query",
    "malcat_analyze",
    "dotnet_analyze",
})

#: Bound the pre-dive WinRE evidence block while keeping room for the full
#: sample-attributed trace in ordinary runs. Any larger block is explicitly
#: marked as truncated by `_truncate`; its complete run-attested source remains
#: in the dynamic-pack artifact consumed by report quality review.
DYNAMIC_EVIDENCE_CHARS = 180000
MAX_FINDINGS_CHARS = 12000

# Agent tool name → TOOL_MANIFEST key (same checklist as standard deep_dive_v2).
CHECKLIST_PE = [
    ("yara_scan", "yara", {}),
    ("malcat_analyze", "malcat", {"profile": "deep"}),
    ("capa_analyze", "capa", {}),
    ("pe_import_signals", "pe_imports", {}),
    ("floss_extract", "floss", {}),
    ("dotnet_analyze", "dotnet", {}),
    ("r2_decompile", "r2_decomp", {}),
    ("upx_unpack", "upx", {}),
    ("xor_string_search", "xor", {}),
    ("speakeasy_emulate", "speakeasy", {}),
    ("frida_static_probe", "frida_probe", {}),
    ("shellcode_extract", "shellcode", {}),
    # revai-tools evidence (fail-open, never gates): mitigations, sinks, audit.
    ("revai_tools_sec", "revai_tools_sec", {}),
    ("revai_tools_sinks", "revai_tools_sinks", {}),
    ("revai_tools_audit", "revai_tools_audit", {}),
]
SQL_DEEP_TOOLS = {"ghidra_query", "ida_query", "ghidra_decompile", "ida_decompile"}


def _tool_call_ok(h: dict) -> bool:
    if not h.get("tool"):
        return False
    if h.get("error"):
        return False
    res = h.get("result")
    if isinstance(res, dict) and res.get("error"):
        return False
    return True


def _count_successful_tool_calls(hist: list, *, non_bootstrap_only: bool = False) -> int:
    n = 0
    for h in hist:
        if non_bootstrap_only and h.get("bootstrap"):
            continue
        if _tool_call_ok(h):
            n += 1
    return n


def _extract_json_object(text: str) -> dict:
    """Parse LLM JSON; tolerate markdown fences and leading prose."""
    if not text:
        raise ValueError("empty LLM content")
    s = text.strip()
    if s.startswith("```"):
        lines = s.splitlines()
        # drop first fence and optional trailing fence
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        s = "\n".join(lines).strip()
    try:
        data = json.loads(s)
        if isinstance(data, dict):
            return data
    except json.JSONDecodeError:
        pass
    start = s.find("{")
    end = s.rfind("}")
    if start >= 0 and end > start:
        data = json.loads(s[start : end + 1])
        if isinstance(data, dict):
            return data
    raise ValueError(f"no JSON object in LLM content: {s[:200]!r}")


def _extract_domain_sentences(text: str, domain: str) -> str:
    """Deterministically pull the sentences of `text` that address `domain`.

    Used by the depth-correction merge (2026-08-08): when the LLM's rewritten
    summary fixes some domains but drops others, we append only the sentences
    that cover the domains the original summary was missing — never replacing
    existing coverage.
    """
    import re as _re

    try:
        from v2_lib import _DEPTH_DOMAINS, _DEPTH_STRUCTURAL  # type: ignore
    except Exception:
        return ""
    sigs = (_DEPTH_DOMAINS.get(domain) or _DEPTH_STRUCTURAL.get(domain) or "").split(",")
    sigs = [s.strip() for s in sigs if s.strip()]
    if not sigs:
        return ""
    sents = _re.split(r"(?<=[.!?])\s+", text)
    kept = [
        s for s in sents
        if len(s.strip()) >= 15 and any(sig in s.lower() for sig in sigs)
    ]
    return " ".join(kept).strip()


def _final_answer_complete(ans: dict | None) -> bool:
    if not isinstance(ans, dict):
        return False
    verdict = (ans.get("verdict") or "").strip() if isinstance(ans.get("verdict"), str) else ans.get("verdict")
    summary = (ans.get("summary") or "").strip()
    return bool(verdict) and bool(summary)


def _complete_final_answer_retry(
    final_answer: dict | None,
    findings: dict | None,
    verdict_model: str,
    label: str = "agentic",
) -> dict | None:
    """One bounded retry when the agent's final answer is incomplete.

    The provider can degenerate on the verdict call at higher reasoning effort
    (hollow JSON at high/medium) so the surviving answer may lack verdict or
    summary — the stage then hard-fails as `final_answer_incomplete`
    (rehearsal 2026-09-22). Re-ask ONCE with a strict flat-JSON contract. For
    providers with an effort ladder, use its bounded lower setting; Agnes only
    documents a Thinking on/off switch, so preserve the configured mode.
    Keep the original answer when the retry does not improve it.
    """
    if _final_answer_complete(final_answer if isinstance(final_answer, dict) else {}):
        return final_answer
    prompt = (
        "Return ONLY a flat JSON object with keys: verdict (one of: malicious, "
        "suspicious, benign, unknown), confidence (0-100 integer), summary "
        "(string), key_evidence (list of strings). No markdown, no nested "
        "objects.\n\n"
        f"findings:\n{_truncate(json.dumps(findings or {}, default=str), 6000)}\n"
    )
    try:
        retry_reasoning = (
            None if _is_agnes_api(get_llm_api_url()) else "disabled"
        )
        resp = llm_judge(prompt, model=verdict_model,
                         reasoning=retry_reasoning)
        content = resp["choices"][0]["message"]["content"]
        start, end = content.find("{"), content.rfind("}")
        raw = json.loads(content[start : end + 1]) if start >= 0 and end > start else {}
        retried = _coerce_final_answer(raw) or raw
        if _final_answer_complete(retried if isinstance(retried, dict) else {}):
            print(
                f"[deep_dive_agentic] {label} completeness retry produced a complete answer",
                flush=True,
            )
            return retried
    except Exception as e:
        print(
            f"[deep_dive_agentic] {label} completeness retry failed: "
            f"{type(e).__name__}: {e}",
            flush=True,
        )
    return final_answer


def _coerce_final_answer(data: dict | None) -> dict | None:
    """Unwrap nested / planner-shaped LLM JSON into a flat final_answer dict.

    Stopgap for flash models that return:
      {"reasoning":..., "actions":..., "final_answer": {"verdict":...}}
    instead of a flat {verdict, summary, key_evidence}.
    """
    if not isinstance(data, dict):
        return None
    if _final_answer_complete(data):
        return {
            "verdict": data.get("verdict"),
            "confidence": data.get("confidence"),
            "summary": data.get("summary", ""),
            "key_evidence": data.get("key_evidence") or data.get("evidence") or [],
            "reasoning": data.get("reasoning", ""),
        }
    nested = data.get("final_answer")
    if isinstance(nested, dict) and _final_answer_complete(nested):
        out = {
            "verdict": nested.get("verdict"),
            "confidence": nested.get("confidence", data.get("confidence")),
            "summary": nested.get("summary", ""),
            "key_evidence": nested.get("key_evidence") or nested.get("evidence") or [],
            "reasoning": data.get("reasoning") or nested.get("reasoning", ""),
        }
        return out
    # actions list may contain type=final_answer
    for action in data.get("actions") or []:
        if not isinstance(action, dict):
            continue
        at = action.get("type") or action.get("action")
        if at == "final_answer" and _final_answer_complete(action):
            return {
                "verdict": action.get("verdict"),
                "confidence": action.get("confidence"),
                "summary": action.get("summary", ""),
                "key_evidence": action.get("key_evidence") or action.get("evidence") or [],
                "reasoning": data.get("reasoning", ""),
            }
        fa = action.get("final_answer")
        if isinstance(fa, dict) and _final_answer_complete(fa):
            return {
                "verdict": fa.get("verdict"),
                "confidence": fa.get("confidence"),
                "summary": fa.get("summary", ""),
                "key_evidence": fa.get("key_evidence") or fa.get("evidence") or [],
                "reasoning": data.get("reasoning", ""),
            }
    return None


def _normalize_actions(data: dict) -> list:
    """Normalize planner JSON into a list of action dicts with type tool_call|final_answer."""
    if not isinstance(data, dict):
        return []
    coerced = _coerce_final_answer(data)
    # Prefer explicit actions; if only a complete final answer, emit that.
    raw = data.get("actions")
    if not isinstance(raw, list):
        raw = []
    if not raw and coerced and _final_answer_complete(coerced):
        return [{"type": "final_answer", **coerced}]
    if not raw and _final_answer_complete(data):
        return [{"type": "final_answer", **data}]

    out = []
    for action in raw:
        if not isinstance(action, dict):
            continue
        at = action.get("type") or action.get("action")
        if at == "final_answer" or ("verdict" in action and "summary" in action and not action.get("tool")):
            fa = _coerce_final_answer(action) or action
            out.append({"type": "final_answer", **fa})
            continue
        # Bare tool dict: {tool, args|params} or nested tool_call
        tool_call = action.get("tool_call") if isinstance(action.get("tool_call"), dict) else action
        tool_name = tool_call.get("tool") or tool_call.get("name")
        tool_args = (
            tool_call.get("args")
            or tool_call.get("params")
            or tool_call.get("arguments")
            or {}
        )
        if not isinstance(tool_args, dict):
            tool_args = {}
        if tool_name:
            out.append({
                "type": "tool_call",
                "tool": tool_name,
                "args": tool_args,
                "reason": action.get("reason", ""),
            })
    return out

# SQL schema hints for the LLM
GHIDRA_SCHEMA = """Ghidra SQL tables (ghidrasql v0.0.7):
- funcs: addr, name, size, end_addr, flags, namespace, prototype, return_type, arg_count, calling_conv
- strings: addr, content, length, type, type_name, encoding
- imports: addr, name, module
- data_items: addr, name, data_type, size, value_repr, segment_name, is_string, is_initialized
- function_metrics: func_addr, func_name, size, instruction_count, block_count, edge_count, cyclomatic_complexity, call_in_count, call_out_count, string_ref_count, token_count
- call_edges: src_func_addr, src_func_name, call_site, dst_addr, dst_func_addr, dst_func_name, kind
- blocks / loops / switch_tables / cfg_edges: basic blocks, detected loops, jump tables, CFG edges
- xrefs: from_addr, to_addr, kind, is_code, is_data
- memory_blocks: start_addr, end_addr, name, class, perm, bitness, size, is_read, is_write, is_exec
- pseudocode: func_addr, func_name, text, is_stale, prototype, completed
- string_refs: string_addr, string_value, string_length, ref_addr, func_addr, func_name
- instructions: addr, mnemonic, operands, disasm, size, bytes, func_addr"""

IDA_SCHEMA = """IDA SQL tables (idasql v0.0.18.1):
- funcs: addr, name, prototype, size, end_addr, flags, arg_count, calling_conv
- strings: addr, content, length, type, type_name, width, encoding
- imports: addr, name, ordinal, module, module_idx
- segments: start_addr, end_addr, name, class, perm
- entries: ordinal, addr, name
- xrefs: from_addr, to_addr, from_func, type, is_code
- instructions: addr, itype, mnemonic, size, operand0, operand1, operand2
- pseudocode: func_addr, line_num, line, addr, comment, comment_placement (Hex-Rays C — prefer `ida_decompile`!)
- ctree / ctree_call_args / ctree_lvars: Hex-Rays AST, call arguments, local variables
- call_graph / cfg_edges / disasm_calls / disasm_loops / shortest_path: call & control-flow graphs
- byte_search / grep / types / struct_member_xrefs: pattern search & recovered types
- comments: addr, comment, rpt_comment
- bookmarks: slot, addr, description
- db_info: key, value"""

TOOL_DESCRIPTIONS = {
    "malcat_analyze": "Run Malcat static profile. Args: sample_path, profile='triage'|'deep', views=['anomalies','strings','imports','yara_hits','capa_summary','functions','constants','carved','virtual_files','structures','decompile','unpack_donut']",
    "ghidra_query": "Run a SQL query on the Ghidra database. Args: session_id, sql, max_rows",
    "ida_query": "Run a SQL query on the IDA database. Args: ida_session_id, sql",
    "ghidra_decompile": "Decompile a Ghidra function. Args: session_id, function_addr, line_offset, max_lines",
    "ida_decompile": "Fetch Hex-Rays C pseudocode from IDA's `pseudocode` table (~0.02s). Args: function_addr (hex/decimal addr or name), line_offset, max_lines. Prefer this over reading raw `instructions` assembly whenever IDA is loaded.",
    "capa_analyze": "Run Mandiant/capa-rs capability detection. Large samples may incomplete (honest); not replaced by pe_imports. Args may include target=<path> to run on an UNPACKED PAYLOAD instead of the wrapper",
    "pe_import_signals": "PE import high-signal API map via pefile. Separate from capa. Args may include target=<path> to run on an UNPACKED PAYLOAD instead of the wrapper",
    "yara_scan": "Run YARA signature scan. Args: sample_path Args may include target=<path> to run on an UNPACKED PAYLOAD instead of the wrapper",
    "floss_extract": "Run FLOSS string extraction. Args: sample_path Args may include target=<path> to run on an UNPACKED PAYLOAD instead of the wrapper",
    "dotnet_analyze": "Run .NET analysis. Args: sample_path",
    "speakeasy_emulate": "Run Speakeasy emulation. Args: sample_path",
    "shellcode_extract": "Extract shellcode sections from PE (high-entropy) and emulate with scdbg. Args: timeout (default 30). Use when docs/macros/decoded buffers or RWX sections suggest shellcode.",
    "frida_static_probe": "Run Frida STATIC probe: availability + PE import-derived hook candidates. No injection, no execution, no runtime events — it never runs the sample. Args: sample_path",
    "r2_decompile": "Run radare2 disassembly. Args: function_addrs, target (defaults to the analysed sample; set target to an UNPACKED PAYLOAD path to disassemble the payload instead of the wrapper)",
    "upx_unpack": "Run UPX packer detection. Args: sample_path",
    "xor_string_search": "Run xorsearch XOR string search. Args: sample_path Args may include target=<path> to run on an UNPACKED PAYLOAD instead of the wrapper",
    "olevba_analyze": "Run olevba Office VBA analysis. Args: sample_path",
    "peepdf_analyze": "Run peepdf PDF analysis. Args: sample_path",
    "api_lookup": "Offline Windows-API knowledge lookup (grounding). Args: api (symbol as a disassembler shows it, e.g. 'ZwOpenProcess' or '__imp_CreateFileW'), OR query (full-text search, e.g. 'process hollowing'). Returns reference text, curated malicious-use description, and malapi.io attack categories. Call this BEFORE describing any Windows API's behaviour or abuse potential.",
    "compare_files": "Structural comparison of two binaries (loader vs payload, packed vs unpacked): sizes, hashes, imphash equality, shared/unique section names with entropy deltas, shared/unique imports, and exact 64-byte chunk containment. Args: b (path to the second file; required). The first file defaults to the analyzed sample. Facts only - no family or authorship claim.",
    "revai_tools_sec": "Deterministic mitigations-with-consequence from the sample's own headers (ASLR/DEP/CFG/GS/SEH), each with an exploitation consequence note. Args: (none - uses session sample_path). Marker level only; never a verdict input.",
    "revai_tools_sinks": "Dangerous-API call sites (memcpy, recv, system, ...) located inside named functions via radare2. Args: (none - uses session sample_path). Honest 0-site results are recorded; fail-open.",
    "revai_tools_audit": "Sink sites with exploitable argument provenance (constant-length vs subtraction/register-source patterns) plus entry reachability. Args: (none - uses session sample_path). Deeper than revai_tools_sinks; fail-open.",
    "load_skill": "Load a reverse-engineering PROCEDURE by name: re-methodology, unpack-and-verify, obfuscation-recognition, ghidra-sql-recipes, verdict-calibration, report-evidence-methodology. Returns the cited, versioned procedure text. Args: skill (name, required). Load the procedure BEFORE attempting the work it covers -- a procedure recalled from memory is not evidence. An unknown name raises; do not substitute a guess.",
    "signature_match": "Match a function against the crypto/stdlib/winapi signature DBs. Args: func_name, imports (list), strings (list), constants (list), size (int). Use to name an unidentified routine before claiming what it does.",
    "z3_solve": "Verify an MBA / opaque-predicate identity with z3 (e.g. 'x^y + 2*(x&y) == x+y'). Args: claim_text (the identity as written in code), timeout (default 60). Use before asserting an obfuscated expression's meaning.",
    "angr_analyze": "Control-flow-flattening deflatten via angr, when cff_detect flagged candidates. Args: timeout (default 120). CPU-hungry: run only on flagged functions, and treat a timeout as honest not_applicable.",
}


def load_env_file(path: Path) -> None:
    if not path.exists():
        return
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key:
            os.environ.setdefault(key, value)


def load_intake_validation(sha: str) -> dict:
    path = case_dir(sha) / "intake-validation.json"
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text())
    except Exception:
        return {}


def _truncate(s: str, max_chars: int) -> str:
    if len(s) <= max_chars:
        return s
    return s[:max_chars] + f"... (truncated {len(s) - max_chars} chars)"


def _normalize_confidence(conf) -> int:
    if isinstance(conf, (int, float)):
        return max(0, min(100, int(conf)))
    if isinstance(conf, str):
        s = conf.strip().lower()
        if s in ("high", "very high"):
            return 90
        if s in ("medium", "moderate"):
            return 70
        if s in ("low", "very low"):
            return 40
        try:
            return max(0, min(100, int(float(s))))
        except ValueError:
            return 50
    return 50


def _confidence_final(conf, incomplete: bool) -> int:
    """Confidence for a *complete* deep dive must never be 0.

    The LLM sometimes omits/zeroes the confidence field while producing a
    full verdict + key_evidence. A 0 paired with a complete analysis is a
    reporting artifact, not a real assessment — treat it as "not stated"
    (50). For incomplete dives we keep the true value so the report stays
    honest about the low-confidence incomplete state.
    """
    conf = _normalize_confidence(conf)
    if not incomplete and conf <= 0:
        return 50
    return conf


def build_messages(
    session,
    step,
    max_steps,
    history,
    findings,
    source_decisions,
    tool_list,
    file_type,
    *,
    checklist_ok: bool = False,
    sql_ok: bool = False,
    steering: str = "",
) -> list:
    system = (
        "You are an agentic malware reverse-engineering assistant. "
        "The required static tool checklist already ran deterministically. "
        "Your job is SQL-first deep RE: ghidra_query / ida_query / ida_decompile / ghidra_decompile, "
        "then the available evidence and analysis tools, plus Z3/angr as needed. "
        "Whenever IDA is loaded, prefer `ida_decompile` (fast Hex-Rays C pseudocode) "
        "instead of manually reading raw `instructions` assembly. "
        "Use z3_solve for MBA/opaque-predicate verification "
        "and angr_analyze for CFF/control-flow-flattening deflatten. Return JSON with "
        "'reasoning' and 'actions' (a list). Each action is either a tool_call or a final_answer.\n"
        "DEPTH PROTOCOL: a verdict does not end the analysis — continue until ALL "
        "capabilities are extracted. Before final_answer, self-check every capability "
        "domain: persistence, C2/network communication, evasion/anti-analysis, "
        "exfiltration, defense impairment, credential access, encryption/obfuscation, "
        "plus entry point, imports and strings. Each domain must appear in the summary "
        "as observed evidence or explicitly as \"not observed\" (e.g. \"persistence: not "
        "observed\"). A domain you never mention is a coverage failure.\n"
        + VERDICT_CALIBRATION_CONTRACT
    )
    # Analyst steering reaches the deep dive, not only triage. An analyst who
    # writes "look at the persistence mechanism, the domain nodes keep skipping
    # it" was previously read by quick_scan and then discarded -- the note never
    # reached the one stage that could act on it (#47/#13).
    if steering and steering.strip():
        try:
            from steering import steering_block
            system += "\n\n" + steering_block(steering)
        except Exception:
            pass
    tool_desc = "\n".join(tool_list)
    findings_text = _truncate(json.dumps(findings, default=str), MAX_FINDINGS_CHARS)
    history_text = "\n".join(
        f"  - {h.get('tool','?')}: {h.get('reason','')[:60]}" +
        # A bare [ERR] tells the model a step failed but not why, so it cannot
        # tell "no pack exists" from "the pack exists and could not be read" and
        # may keep treating the pack as available. The first 90 chars of the
        # error are enough to make the difference visible, and the full text
        # stays in the artifact.
        (f" [ERR: {str(h.get('error'))[:90]}]" if h.get("error") else "")
        for h in history[-20:]
    ) or "(no tool calls yet)"
    # Observations that carry their own text (currently the WinRE detonation pack).
    # Rendered here rather than folded into `findings`, because findings is capped
    # at MAX_FINDINGS_CHARS and a block big enough to matter would be cut away
    # entirely while still shifting the boundary for everything else -- so a
    # pack-present run would differ from a pack-absent run in a way the reader
    # cannot see. `evidence_text` is bounded by DYNAMIC_EVIDENCE_CHARS.
    evidence_blocks = [
        str(h.get("evidence_text"))
        for h in (history or [])
        if isinstance(h, dict) and h.get("evidence_text")
    ]
    evidence_text = ""
    if evidence_blocks:
        evidence_text = (
            "\n\nObservations recorded before this dive (rendered in full; NOT "
            "part of the findings budget):\n"
            + _truncate("\n\n".join(evidence_blocks), DYNAMIC_EVIDENCE_CHARS)
        )
    # RC-90: the unpacked payload is the real analysis target on a packed
    # sample, so it gets the same treatment as the detonation pack -- rendered
    # in full, outside the findings budget. A payload named only inside
    # `findings` is truncated away at MAX_FINDINGS_CHARS, which is how a
    # 131 KB image came to be analysed by nobody.
    payload_text = ""
    unpacked_payload = (findings.get("unpacked_payload")
                        if isinstance(findings, dict) else None)
    if isinstance(unpacked_payload, dict) and unpacked_payload.get("path"):
        _pf = findings.get("payload_feedback") or {}
        _tools_ok = _pf.get("tool_ok") or {}
        _ok_names = [n for n, v in _tools_ok.items()
                     if isinstance(v, dict) and v.get("ok")]
        payload_text = (
            "\n\nUNPACKED PAYLOAD (RC-90 - this is the real target; the "
            "wrapper is a loader stub):\n"
            f"  path: {unpacked_payload.get('path')}\n"
            f"  size: {unpacked_payload.get('size')} bytes"
            f" (unpacked by {unpacked_payload.get('engine')})\n"
            f"  sha256: {unpacked_payload.get('sha256') or '(not recorded)'}\n"
            f"  re-analysed with: {', '.join(_ok_names) or '(none succeeded)'}\n"
            "  Point the file tools at it with target=<path above> (capa_analyze, "
            "floss_extract, yara_scan, pe_import_signals, xor_string_search, "
            "r2_decompile) and decompile its functions. The payload is what the "
            "sample actually DOES."
        )


    user = f"""Goal: Complete SQL deep RE on the sample, then produce a verdict with evidence.

Current state:
  Step: {step}/{max_steps}
  Sample: {session['sample_path']}
  File type: {file_type}
  Checklist complete: {checklist_ok}
  SQL deep RE done: {sql_ok}
  Source decisions from intake: {json.dumps(source_decisions, indent=2, default=str)}

SQL schema (for ghidra_query and ida_query):
{GHIDRA_SCHEMA}
{IDA_SCHEMA}

Available tools:
{tool_desc}

Tool call history:
{history_text}{evidence_text}{payload_text}

Current findings:
{findings_text}

IMPORTANT:
- Static TOOL_MANIFEST checklist already ran (yara/malcat/capa/floss/dotnet/r2/upx/xor/speakeasy/frida).
- Before final_answer you MUST run >=1 SQL/decompile tool: ghidra_query, ida_query, ida_decompile, or ghidra_decompile.
- Prefer ranking suspicious funcs/imports/strings via SQL, then decompile top hits (`ida_decompile` when IDA is loaded, `ghidra_decompile` otherwise).
- Use z3_solve to verify MBA/opaque-predicate claims (e.g., x^y + 2*(x&y) == x+y).
- Use angr_analyze to deflatten CFF/control-flow-flattened functions when cff_detect found candidates.
- If deterministic signal findings exist (anti_analysis_signals / dynamic_resolve_sites), decompile the flagged functions: TLS callbacks run BEFORE the entry point, resolve sites are packed-sample core logic, anti-analysis functions are evasion evidence — cite them in the evasion/anti-analysis and imports domains.
- final_answer MUST include non-empty: verdict, summary, key_evidence (list).
- PRE-FINAL SELF-CHECK (depth protocol): before final_answer, address EVERY domain
  in the summary — persistence, C2/network, evasion/anti-analysis, exfiltration,
  defense impairment, credential access, encryption/obfuscation, entry point,
  imports, strings — each as evidence or explicit "not observed". Missing domains
  fail the depth gate; do not stop at the first verdict.
- Do not claim high confidence without citing tool/SQL evidence already in findings.
- API GROUNDING: before describing what a Windows API does or how malware abuses it,
  call api_lookup for that symbol (api_lookup accepts the spelling a disassembler
  shows — A/W, Nt/Zw, __imp_, @N decoration all fold). The index carries curated
  malicious-use notes and attack categories that are not reliably known from memory.
  If api_lookup reports no entry, say it was not found instead of recalling.
- PROCEDURE GROUNDING: the procedures below are loaded with the `load_skill` tool,
  never recalled. A step you followed without loading the skill it came from is not
  evidence and must not be cited as one.

{skills.skill_index_text()}

  Load the procedure BEFORE the work it covers. In particular: load
  re-methodology before a long manual walkthrough, unpack-and-verify the moment the
  sample looks packed, and verdict-calibration before you render any judgment.
- MASQUERADE AWARENESS: VersionInfo / product / company metadata (e.g. "Microsoft",
  "Adobe", "Skype") is trivially forged and is NOT evidence of legitimacy. A sample
  whose deterministic tools (Malcat obfuscation anomalies, YARA family/keylogger
  rules, capa persistence/injection, high-signal imports) fire maliciously MUST be
  verdict malicious even if strings/product names look legitimate. Never call a
  tool-flagged sample benign on the strength of brand metadata alone.

Return JSON with 'reasoning' and 'actions' (list)."""
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": user},
    ]


class ToolRegistry:
    def __init__(self):
        self.tools = {
            "malcat_analyze": self._malcat_analyze,
            "ghidra_query": self._ghidra_query,
            "ida_query": self._ida_query,
            "ghidra_decompile": self._ghidra_decompile,
            "ida_decompile": self._ida_decompile,
            "capa_analyze": self._capa_analyze,
            "pe_import_signals": self._pe_import_signals,
            "yara_scan": self._yara_scan,
            "floss_extract": self._floss_extract,
            "dotnet_analyze": self._dotnet_analyze,
            "speakeasy_emulate": self._speakeasy_emulate,
            "frida_static_probe": self._frida_static_probe,
            "r2_decompile": self._r2_decompile,
            "upx_unpack": self._upx_unpack,
            "xor_string_search": self._xor_string_search,
            "olevba_analyze": self._olevba_analyze,
            "peepdf_analyze": self._peepdf_analyze,
            "z3_solve": self._z3_solve,
            "angr_analyze": self._angr_analyze,
            "signature_match": self._signature_match,
            "shellcode_extract": self._shellcode_extract,
            "revai_tools_sec": self._revai_tools_sec,
            "revai_tools_sinks": self._revai_tools_sinks,
            "revai_tools_audit": self._revai_tools_audit,
            "api_lookup": self._api_lookup,
            "compare_files": self._compare_files,
            "load_skill": self._load_skill,
        }

    def _compare_files(self, args, session):
        """Structural comparison against a second file (e.g. an extracted payload).

        Facts only: sizes/hashes, imphash equality, sections with entropy deltas,
        import overlap and exact chunk containment. Fail-open: a missing or
        unreadable file returns an error dict instead of raising.
        """
        other = str(args.get("b") or args.get("other") or args.get("path") or "").strip()
        if not other:
            return {"error": "compare_files requires args.b (the second file path)"}
        first = str(args.get("a") or session.get("sample_path") or "").strip()
        if not first:
            return {"error": "compare_files: no reference file (args.a or session sample)"}
        try:
            return binary_diff.compare(first, other)
        except Exception as e:
            return {"error": str(e), "first": first, "second": other}

    def _api_lookup(self, args, session):
        """Offline Windows-API grounding: named lookup or full-text search.

        Knowledge lookup only -- no verdict input, no capability matching (capa
        owns that). Fail-open: an absent index returns an explicit
        ``available: False`` rather than raising into the agent loop.
        """
        name = str(args.get("api") or args.get("name") or "").strip()
        query = str(args.get("query") or "").strip()
        if name:
            return api_lookup.lookup(name)
        if query:
            return api_lookup.search(query, limit=args.get("limit") or 10)
        return {"error": "api_lookup requires args.api or args.query"}

    def _load_skill(self, args, session):
        """Load a reverse-engineering PROCEDURE by name.

        Methodology is not evidence: it is a cited, versioned artifact the agent
        reads, never prose it recalls. A skill that resolves returns the procedure
        plus the citation for whatever the report writes using it.

        Fail-open with an EXPLICIT error, never a silent empty result: an
        unavailable skill means the procedure could not be read, and reporting
        that is what keeps a hollow-success run from happening here.
        """
        name = str(args.get("skill") or args.get("name") or "").strip()
        if not name:
            return {"error": "load_skill requires args.skill",
                    "available": skills.list_skills()}
        try:
            loaded = skills.load_skill(name)
        except KeyError as exc:
            return {"error": str(exc), "available": skills.list_skills()}
        except Exception as exc:  # a corrupt skill file must not kill the loop
            return {"error": f"skill {name!r} failed to load: {exc}",
                    "available": skills.list_skills()}
        return {
            "skill": loaded["name"],
            "version": loaded["version"],
            "covers": loaded["covers"],
            "does_not_cover": loaded["does_not_cover"],
            "body": loaded["body"],
            "sources": loaded["sources"],
            "attribution": loaded["attribution"],
            "citation": skills.skill_citation(name),
        }

    def _revai_tools_sec(self, args, session):
        return revai_tools_sec(session["sample_path"])

    def _revai_tools_sinks(self, args, session):
        return revai_tools_sinks(session["sample_path"])

    def _revai_tools_audit(self, args, session):
        return revai_tools_audit(session["sample_path"])

    def _shellcode_extract(self, args, session):
        # Extract shellcode sections + scdbg emulation.
        timeout = int(args.get("timeout") or 30)
        return shellcode_extract(session["sample_path"], timeout=timeout)

    def _malcat_analyze(self, args, session):
        sample_path = session["sample_path"]
        profile = args.get("profile", "triage")
        views = args.get("views")
        return malcat_analyze(sample_path, views=views, profile=profile)

    def _ghidra_query(self, args, session):
        session_id = session["session_id"]
        sql = (args.get("sql") or "").strip()
        if not sql:
            return {"error": "ghidra_query requires non-empty args.sql"}
        client = get_ghidra_sql_client()
        try:
            return client.ghidra_query(session_id, sql, max_rows=args.get("max_rows", 200))
        finally:
            client.close()

    def _ida_query(self, args, session):
        ida_id = session.get("ida_session_id")
        if not ida_id:
            return {"error": "IDA session not loaded"}
        sql = (args.get("sql") or "").strip()
        if not sql:
            return {"error": "ida_query requires non-empty args.sql"}
        return ida_query_remote(ida_id, sql)

    def _ghidra_decompile(self, args, session):
        session_id = session["session_id"]
        function_addr = args.get("function_addr")
        if not function_addr:
            return {"error": "function_addr required"}
        line_offset = int(args.get("line_offset") or 0)
        max_lines = int(args.get("max_lines") or 250)
        # Normalize address so "0x4013a0", "0x004013a0", and "4199328" share a cache key.
        raw_addr = str(function_addr).strip()
        try:
            norm_addr = hex(int(raw_addr, 0))
        except ValueError:
            norm_addr = raw_addr.lower()
        cache = session.setdefault("_ghidra_decompile_cache", {})
        ckey = (session_id, norm_addr, line_offset, max_lines)
        if ckey in cache:
            cached = dict(cache[ckey])
            cached["cached"] = True
            return cached
        res = ghidra_decompile(
            session_id,
            function_addr,
            line_offset=line_offset,
            max_lines=max_lines,
        )
        if isinstance(res, dict):
            cache[ckey] = res
        return res

    def _ida_decompile(self, args, session):
        """Fetch Hex-Rays C pseudocode directly from IDA's `pseudocode` table."""
        ida_id = session.get("ida_session_id")
        if not ida_id:
            return {"error": "IDA session not loaded"}
        raw_fn = str(args.get("function_addr") or args.get("function") or "").strip()
        if not raw_fn:
            return {"error": "function_addr required"}
        line_offset = max(0, int(args.get("line_offset") or 0))
        max_lines = max(1, int(args.get("max_lines") or 250))

        # Resolve hex/decimal address, sub_XXXXXX, or function name
        func_addr: int | None = None
        m_sub = re.match(r"^(?:sub_|FUN_|func_)([0-9a-fA-F]+)$", raw_fn)
        try:
            if raw_fn.lower().startswith("0x") or raw_fn.isdigit():
                func_addr = int(raw_fn, 0)
            elif m_sub:
                func_addr = int(m_sub.group(1), 16)
        except ValueError:
            func_addr = None

        func_name = raw_fn
        if func_addr is None:
            esc = raw_fn.replace("'", "''")
            q_fn = ida_query_remote(
                ida_id,
                f"SELECT addr, name FROM funcs WHERE LOWER(name) = LOWER('{esc}') LIMIT 1",
            )
            f_rows = (q_fn.get("rows") or []) if isinstance(q_fn, dict) else []
            if not f_rows:
                return {"error": f"function {raw_fn!r} not found in IDA funcs"}
            try:
                func_addr = int(str(f_rows[0]["addr"]), 0)
            except (KeyError, TypeError, ValueError):
                return {"error": f"invalid IDA func addr for {raw_fn!r}"}
            func_name = str(f_rows[0].get("name") or raw_fn)

        cache = session.setdefault("_ida_decompile_cache", {})
        ckey = (ida_id, func_addr, line_offset, max_lines)
        if ckey in cache:
            cached = dict(cache[ckey])
            cached["cached"] = True
            return cached

        sql = (
            "SELECT line_num, line FROM pseudocode "
            f"WHERE func_addr = {func_addr} ORDER BY line_num"
        )
        res = ida_query_remote(ida_id, sql)
        if not isinstance(res, dict) or res.get("error"):
            return {
                "session_id": ida_id,
                "function": raw_fn,
                "error": (res.get("error") if isinstance(res, dict) else "ida_decompile failed"),
            }
        rows = res.get("rows") or []
        if not rows:
            return {
                "session_id": ida_id,
                "function": raw_fn,
                "func_addr": hex(func_addr),
                "error": f"no pseudocode rows for {raw_fn!r} ({hex(func_addr)}) in IDA",
            }
        full_text = "\n".join(str(r.get("line") or "") for r in rows)
        lines = full_text.splitlines()
        total_lines = len(lines)
        end = min(total_lines, line_offset + max_lines)
        sliced = "\n".join(lines[line_offset:end])
        has_more = end < total_lines
        out = {
            "session_id": ida_id,
            "sha256": session.get("sha256"),
            "function": func_name,
            "decompilation": {
                "function": func_name,
                "func_addr": hex(func_addr),
                "pseudocode": sliced,
                "source": "idasql.pseudocode",
                "line_offset": line_offset,
                "max_lines": max_lines,
                "total_lines": total_lines,
                "returned_lines": max(0, end - line_offset),
                "has_more": has_more,
                "next_line_offset": end if has_more else None,
            },
        }
        cache[ckey] = out
        return out

    def _capa_analyze(self, args, session):
        # Size-aware timeout inside capa_analyze; optional override
        timeout = args.get("timeout")
        if timeout is not None:
            try:
                timeout = int(timeout)
            except (TypeError, ValueError):
                timeout = None
        # RC-90: `target` lets the agent run capa on the unpacked payload.
        return capa_analyze(str(args.get("target") or session["sample_path"]),
                            timeout=timeout)

    def _pe_import_signals(self, args, session):
        return pe_import_signals(str(args.get("target") or session["sample_path"]))

    def _yara_scan(self, args, session):
        return yara_scan(str(args.get("target") or session["sample_path"]))

    def _floss_extract(self, args, session):
        return floss_extract(str(args.get("target") or session["sample_path"]))

    def _dotnet_analyze(self, args, session):
        return dotnet_analyze(session["sample_path"])

    def _speakeasy_emulate(self, args, session):
        fmt = (session.get("file_type") or {}).get("format") or "unknown"
        if not tool_applies_to_format("speakeasy", fmt):
            return {"skipped": True, "reason": f"not_applicable:{fmt}"}
        return speakeasy_emulate(session["sample_path"])

    def _frida_static_probe(self, args, session):
        return frida_static_probe(session["sample_path"])

    def _r2_decompile(self, args, session):
        # RC-90: `target` lets the agent disassemble the UNPACKED payload, not
        # just the wrapper. Defaults to the analysed sample so existing callers
        # are unchanged.
        target = str(args.get("target") or session["sample_path"])
        return r2_decompile(target, function_addrs=args.get("function_addrs"))

    def _upx_unpack(self, args, session):
        out_dir = None
        if session.get("sha256"):
            out_dir = case_dir(session["sha256"]) / "unpack"
        return upx_unpack(session["sample_path"], output_dir=out_dir)

    def _xor_string_search(self, args, session):
        return xor_string_search(str(args.get("target") or session["sample_path"]))

    def _olevba_analyze(self, args, session):
        return olevba_analyze(session["sample_path"])

    def _peepdf_analyze(self, args, session):
        return peepdf_analyze(session["sample_path"])

    def _z3_solve(self, args, session):
        iza, err = _load_deobfuscation_module()
        if iza is None:
            return {"error": err}
        iza.ENABLE_DEOBFUSCATION_PASS_DEFAULT = True
        return iza.invoke_z3_or_angr(
            "mba_identity",
            session["sample_path"],
            timeout=args.get("timeout", 60),
            claim_text=args.get("claim_text", ""),
        )

    def _angr_analyze(self, args, session):
        iza, err = _load_deobfuscation_module()
        if iza is None:
            return {"error": err}
        iza.ENABLE_DEOBFUSCATION_PASS_DEFAULT = True
        return iza.invoke_z3_or_angr(
            "cff_dispatcher",
            session["sample_path"],
            timeout=args.get("timeout", 120),
        )

    def _signature_match(self, args, session):
        """Match function against signature DBs (crypto/stdlib/winapi).

        Args:
            args: {
                'func_name': str,
                'imports': list[str],
                'strings': list[str],
                'constants': list[int],
                'size': int
            }
        """
        try:
            from v2_lib import signature_match
            return signature_match(
                func_name=args.get("func_name", ""),
                imports=args.get("imports", []),
                strings=args.get("strings", []),
                constants=args.get("constants", []),
                size=args.get("size", 0),
            )
        except Exception as e:
            return {"error": str(e)}

    def call(self, tool_name: str, args: dict, session: dict) -> dict:
        if not isinstance(tool_name, str) or tool_name not in self.tools:
            return {"error": f"unknown tool: {tool_name}"}
        try:
            return self.tools[tool_name](args, session)
        except Exception as e:
            return {"error": str(e)}


def _seed_signal_extractors(history: list, findings: dict, session: dict, sha: str) -> None:
    """Run deterministic anti-analysis + dynamic-resolve extractors once per deep dive.

    Adds compact, prompt-visible summaries to findings and persists full output
    to deep_dive/02-signals.json. Failure-safe: extractors never raise, and any
    unexpected error here only logs.
    """
    try:
        from anti_analysis_signals import extract_anti_analysis
        from dynamic_resolve_detect import extract_dynamic_resolve
        from emulation_oracle import oracle_enabled, run_emulation_oracle
        from unpack_oracle import unpack_enabled, run_unpack_pass

        ghidra_sid = session.get("ghidra_session_id") or session.get("session_id")
        if not ghidra_sid:
            return
        client = get_ghidra_sql_client()
        try:
            aa = extract_anti_analysis(client, ghidra_sid)
            dr = extract_dynamic_resolve(client, ghidra_sid)
            ev_dir = case_dir(sha) / "deep_dive"
            ev_dir.mkdir(parents=True, exist_ok=True)
            payload = {"anti_analysis": aa, "dynamic_resolve": dr}

            # Bounded Speakeasy emulation oracle (env-gated,
            # opt-in, never verdicts). Persists 03-oracle.json; executed
            # addresses are mapped to functions and surfaced to the agent.
            oracle = None
            if oracle_enabled():
                oracle = run_emulation_oracle(str(session.get("sample_path") or ""))
                payload["emulation_oracle"] = oracle
                if oracle.get("ok"):
                    funcs = client.ghidra_query(
                        ghidra_sid, "SELECT addr AS address, name, size FROM funcs", max_rows=100000
                    ).get("rows", [])
                    ranges = sorted(
                        (int(f.get("address") or 0),
                         int(f.get("address") or 0) + int(f.get("size") or 0), f)
                        for f in funcs if f.get("address") is not None
                    )
                    executed = [int(a) for a in (oracle.get("executed_addresses") or [])]
                    found = []
                    for addr in executed:
                        lo, hi = 0, len(ranges)
                        while lo < hi:
                            mid = (lo + hi) // 2
                            start, end, f = ranges[mid]
                            if addr < start:
                                hi = mid
                            elif addr >= end:
                                lo = mid + 1
                            else:
                                found.append({
                                    "func_addr": str(int(f.get("address"))),
                                    "func_name": f.get("name", ""),
                                })
                                break
                    oracle["executed_functions"] = found[:50]

            # Emulation-assisted unpack pass (env-gated; runs only when the
            # deterministic packer checklist flagged the sample as packed or
            # suspicious). Persists the carved payload under logs/<sha>/unpack/
            # and surfaces the summary to the agent.
            unpack = None
            if unpack_enabled():
                try:
                    qs = json.loads(
                        (case_dir(sha) / "quick_scan" / "00-tools-raw.json").read_text()
                    )
                    pkg_label = (qs.get("packer") or {}).get("label")
                except Exception:
                    pkg_label = None
                if pkg_label in ("packed", "suspicious"):
                    unpack = run_unpack_pass(
                        str(session.get("sample_path") or ""),
                        str(case_dir(sha) / "unpack"),
                    )
                    payload["unpack"] = unpack
                    findings["unpack_pass"] = {
                        k: v for k, v in unpack.items() if k != "payload_b64"
                    }

            # G4 runtime-resolution evidence: on packed/stripped samples Ghidra
            # decodes no callgraph edges, so the callgraph-based resolver scan
            # legitimately finds 0 sites. The emulation oracle's resolved
            # imports ARE the dynamic-resolution evidence — surface them.
            if oracle and oracle.get("ok"):
                dyn = oracle.get("dyn_imports") or []
                def _imp_name(d):
                    if isinstance(d, dict):
                        return str(d.get("name") or d.get("api") or d)
                    return str(d)
                names = sorted({_imp_name(d) for d in dyn if d})
                if names:
                    payload["runtime_resolved_imports"] = {
                        "count": len(names),
                        "imports": names[:200],
                        "source": "emulation_oracle",
                        "note": "runtime-observed dynamic resolution (Ghidra "
                                "callgraph undecodable on packed/stripped code)",
                    }
                    findings["dynamic_resolve_sites"] = findings.get(
                        "dynamic_resolve_sites", {}
                    )
                    findings["dynamic_resolve_sites"]["runtime_resolved"] = len(names)

            payload = stamp_case_artifact(
                payload, sha, "deep_dive/02-signals.json")
            (ev_dir / "02-signals.json").write_text(
                json.dumps(payload, indent=2, default=str)
            )
            if oracle is not None:
                oracle = stamp_case_artifact(
                    oracle, sha, "deep_dive/03-oracle.json")
                (ev_dir / "03-oracle.json").write_text(
                    json.dumps(oracle, indent=2, default=str)
                )
            for key, ev in (("anti_analysis_signals", aa), ("dynamic_resolve_sites", dr)):
                if ev.get("error"):
                    findings[key] = {"error": ev["error"]}
                    continue
                top = (ev.get("signals") or [])[:12] if key == "anti_analysis_signals" else \
                    (ev.get("resolve_sites") or [])[:12]
                findings[key] = {
                    "summary": ev.get("summary"),
                    "top": top,
                }
            if oracle is not None:
                findings["emulation_oracle"] = {
                    "ok": oracle.get("ok"),
                    "error": oracle.get("error"),
                    "instructions_executed": oracle.get("instructions_executed"),
                    "executed_functions": oracle.get("executed_functions", [])[:12],
                    "dyn_import_count": oracle.get("dyn_import_count"),
                    "dyn_imports": (oracle.get("dyn_imports") or [])[:15],
                    "memory_region_count": oracle.get("memory_region_count"),
                }
            history.append({
                "step": 0,
                "tool": "signal_extractors",
                "args": {},
                "reason": "Deterministic anti-analysis + dynamic-import-resolve signals"
                         + (" + emulation oracle" if oracle is not None else "")
                         + (" + unpack pass" if unpack is not None else ""),
                "result": {
                    "anti_analysis_summary": aa.get("summary"),
                    "dynamic_resolve_summary": dr.get("summary"),
                    **({"emulation_oracle_ok": oracle.get("ok"),
                        "emulation_oracle_error": oracle.get("error"),
                        "executed_functions": len(oracle.get("executed_functions") or []),
                        "dyn_import_count": oracle.get("dyn_import_count")}
                       if oracle is not None else {}),
                    **({"unpack_ok": unpack.get("ok"),
                        "unpack_error": unpack.get("error"),
                        "unpacked": unpack.get("unpacked"),
                        "oep": (unpack.get("oep") or {}).get("hex"),
                        "payload_sha256": (unpack.get("payload") or {}).get("sha256"),
                        "payload_path": (unpack.get("payload") or {}).get("path")}
                       if unpack is not None else {}),
                },
                "error": aa.get("error") or dr.get("error")
                         or (oracle.get("error") if oracle is not None else None),
                "checklist": True,
            })
        finally:
            try:
                client.close()
            except Exception:
                pass
    except Exception as e:  # never break the deep dive
        print(f"[deep_dive_agentic] signal extractors skipped: {e}", file=sys.stderr)


def _load_cff_detector_candidates(session_id: str, sha: str) -> list[dict]:
    """Read cff_detect candidates for this session/sample from cff_detector.log."""
    log_path = Path(os.environ.get("CFF_DETECTOR_LOG") or "/opt/samples/logs/cff-detector/cff_detector.log")
    if not log_path.is_file():
        return []
    blocks: list[list[str]] = []
    cur: list[str] = []
    try:
        for line in log_path.read_text(errors="replace").splitlines():
            if line.startswith("ts=") and cur:
                blocks.append(cur)
                cur = []
            cur.append(line)
        if cur:
            blocks.append(cur)
    except Exception:
        return []
    matched: list[dict] = []
    for blk in blocks:
        hdr = "\n".join(blk[:4])
        if (session_id and f"session_id={session_id}" in hdr) or (sha and sha in hdr):
            cands: list[dict] = []
            for ln in blk:
                if ln.startswith("function="):
                    kv = {}
                    for tok in ln.split():
                        k, _, v = tok.partition("=")
                        if k:
                            kv[k] = v
                    cands.append(kv)
            matched = cands
    return matched


def _extract_winre_pe_dumps(winre_pack: dict | None) -> list[str]:
    """Return paths to valid PE dumps harvested from WinRE dynamic execution.

    Only PE-category artifacts are returned. `.dmp` minidumps and `.shc`
    shellcode blobs are never PE images (never Ghidra-indexed / treated as the
    unpacked primary image), and OS DLL / Frida-harness captures are rejected.
    """
    if not isinstance(winre_pack, dict) or not winre_pack.get("present"):
        return []
    # `memory_dumps` are relative to `winre_pack["path"]` (dyn dir), whereas
    # `unpack_artifact` paths are full or relative to `section_root`. Search both.
    roots: list[Path] = []
    for key in ("path", "section_root"):
        raw_r = str(winre_pack.get(key) or "").strip()
        if not raw_r:
            continue
        rp = Path(raw_r)
        if rp.is_file():
            rp = rp.parent
        if rp not in roots:
            roots.append(rp)
    rel_candidates: list[str] = []

    def _add_rel(value) -> None:
        if isinstance(value, dict):
            value = value.get("path") or value.get("relative_path")
        if isinstance(value, str) and value.strip():
            rel_candidates.append(value.strip())

    for key in ("unpacked_pe_dumps", "staged_dumps"):
        for entry in (winre_pack.get(key) or []):
            _add_rel(entry)
    for rel in (winre_pack.get("memory_dumps") or []):
        _add_rel(rel)
    ua = winre_pack.get("unpack_artifact")
    if isinstance(ua, dict):
        _add_rel(ua.get("path"))

    try:
        from intake_v2 import is_pe_binary
    except Exception:
        is_pe_binary = None
    try:
        from winre_runner import _reject_os_dll_or_harness
    except Exception:
        _reject_os_dll_or_harness = lambda _n: "frida-agent" in str(_n).lower()  # noqa: E731
    try:
        max_dumps = max(1, int(os.environ.get("REVAI_WINRE_MAX_PE_DUMPS", "8") or "8"))
    except ValueError:
        max_dumps = 8
    out: list[str] = []
    seen: set[str] = set()
    for rel in rel_candidates:
        low_rel = rel.lower()
        if low_rel.endswith((".dmp", ".shc")):
            continue
        if _reject_os_dll_or_harness(rel):
            continue
        p = Path(rel)
        cand_paths = [p] if p.is_absolute() else [r / rel for r in roots]
        for cp in cand_paths:
            sp = str(cp)
            if sp in seen or not cp.is_file():
                continue
            try:
                valid = bool(is_pe_binary(cp)) if is_pe_binary else False
            except Exception:
                valid = False
            if valid:
                seen.add(sp)
                out.append(sp)
                break
        if len(out) >= max_dumps:
            break
    return out


def _run_payload_feedback_pass(
    *, upx_r: dict, findings: dict, tools_raw: dict, history: list,
    sha: str = "", winre_pack: dict | None = None) -> None:
    r"""Feed EVERY successfully unpacked payload back through the tool chain.

    RC-90. The post-UPX second pass (V5.16.5) existed but was gated on the
    classic `upx -d` unpacker succeeding. When it refuses -- a modified UPX
    header gives `upx_returncode=1` -- the emulation unpacker still recovers
    the payload, and that payload was orphaned: no capa, no floss, no malcat,
    no imports, no decompilation, no strings. Measured live on S2
    `f18d3493ba43` (detonation #17, stopped for this fix): a 131,832-byte
    payload sat in `unpack/` while the report described a 3-import wrapper.

    Two engines can produce a payload and both are now first-class targets:

      * `upx -d`         -> `tools_raw["upx"]["unpacked_path"]`
      * `unpack_oracle`  -> `findings["unpack_pass"]["payload"]["path"]`

    The pass is idempotent per payload path, so the two call sites (before and
    after the signal extractors, because the emulation unpacker runs inside
    them) cannot double-analyse the same file. Failure-safe: a payload that
    cannot be re-analysed is recorded with its reason, never raised.

    RC-90b: it also DECOMPILES the payload deterministically. Malcat's deep
    profile caps `decompile_top_n` at 3, so the second pass alone recovered
    3 of the payload's 30 enumerated functions -- and on the run that exposed
    this, the agent never asked for more (it re-ran capa/floss/malcat on the
    wrapper instead). Decompilation is therefore not left to model discretion:
    the payload's functions are decompiled here, in code, and recorded as
    citable evidence.
    """
    candidates: list[tuple[str, str]] = []
    upx_path = str((upx_r or {}).get("unpacked_path") or "").strip()
    if (upx_r or {}).get("upx_ok") and upx_path:
        candidates.append(("upx -d", upx_path))
    unpack_pass = findings.get("unpack_pass") if isinstance(findings, dict) else None
    if isinstance(unpack_pass, dict) and unpack_pass.get("unpacked"):
        payload = unpack_pass.get("payload") or {}
        oracle_path = str(payload.get("path") or "").strip()
        if oracle_path:
            candidates.append(("unpack_oracle (emulation dump)", oracle_path))
    staged_pe: list[str] = []
    for key in ("winre_unpacked_dumps",):
        for entry in (findings.get(key) or []):
            if isinstance(entry, dict):
                cand = str(entry.get("path") or entry.get("relative_path") or "").strip()
                if cand and "frida-agent" not in cand.lower() \
                        and not cand.lower().endswith((".dmp", ".shc")) \
                        and os.path.isfile(cand):
                    staged_pe.append(cand)
    _wrl = findings.get("winre_runtime_leads") if isinstance(findings, dict) else None
    if isinstance(_wrl, dict):
        for entry in (_wrl.get("unpacked_pe_dumps") or _wrl.get("staged_dumps") or []):
            if isinstance(entry, dict):
                cand = str(entry.get("path") or "").strip()
                if cand and "frida-agent" not in cand.lower() \
                        and not cand.lower().endswith((".dmp", ".shc")) \
                        and os.path.isfile(cand):
                    staged_pe.append(cand)
    for w_dump in _extract_winre_pe_dumps(winre_pack):
        staged_pe.append(w_dump)
    try:
        _cap = max(1, int(os.environ.get("REVAI_WINRE_MAX_PE_DUMPS", "8") or "8"))
    except ValueError:
        _cap = 8
    for w_dump in list(dict.fromkeys(staged_pe))[:_cap]:
        candidates.append(("winre_staged_pe", w_dump))

    if not candidates:
        return
    # Dedupe state lives in tools_raw so the two call sites (before and after
    # the signal extractors) share it; created only when there is work to do,
    # so a payload-less run leaves no bookkeeping key in its evidence.
    seen = tools_raw.setdefault("_payload_feedback_done", [])
    for engine, payload_path in candidates:
        if payload_path in seen:
            continue
        seen.append(payload_path)
        if not os.path.isfile(payload_path):
            print(f"[deep_dive_agentic] payload feedback skipped "
                  f"({engine}): {payload_path} missing", flush=True)
            history.append({
                "step": 0, "tool": "payload_feedback",
                "args": {"payload_path": payload_path, "engine": engine},
                "reason": "RC-90 payload feedback pass",
                "result": {"ok": False},
                "error": "payload file missing", "checklist": True,
            })
            continue
        size = os.path.getsize(payload_path)
        print(f"[deep_dive_agentic] RC-90 payload feedback ({engine}) -> "
              f"{payload_path} ({size} bytes)", flush=True)
        try:
            second = run_post_upx_second_pass(payload_path, profile="deep")
        except Exception as exc:                     # noqa: BLE001 - fail safe
            print(f"[deep_dive_agentic] payload feedback failed ({engine}): "
                  f"{type(exc).__name__}: {exc}", flush=True)
            history.append({
                "step": 0, "tool": "payload_feedback",
                "args": {"payload_path": payload_path, "engine": engine},
                "reason": "RC-90 payload feedback pass",
                "result": {"ok": False},
                "error": f"{type(exc).__name__}: {exc}", "checklist": True,
            })
            continue
        tools_raw["payload_feedback"] = second
        _pf_tools = second.get("tools") if isinstance(second.get("tools"), dict) else {}
        _pf_mc = _pf_tools.get("malcat") if isinstance(_pf_tools.get("malcat"), dict) else {}
        _pf_mc_views = _pf_mc.get("views") if isinstance(_pf_mc.get("views"), dict) else {}
        _pf_mc_sum = {}
        if _pf_mc:
            _pf_mc_sum = {
                "anomalies": [
                    str(a.get("name") or a)[:80]
                    for a in (_pf_mc.get("anomalies") or [])[:15] if a
                ],
                "strings": [
                    str(s.get("value") or s.get("string") or s)[:100]
                    if isinstance(s, dict) else str(s)[:100]
                    for s in (_pf_mc_views.get("strings") or _pf_mc.get("strings") or [])[:25] if s
                ],
                "imports": [
                    str(i.get("name") or i)[:60]
                    if isinstance(i, dict) else str(i)[:60]
                    for i in (_pf_mc_views.get("imports") or _pf_mc.get("imports") or [])[:25] if i
                ],
                "functions": [
                    str(f.get("name") or f.get("ea") or f)[:60]
                    if isinstance(f, dict) else str(f)[:60]
                    for f in (_pf_mc.get("functions") or [])[:25] if f
                ],
            }
        _pf_capa = _pf_tools.get("capa") if isinstance(_pf_tools.get("capa"), dict) else {}
        _pf_yara = _pf_tools.get("yara") if isinstance(_pf_tools.get("yara"), dict) else {}
        findings["payload_feedback"] = {
            "engine": engine,
            "payload_path": payload_path,
            "payload_size": size,
            "ok": second.get("ok"),
            "tool_ok": second.get("tool_ok"),
            "skipped_reason": second.get("skipped_reason"),
            **({"malcat_summary": _pf_mc_sum} if _pf_mc_sum else {}),
            **({"capa_top_rules": [
                str(r.get("name") or r)[:80]
                for r in (_pf_capa.get("top_rules") or [])[:15] if r
            ]} if _pf_capa.get("top_rules") else {}),
            **({"yara_rules": [
                str(m.get("rule") or m)[:80]
                for m in (_pf_yara.get("matches") or [])[:15] if m
            ]} if _pf_yara.get("matches") else {}),
        }
        # The payload is a real analysis target for the agent: name it, with its
        # size and hash, so the LLM can decompile and query it instead of
        # guessing that the wrapper is the whole story.
        findings["unpacked_payload"] = {
            "path": payload_path,
            "engine": engine,
            "size": size,
            "sha256": (second.get("tools", {}).get("malcat", {})
                       .get("file_summary", {}) or {}).get("sha256"),
        }
        history.append({
            "step": 0, "tool": "payload_feedback",
            "args": {"payload_path": payload_path, "engine": engine},
            "reason": ("RC-90 payload feedback pass — capa/yara/floss/malcat/"
                       "pe_imports on the unpacked image"),
            "result": {
                "ok": second.get("ok"),
                "tool_ok": second.get("tool_ok"),
                "payload_size": size,
                "engine": engine,
            },
            "error": None if second.get("ok") else second.get("skipped_reason"),
            "checklist": True,
        })
        _run_payload_sql_pass(payload_path, sha=sha,
                              tools_raw=tools_raw, findings=findings,
                              history=history)
        _decompile_payload(payload_path, engine, tools_raw, findings, history)


def _run_payload_sql_pass(payload_path: str, *, sha: str, tools_raw: dict,
                          findings: dict, history: list) -> None:
    r"""RC-97/A2: the unpacked payload reaches the SQL engines.

    The operator's completeness standard: "we got malcat/Ghidra/IDA Pro with
    which we should be able to decipher every piece of code within the PE."
    idasql analyzes RAW BINARIES directly (no .i64 bootstrap needed), so the
    payload's code is reachable by IDA's SQL interface without a project
    pass. This records IDA's own view of the payload's function table --
    cross-engine corroboration of malcat's enumeration, as citable rows.

    Failure-safe like every payload-feedback tool: an engine that cannot
    open the payload is recorded with its reason, never raised. The server
    is closed after the pass; the recovery stage starts its own.
    """
    record: dict = {"payload_path": payload_path, "engine": "idasql"}
    findings["payload_sql"] = record
    # Same enable gate as the recovery stage: the SQL engines are its
    # substrate, so an operator that disabled recovery does not get surprise
    # server startups from the deep dive.
    enabled = (os.environ.get("REVAI_ENABLE_AGENTIC_RECOVERY") or "").strip().lower()
    if enabled not in ("1", "true", "yes", "on"):
        record["ok"] = True
        record["skipped_reason"] = "not_applicable:REVAI_ENABLE_AGENTIC_RECOVERY off"
        tools_raw["payload_sql"] = record
        return
    try:
        from ida_sql_client import get_ida_sql_client, reset_ida_sql_client
        client = get_ida_sql_client()
        try:
            cnt = client.query_binary(
                payload_path,
                "SELECT COUNT(*) AS n FROM funcs", sha=sha or None)
            record["function_count"] = int(
                (cnt.get("rows") or [{}])[0].get("n") or 0)
            enum = client.query_binary(
                payload_path,
                "SELECT addr, name FROM funcs ORDER BY addr",
                max_rows=400, sha=sha or None)
            funcs = enum.get("rows") or []
            record["functions"] = funcs
            record["ok"] = True
            print(f"[deep_dive_agentic] RC-97/A2 payload SQL (idasql): "
                  f"{record['function_count']} functions, "
                  f"{len(funcs)} enumerated", flush=True)
        finally:
            try:
                client.close(f"ida-payload-{sha}" if sha else "ida-payload")
            except Exception:                 # noqa: BLE001 - teardown only
                pass
    except Exception as exc:                  # noqa: BLE001 - fail safe
        record["ok"] = False
        record["error"] = f"{type(exc).__name__}: {exc}"
        print(f"[deep_dive_agentic] payload SQL failed (fail-safe): "
              f"{record['error']}", flush=True)

    # A2 Phase 2: Ghidra headless/SQL corroboration on the unpacked payload
    # (recovers full static function tables where raw idasql only sees 1 entry).
    ghidra_rec: dict = {"payload_path": payload_path, "engine": "ghidrasql"}
    try:
        from ghidra_sql_client import get_ghidra_sql_client
        gclient = get_ghidra_sql_client()
        gres = gclient.query_binary(
            payload_path,
            "SELECT COUNT(*) OVER() AS n, addr, name FROM funcs ORDER BY addr",
            max_rows=400, sha=sha or None, timeout=300,
        )
        grows = gres.get("rows") or []
        gcount = int(grows[0].get("n") or len(grows)) if grows else 0
        ghidra_rec["function_count"] = gcount
        ghidra_rec["functions"] = [
            {"addr": r.get("addr"), "name": r.get("name")} for r in grows
        ]
        ghidra_rec["ok"] = True
        print(f"[deep_dive_agentic] RC-97/A2 payload SQL (ghidrasql): "
              f"{gcount} functions, {len(grows)} enumerated", flush=True)
    except FileNotFoundError as exc:
        ghidra_rec["ok"] = False
        ghidra_rec["skipped_reason"] = f"ghidrasql_unavailable: {exc}"
    except Exception as exc:                  # noqa: BLE001 - fail safe
        ghidra_rec["ok"] = False
        ghidra_rec["error"] = f"{type(exc).__name__}: {exc}"
        print(f"[deep_dive_agentic] payload SQL (ghidrasql) failed (fail-safe): "
              f"{ghidra_rec['error']}", flush=True)
    record["ghidra"] = ghidra_rec

    tools_raw["payload_sql"] = record
    history.append({
        "step": 0, "tool": "payload_sql",
        "args": {"payload_path": payload_path},
        "reason": "RC-97/A2 payload cross-engine corroboration (idasql + ghidrasql)",
        "result": {"ok": record.get("ok"),
                   "function_count": record.get("function_count"),
                   "ghidra_ok": ghidra_rec.get("ok"),
                   "ghidra_function_count": ghidra_rec.get("function_count")},
        "error": record.get("error"), "checklist": True,
    })


def _decompile_payload(payload_path: str, engine: str, tools_raw: dict,
                       findings: dict, history: list) -> None:
    r"""Deterministically decompile the unpacked payload's functions (RC-90b).

    Malcat's deep profile caps `decompile_top_n` at 3, so the second pass
    recovered 3 of the payload's 30 enumerated functions -- and on the run
    that exposed the gap the agent never asked for more, because it re-ran
    capa/floss/malcat on the WRAPPER. Leaving the payload's code unread is
    exactly the "we are not doing the basic stuff" failure: the wrapper's 3
    imports say nothing, the payload's decompiled body says everything.

    Runs here, in code, so it happens on every packed sample regardless of
    what the model decides to ask for. Records
    `tools_raw["payload_decompilation"]` + `findings["payload_decompilation"]`
    with one entry per function (name + decompilation), which the section row
    manifests expose as citable rows.
    """
    try:
        decomp = malcat_analyze(
            payload_path,
            views=["functions", "decompile"],
            limits={"decompile_top_n": PAYLOAD_DECOMPILE_TOP_N,
                    "functions_max": max(PAYLOAD_DECOMPILE_TOP_N,
                                         _decompile_budget()["max_funcs"])},
        )
    except Exception as exc:                     # noqa: BLE001 - fail safe
        print(f"[deep_dive_agentic] payload decompilation failed: "
              f"{type(exc).__name__}: {exc}", flush=True)
        history.append({
            "step": 0, "tool": "payload_decompilation",
            "args": {"payload_path": payload_path},
            "reason": "RC-90b deterministic payload decompilation",
            "result": {"ok": False},
            "error": f"{type(exc).__name__}: {exc}", "checklist": True,
        })
        return
    funcs = decomp.get("decompilations") or {}
    # Fallback: when Malcat's deep decompile view returns empty, license-limited,
    # OR contains "PERSONAL use only!" stubs, populate real bodies via Ghidra
    # (when a payload SQL session exists) or r2_decompile.
    _has_usable = any(
        isinstance(v, dict)
        and str(v.get("decompilation") or "").strip()
        and "personal use only" not in str(v.get("decompilation") or "").lower()
        for v in funcs.values()
    ) if isinstance(funcs, dict) else False
    _used_engine = "malcat fn_decompile"
    if decomp.get("license_limited") or not funcs or not _has_usable:
        # Malcat `fn["ea"]` is a raw file offset (e.g. 0x17240), NOT a virtual
        # address (e.g. sub_417040 -> 0x417040). Radare2/Ghidra expect VAs, so
        # prefer payload_sql.ghidra.functions VAs and `sub_XXXXXX` names.
        va_addrs: list[str] = []
        _pg = ((tools_raw.get("payload_sql") or {}).get("ghidra") or {})
        for _gfn in (_pg.get("functions") or [])[:15]:
            if not isinstance(_gfn, dict):
                continue
            _ga = _gfn.get("addr")
            if _ga is not None:
                try:
                    _gv = hex(int(str(_ga), 0)) if isinstance(_ga, str) else hex(int(_ga))
                    if _gv not in va_addrs:
                        va_addrs.append(_gv)
                except (TypeError, ValueError):
                    pass
        if not va_addrs:
            for fn in (decomp.get("functions") or [])[:15]:
                if not isinstance(fn, dict):
                    continue
                _nm = str(fn.get("name") or "")
                _m_va = re.search(r"^(?:sub|func|FUN)_([0-9a-fA-F]{5,16})$", _nm)
                if _m_va:
                    _gv = hex(int(_m_va.group(1), 16))
                    if _gv not in va_addrs:
                        va_addrs.append(_gv)
        synth: dict[str, dict] = {}
        try:
            _pg_sid = str(_pg.get("session_id") or "").strip()
            if _pg_sid and va_addrs:
                from v2_lib import ghidra_decompile as _gd
                for _addr in va_addrs[:10]:
                    _gres = _gd(_pg_sid, _addr)
                    _body = (
                        str(_gres.get("pseudocode") or _gres.get("decompilation") or "").strip()
                        if isinstance(_gres, dict) else ""
                    )
                    if _body:
                        synth[str(_addr)] = {"name": str(_addr), "decompilation": _body[:4000], "engine": "ghidra_fallback"}
                if synth:
                    _used_engine = "ghidra_fallback"
        except Exception as _gexc:
            print(f"[deep_dive_agentic] payload ghidra_fallback error: "
                  f"{type(_gexc).__name__}: {_gexc}", flush=True)
            synth = {}
        if not synth:
            for _attempt_addrs in ([va_addrs[:12]] if va_addrs else []) + [None]:
                try:
                    # r2_decompile returns {"r2_ok", "disassembly": {addr: text|dict}, ...}
                    # (never "functions"); accept either shape safely.
                    r2_res = r2_decompile(
                        payload_path, function_addrs=_attempt_addrs, timeout=60
                    )
                    if isinstance(r2_res, dict):
                        _r2_map = r2_res.get("disassembly") or r2_res.get("functions") or {}
                        if isinstance(_r2_map, dict):
                            for k, v in list(_r2_map.items())[:15]:
                                if isinstance(v, dict):
                                    body = str(v.get("pseudocode") or v.get("disasm") or v.get("code") or "").strip()
                                    fname = str(v.get("name") or k)
                                else:
                                    body = str(v or "").strip()
                                    fname = str(k)
                                if body:
                                    synth[str(k)] = {"name": fname, "decompilation": body[:4000], "engine": "r2_fallback"}
                        if synth:
                            _used_engine = "r2_fallback"
                            break
                except Exception as _rexc:
                    print(f"[deep_dive_agentic] payload r2_fallback error: "
                          f"{type(_rexc).__name__}: {_rexc}", flush=True)
        if synth:
            decomp["decompilations"] = synth
            decomp["decompilation_rows"] = [
                {"va": k, "name": v.get("name"), "engine": v.get("engine"), "chars": len(v.get("decompilation") or "")}
                for k, v in synth.items()
            ]
            funcs = synth
    ok = bool(funcs)
    chars = sum(len(str((v or {}).get("decompilation") or ""))
                for v in funcs.values() if isinstance(v, dict))
    tools_raw["payload_decompilation"] = decomp
    findings["payload_decompilation"] = {
        "engine": _used_engine,
        "payload_path": payload_path,
        "unpacked_by": engine,
        "ok": ok,
        "functions_decompiled": len(funcs),
        "decompilation_chars": chars,
        "functions": [str((v or {}).get("name") or "")
                      for v in funcs.values() if isinstance(v, dict)],
    }
    print(f"[deep_dive_agentic] RC-90b payload decompilation: "
          f"{len(funcs)} functions, {chars} chars", flush=True)
    history.append({
        "step": 0, "tool": "payload_decompilation",
        "args": {"payload_path": payload_path,
                 "decompile_top_n": PAYLOAD_DECOMPILE_TOP_N},
        "reason": "RC-90b deterministic payload decompilation (malcat)",
        "result": {"ok": ok, "functions_decompiled": len(funcs),
                   "decompilation_chars": chars},
        "error": None if ok else (decomp.get("error")
                                  or "no functions decompiled"),
        "checklist": True,
    })


def _run_standard_checklist(registry: "ToolRegistry", session: dict, sha: str) -> tuple[list, dict, dict, dict]:
    """Deterministic TOOL_MANIFEST parity — same required tools as standard deep_dive_v2.

    Runs one tool at a time (size-aware timeouts inside wrappers).
    Writes deep_dive/01-tools-raw.json + 01-tools-gate.json for audit parity.
    """
    history: list = []
    findings: dict = {}
    tools_raw: dict = {"_format": (session.get("file_type") or {}).get("format", "unknown"),
                       "_sample_path": session.get("sample_path"),
                       "_source": "deep_dive_agentic_checklist"}
    program = Path(session.get("sample_path") or "").name
    try:
        import v2_lib as _v2m
        qs_cache = _v2m.load_quick_tools_cache(sha) if sha else {}
    except Exception:
        _v2m = None
        qs_cache = {}

    def _run(tool: str, args: dict, reason: str, *, checklist: bool = True) -> dict:
        print(f"[deep_dive_agentic] checklist: {tool} -> {reason}", flush=True)
        result = registry.call(tool, args, session)
        err = None
        if isinstance(result, dict):
            ok, why = tool_result_ok(result)
            if not ok:
                err = result.get("error") or why
        else:
            err = "non-dict result"
            result = {"error": err}
        history.append({
            "step": 0,
            "tool": tool,
            "args": args,
            "reason": reason,
            "result": result,
            "error": err,
            "checklist": checklist,
            "bootstrap": checklist,  # keep legacy field for older auditors
        })
        findings[f"checklist_{tool}"] = result
        return result

    fmt = str(tools_raw.get("_format") or "unknown")
    yara_res = {}
    for agent_tool, manifest_key, args in CHECKLIST_PE:
        if not tool_applies_to_format(manifest_key, fmt):
            print(
                f"[deep_dive_agentic] checklist skip {manifest_key} "
                f"(not_applicable:{fmt})",
                flush=True,
            )
            continue
        # R-P1-2: reuse quick_scan's reusable triage result (malcat/capa/
        # floss/yara/pe_imports) instead of re-running the same heavy tool.
        if (_v2m is not None and manifest_key in getattr(
                _v2m, "CACHEABLE_TRIAGE_TOOLS", set())):
            cached_res = qs_cache.get(manifest_key)
            _profile_ok = not (
                manifest_key == "malcat"
                and isinstance(cached_res, dict)
                and str(args.get("profile") or "deep") == "deep"
                and str(cached_res.get("profile") or "").lower() == "triage"
            )
            if _profile_ok and isinstance(cached_res, dict) and _v2m.tool_result_reusable(cached_res):
                res = dict(cached_res)
                res["_cached_from"] = "quick_scan"
                print(
                    f"[deep_dive_agentic] checklist reuse {manifest_key} "
                    f"from quick_scan cache",
                    flush=True,
                )
                history.append({
                    "step": 0,
                    "tool": agent_tool,
                    "args": dict(args),
                    "reason": f"Required checklist tool ({manifest_key}; reused from quick_scan)",
                    "result": res,
                    "error": None,
                    "checklist": True,
                    "bootstrap": True,
                    "cached_from": "quick_scan",
                })
                findings[f"checklist_{agent_tool}"] = res
                tools_raw[manifest_key] = res
                if agent_tool == "yara_scan":
                    yara_res = res
                continue
        res = _run(agent_tool, dict(args), f"Required checklist tool ({manifest_key})")
        tools_raw[manifest_key] = res
        if agent_tool == "yara_scan":
            yara_res = res if isinstance(res, dict) else {}

    # Run remaining format-applicable TOOL_MANIFEST analyzers (fail-open, non-gating)
    # so deployed tools (lief, diec, findcrypt, ilspy, pycdc, pdfid, elf, goresym,
    # rift) are actually utilized instead of orphaned on the agentic path.
    sample_path = str(session.get("sample_path") or "")
    extra_manifest_tools = (
        ("lief", "lief_analyze"),
        ("diec", "diec_analyze"),
        ("findcrypt", "findcrypt_headless"),
        ("ilspy", "ilspy_decompile"),
        ("pycdc", "pycdc_decompile"),
        ("pdfid", "pdfid_analyze"),
        ("elf", "elf_analyze"),
        ("goresym", "goresym_analyze"),
        ("rift", "rift_analyze"),
    )
    if sample_path and os.path.isfile(sample_path):
        for mkey, fn_name in extra_manifest_tools:
            if mkey in tools_raw or not tool_applies_to_format(mkey, fmt):
                continue
            cached_m = qs_cache.get(mkey)
            if isinstance(cached_m, dict) and not cached_m.get("error") and not cached_m.get("skipped"):
                res_m = dict(cached_m)
                res_m["_cached_from"] = "quick_scan"
            else:
                fn = getattr(_v2m, fn_name, None)
                if fn is None:
                    continue
                try:
                    if mkey in ("lief",):
                        res_m = fn(sample_path)
                    else:
                        wall = int((_v2m.TOOL_MANIFEST.get(mkey) or {}).get("timeout") or 60)
                        res_m = fn(sample_path, timeout=min(wall, 120))
                except Exception as exc:
                    res_m = {"skipped": True, "fail_open": True, "error": f"{type(exc).__name__}: {exc}"}
            if isinstance(res_m, dict):
                tools_raw[mkey] = res_m
                findings[f"checklist_{mkey}"] = res_m
                history.append({
                    "step": 0,
                    "tool": fn_name,
                    "args": {},
                    "reason": f"Manifest analyzer ({mkey})",
                    "result": res_m,
                    "error": None if not res_m.get("error") else res_m.get("error"),
                    "checklist": False,
                    "bootstrap": True,
                })

    # Seed CFF candidates from intake's cff_detect output so domain nodes &
    # deobfuscation see flagged flattened functions proactively.
    sid = str(session.get("session_id") or session.get("ghidra_session_id") or "")
    cff_cands = _load_cff_detector_candidates(sid, sha)
    if cff_cands:
        findings["cff_candidates"] = cff_cands
        tools_raw["cff_detect"] = {"ok": True, "count": len(cff_cands), "candidates": cff_cands}
        history.append({
            "step": 0,
            "tool": "cff_detect",
            "args": {"session_id": sid},
            "reason": "CFF dispatcher candidates detected during intake",
            "result": {"count": len(cff_cands), "candidates": cff_cands[:12]},
            "error": None,
            "checklist": False,
            "bootstrap": True,
        })

    # R1: ingest the WinRE detonation pack as deep-dive EVIDENCE.
    #
    # The stage order is now triage -> dynamic -> deep_dive (operator-approved
    # 2026-10-05), and this is the half that makes the reorder worth anything.
    # The pack used to be attached to the technical evidence pack at publish
    # time only, so it reached the report the human reads while deep_dive -- the
    # one agent that could have reasoned over it -- never saw it.
    #
    # Presence-gated: no pack, no change. The block corroborates static findings
    # and never overrides them (`static_yara_wins`), the same contract the
    # publish-time attachment already honoured.
    #
    # It has to REACH the agent. The first version computed the block, kept
    # `len(block)`, and discarded the text: `01-tools-raw.json` recorded 4200
    # chars and the log line said "ingested", while nothing in the prompt the
    # model reads contained a single observed domain -- so the reorder changed
    # nothing observable, and the artifact claimed otherwise. It is now appended
    # to `history` with the text in a field build_messages renders in full, and
    # added to the evidence pack so the report's grounding corpus sees it too.
    #
    # It is deliberately NOT added to `findings`: findings is serialised under a
    # 4000-char budget, so a real pack-sized block is always truncated away while
    # still shifting the truncation boundary and silently cutting 98 chars out of
    # some other finding. That is the bug class "presence-gated: no pack, no
    # change" is meant to prevent -- the prompt must be identical with no pack.
    winre_pack_ref = None
    try:
        from v2_lib import (
            dynamic_corroboration_enabled,
            format_flare_dynamic_evidence,
            load_dynamic_pack,
        )
    except Exception as _imp_exc:  # an import failure is recorded, never fatal
        findings["dynamic_corroboration"] = {"error": str(_imp_exc)[:200]}
    else:
        if dynamic_corroboration_enabled():
            try:
                context = require_execution_context(
                    sha, stage="deep_dive_agentic")
                pack = load_dynamic_pack(
                    sha, expected_run_id=context.get("run_id"))
                winre_pack_ref = pack
                block = format_flare_dynamic_evidence(pack) if pack else ""
                if block:
                    # The authoritative copy lives in history/tools_raw; findings
                    # gets only the pointer it needs, and nothing else.
                    findings["dynamic_corroboration"] = {
                        "pack_present": True,
                        "chars": len(block),
                        "authority": "corroborating-only",
                    }
                    history.append({
                        "step": len(history) + 1,
                        "tool": "winre_dynamic_pack",
                        "args": {"sha": sha},
                        "reason": "WinRE detonation pack observed before this dive",
                        "result": {"pack_present": True, "chars": len(block)},
                        "error": None,
                        # Rendered by build_messages under its own heading, NOT
                        # through the findings budget.
                        "evidence_text": block,
                    })
                    tools_raw["dynamic_corroboration"] = {
                        "pack_present": True,
                        "chars": len(block),
                        "authority": "corroborating-only",
                        "ingested_into": "history+evidence-pack",
                    }
                    print(
                        f"[deep_dive_agentic] dynamic pack ingested as "
                        f"evidence ({len(block)} chars into history, "
                        f"corroborating-only)",
                        flush=True,
                    )
                else:
                    # No pack / no observations: nothing is recorded, so the
                    # prompt stays byte-identical to a static-only run.
                    identity = pack if isinstance(pack, dict) else {}
                    tools_raw["dynamic_corroboration"] = {
                        "pack_present": False,
                        **({key: identity.get(key) for key in (
                            "identity_status", "expected_run_id",
                            "producer_run_id", "reason") if identity.get(key)}),
                    }
            except Exception as exc:  # never break the dive over a missing pack
                findings["dynamic_corroboration"] = {"error": str(exc)[:200]}
                history.append({
                    "step": len(history) + 1,
                    "tool": "winre_dynamic_pack",
                    "args": {"sha": sha},
                    "reason": "WinRE detonation pack was requested",
                    "result": None,
                    "error": f"ingest failed: {type(exc).__name__}: {exc}",
                })
                print(
                    f"[deep_dive_agentic] dynamic pack ingest failed "
                    f"({type(exc).__name__}: {exc}) - continuing with static "
                    f"only",
                    flush=True,
                )

    # Hydrate staged WinRE PE dumps + runtime leads from disk so the payload
    # feedback pass analyses every staged PE dump (bounded), never `.shc`/`.dmp`.
    try:
        _wrl_path = case_dir(sha) / "winre_runtime_leads.json"
        if _wrl_path.is_file():
            _wrl_doc = json.loads(_wrl_path.read_text(encoding="utf-8", errors="replace"))
            if isinstance(_wrl_doc, dict):
                findings.setdefault("winre_runtime_leads", _wrl_doc)
                _pe_dumps = [
                    d for d in (_wrl_doc.get("unpacked_pe_dumps")
                                or _wrl_doc.get("staged_dumps") or [])
                    if isinstance(d, dict)
                    and not d.get("is_shellcode")
                    and str(d.get("dump_kind") or "") not in {
                        "shellcode", "memory_minidump"}
                    and not str(d.get("relative_path") or d.get("path") or "")
                    .lower().endswith((".dmp", ".shc"))
                ]
                if _pe_dumps:
                    findings.setdefault("winre_unpacked_dumps", _pe_dumps)
    except Exception:
        pass

    # V5.16.5 - post-UPX second-pass on unpacked payload.
    # RC-90: this used to be gated on `upx -d` succeeding. When the classic
    # unpacker refuses (measured live on S2 f18d3493ba43: a modified UPX header
    # gave `upx_returncode=1`, `upx_ok=False`, `unpacked_path=None`) the
    # emulation unpacker STILL recovered a 131,832-byte payload -- and that
    # payload fed nothing: no capa, no floss, no malcat, no imports, no
    # decompilation. The report then described a wrapper with 3 imports while
    # the actual malware sat unanalysed in `unpack/`. Every successful unpack,
    # from ANY engine, is now a first-class analysis target.
    _run_payload_feedback_pass(
        upx_r=tools_raw.get("upx") if isinstance(tools_raw.get("upx"), dict) else {},
        findings=findings, tools_raw=tools_raw, history=history, sha=sha,
        winre_pack=winre_pack_ref)

    # Deterministic signal extractors (anti-analysis + dynamic-import-resolve).
    # Grounded evidence for the evasion/anti-analysis depth domain; never breaks
    # the run on failure. Full output persisted for audit.
    _seed_signal_extractors(history, findings, session, sha)

    # RC-90: the emulation unpacker runs inside the signal extractors above, so
    # its payload is only known AFTER they return. Feed it back here -- this is
    # the path that was silently orphaned before.
    _run_payload_feedback_pass(
        upx_r={}, findings=findings, tools_raw=tools_raw, history=history,
        sha=sha)

    # Deterministic packer checklist — gives the gate packed-context so
    # capa/floss incomplete on packer-flagged samples soft-fails (recorded,
    # never hidden) instead of blocking the pipeline.
    try:
        _cached_pk = qs_cache.get("packer")
        if (
            isinstance(_cached_pk, dict)
            and _cached_pk.get("ok")
            and not _cached_pk.get("error")
        ):
            packer_res = dict(_cached_pk)
            packer_res["_cached_from"] = "quick_scan"
            print("[deep_dive_agentic] checklist reuse packer from quick_scan cache", flush=True)
        else:
            packer_res = run_packer_scan(session.get("sample_path") or "")
        tools_raw["packer"] = packer_res
        findings["checklist_packer"] = packer_res
        history.append({
            "step": 0,
            "tool": "packer_scan",
            "args": {},
            "reason": "Deterministic packer checklist (packed-context for gate)",
            "result": {
                "label": packer_res.get("label"),
                "name": packer_res.get("name"),
                "score": packer_res.get("score"),
            },
            "error": packer_res.get("error"),
            "checklist": True,
        })
    except Exception as e:
        print(f"[deep_dive_agentic] packer scan warn: {e}", file=sys.stderr)

    # Format-aware gate (Speakeasy never required for .NET)
    gate = evaluate_tool_checklist(tools_raw)

    ev_dir = case_dir(sha) / "deep_dive"
    ev_dir.mkdir(parents=True, exist_ok=True)
    tools_raw = stamp_case_artifact(
        tools_raw, sha, "deep_dive/01-tools-raw.json")
    (ev_dir / "01-tools-raw.json").write_text(json.dumps(tools_raw, indent=2, default=str))
    (ev_dir / "01-tools-gate.json").write_text(json.dumps(gate, indent=2, default=str))
    if isinstance(tools_raw.get("upx_second_pass"), dict):
        (ev_dir / "01b-upx-second-pass.json").write_text(
            json.dumps(tools_raw["upx_second_pass"], indent=2, default=str)
        )
    # Same stage-tagged evidence pack as deep_dive_v2.
    # Pass every available tool result present in tools_raw whose key exists in
    # EvidenceAssembler.TOOL_CARDS (mapping r2_decomp -> r2) so Track 1 tools
    # (diec, lief, goresym, findcrypt, elf, ilspy, rift, pycdc, pdfid,
    # shellcode, revai_tools_iocs, etc.) are never dropped.
    try:
        from v2_lib import EvidenceAssembler as _EvAsm
        _known_cards = _EvAsm.TOOL_CARDS
    except Exception:
        _known_cards = {}
    tools_for_pack: dict = {"_format": fmt}
    for _tk, _tv in tools_raw.items():
        if _tk.startswith("_"):
            continue
        _card_key = "r2" if _tk == "r2_decomp" else _tk
        if (not _known_cards or _card_key in _known_cards) and _tv is not None:
            tools_for_pack[_card_key] = _tv
    # The WinRE detonation pack, when present. Adding it here (not to `findings`)
    # lets report verification ground a dynamic-observed value against a source
    # the reader can also see, and keeps the agent-facing path separate from the
    # grounding path.
    _dc = tools_raw.get("dynamic_corroboration")
    if isinstance(_dc, dict) and _dc.get("pack_present"):
        _ev_block = next(
            (str(h.get("evidence_text")) for h in reversed(history or [])
             if isinstance(h, dict) and h.get("evidence_text")),
            "",
        )
        if _ev_block:
            tools_for_pack["winre_dynamic"] = {
                "pack_present": True,
                "chars": _dc.get("chars"),
                "authority": "corroborating-only",
                "block": _ev_block,
            }
    pack = package_stage_evidence(
        "deep_dive", tools_for_pack, budget_chars=60000, sha=sha, persist=True,
        sample_format=fmt,
    )
    print(
        f"[deep_dive_agentic] checklist gate_ok={gate['ok']} "
        f"hard_failures={gate.get('hard_failures')} "
        f"evidence_pack_chars={len(pack)}",
        flush=True,
    )
    return history, findings, tools_raw, gate


def _history_has_sql_deep(history: list) -> bool:
    for h in history:
        if h.get("tool") in SQL_DEEP_TOOLS and _tool_call_ok(h):
            return True
    return False


# ── Agent-loop discipline (benchmark-inspired; env-gated, default ON) ──
# 1. budget warnings   REVAI_BUDGET_WARNINGS
# 2. redundant nudges  REVAI_REDUNDANT_NUDGE
# 3. hallucination chk REVAI_HALLUCINATION_CHECK
# 4. failure taxonomy  REVAI_FAILURE_TAXONOMY

def _loop_flag(name: str) -> bool:
    """Env-gated loop feature flag; defaults ON."""
    return os.environ.get(name, "1").strip().lower() in ("1", "true", "yes", "on")


def _budget_warning(step: int, max_steps: int) -> str | None:
    """Convergence nudge at half-budget and near-end (benchmark pattern)."""
    if not _loop_flag("REVAI_BUDGET_WARNINGS"):
        return None
    half = max(1, max_steps // 2)
    last_two = max(1, max_steps - 2)
    if step == half:
        return (
            f"BUDGET WARNING: half of your step budget used ({step}/{max_steps}). "
            f"Prioritize the highest-value evidence; stop exploratory queries."
        )
    if step == last_two:
        return (
            f"CRITICAL BUDGET: only {max_steps - step} step(s) left. "
            f"Prepare your final_answer NOW using the evidence collected so far."
        )
    return None


def _call_signature(tool_name: str, args: dict) -> str:
    """Stable signature for redundant-call detection."""
    try:
        return str(tool_name) + "::" + json.dumps(args or {}, sort_keys=True, default=str)
    except Exception:
        return str(tool_name) + "::" + repr(args)


def _call_with_tool_retry(registry, tool_name: str, tool_args: dict, session) -> dict:
    """G2 — transparent deterministic tool retry for the deep-dive loop.

    Retries TRANSIENT failures (timeout, MCP closed, connection loss) up to
    REVAI_TOOL_RETRIES (0 = off; scripted pins 0) BEFORE the LLM ever sees the
    error — saving an LLM round-trip + a step of budget. After the retry
    budget, the error reaches the LLM and the agent's own judgment takes over.
    Marks the result `retried` / `retry_count` / `first_error` for honest
    audit visibility. Used by BOTH engines (langgraph + custom).
    """
    max_retries = int(run_profile().get("tool_retries") or 0)
    result = registry.call(tool_name, tool_args, session)
    if max_retries <= 0:
        return result
    attempts = 0
    first_error = ""
    while attempts < max_retries and isinstance(result, dict) and is_transient_failure(
        str(result.get("error") or result.get("reason") or "")
    ):
        first_error = first_error or str(
            result.get("error") or result.get("reason") or ""
        )
        print(
            f"[deep_dive_agentic] transient tool failure -> retry "
            f"{attempts + 1}/{max_retries}: {tool_name} ({first_error[:120]})",
            flush=True,
        )
        result = registry.call(tool_name, tool_args, session)
        attempts += 1
    if attempts > 0 and isinstance(result, dict):
        result["retried"] = True
        result["retry_count"] = attempts
        result["first_error"] = first_error[:200]
    return result


_HALLUC_STOPWORDS = {
    "the", "a", "an", "and", "or", "of", "in", "on", "to", "for", "with",
    "is", "are", "was", "were", "by", "at", "from", "as", "it", "this",
    "that", "be", "has", "have", "had", "via", "using", "uses", "used",
    "not", "no", "but", "its", "into", "over", "than", "then", "there",
}


def _halluc_tokens(text: str) -> set:
    toks = re.findall(r"[a-z0-9_]{3,}", str(text or "").lower())
    return {t for t in toks if t not in _HALLUC_STOPWORDS}


def _unsupported_claims(candidate: dict, history: list, findings: dict) -> list:
    """key_evidence claims with no token overlap against collected evidence.

    Conservative: a claim is flagged only if NONE of its significant tokens
    appear anywhere in the serialized tool evidence. Returns flagged claims.
    """
    if not _loop_flag("REVAI_HALLUCINATION_CHECK"):
        return []
    evidence_blob = json.dumps(findings, default=str).lower()
    for h in history:
        if h.get("result") is not None:
            try:
                evidence_blob += " " + json.dumps(h.get("result"), default=str).lower()
            except Exception:
                evidence_blob += " " + str(h.get("result")).lower()
    claims = candidate.get("key_evidence") or candidate.get("evidence") or []
    if isinstance(claims, str):
        claims = [claims]
    flagged = []
    for c in claims:
        if not isinstance(c, str):
            c = json.dumps(c, default=str)
        toks = _halluc_tokens(c)
        if not toks:
            continue
        if not any(t in evidence_blob for t in toks):
            flagged.append(c)
    return flagged


def _classify_failures(history: list, final_answer: dict, *,
                       checklist_ok: bool, sql_ok: bool, fa_ok: bool) -> dict:
    """Post-run failure taxonomy (benchmark 6 buckets)."""
    if not _loop_flag("REVAI_FAILURE_TAXONOMY"):
        return {}
    buckets = {
        "json_format_violation": 0,
        "tool_misuse": 0,
        "early_termination": 0,
        "api_hallucination": 0,
        "byte_level_reasoning": 0,
        "control_flow_misinterpretation": 0,
    }
    for h in history:
        err = str(h.get("error") or "")
        if not err:
            continue
        low = err.lower()
        if "planner failed" in low or "json" in low or "no actions" in low:
            buckets["json_format_violation"] += 1
        elif "invalid tool_call" in low or "unknown action" in low:
            buckets["tool_misuse"] += 1
        elif "redundant" in low:
            buckets["tool_misuse"] += 1
        elif "hallucination" in low:
            buckets["api_hallucination"] += 1
    if not fa_ok:
        buckets["early_termination"] += 1
    blob = (
        str((final_answer or {}).get("verdict") or "") + " "
        + str((final_answer or {}).get("summary") or "")
    ).lower()
    if "syscall" in blob or "opcode" in blob or "shellcode" in blob:
        buckets["byte_level_reasoning"] += 1
    if "dispatcher" in blob or "control flow" in blob or "flatten" in blob or "opaque" in blob:
        buckets["control_flow_misinterpretation"] += 1
    active = {k: v for k, v in buckets.items() if v > 0}
    return {
        "counts": buckets,
        "active": active,
        "primary": max(active, key=lambda k: active[k]) if active else None,
        "clean": not active,
    }


def _full_graph_max_steps() -> int:
    """The step budget for the RC-53 domain-graph deep-dive phase.

    Mirrors depth_agent's full-profile default (16 steps per pass across the
    domain nodes); an explicit REVAI_DEEP_DIVE_GRAPH_MAX_STEPS wins.
    """
    raw = os.environ.get("REVAI_DEEP_DIVE_GRAPH_MAX_STEPS", "").strip()
    try:
        val = int(raw)
        if val > 0:
            return val
    except ValueError:
        pass
    return 16


def _custom_loop_body(sha: str, max_steps: int = MAX_STEPS) -> dict:
    """JSON planner custom loop (stopgap / fallback)."""
    session = load_session(sha)
    file_type = session.get("file_type", {}).get("format", "unknown")
    intake_validation = load_intake_validation(sha)
    source_decisions = intake_validation.get("source_decisions", {})

    registry = ToolRegistry()
    tool_list = [f"- {name}: {desc}" for name, desc in TOOL_DESCRIPTIONS.items()]

    history, findings, tools_raw, tool_gate = _run_standard_checklist(registry, session, sha)
    final_answer = None
    checklist_ok = bool(tool_gate.get("ok"))

    # Analyst steering (#47/#13): read ONCE and record it as an artifact, the
    # same way quick_scan does, so the report can cite the direction the deep
    # dive actually saw rather than one it never received.
    _steering = ""
    try:
        from steering import effective_steering_note, record_steering
        _steering = effective_steering_note(case_dir(sha)) or ""
        if _steering:
            record_steering(case_dir(sha), _steering)
    except Exception:
        _steering = ""

    # flash = agentic planner loop; Pro = final verdict / validation
    planner_model = get_planner_model()
    verdict_model = get_verdict_model()

    def _seed_sql_deep(step_tag: int) -> bool:
        """Ensure ≥1 SQL/decompile observation before planner loop / final."""
        if _history_has_sql_deep(history):
            return True
        ghidra_sid = session.get("ghidra_session_id") or session.get("session_id")
        ida_sid = session.get("ida_session_id")
        seeds = []
        if ghidra_sid:
            seeds.append((
                "ghidra_query",
                {
                    "sql": "SELECT name, addr, size FROM funcs ORDER BY size DESC LIMIT 25",
                    "max_rows": 25,
                },
            ))
            seeds.append((
                "ghidra_decompile",
                {"address": None},  # registry may pick largest; if fails try query-only
            ))
        if ida_sid:
            seeds.append((
                "ida_query",
                {
                    "sql": "SELECT name, addr, size FROM funcs ORDER BY size DESC LIMIT 25",
                    "max_rows": 25,
                },
            ))
        for tool_name, args in seeds:
            # Skip decompile seed if no address — use query-only path
            if tool_name == "ghidra_decompile" and not args.get("address"):
                continue
            print(f"[deep_dive_agentic] SQL seed: {tool_name}", flush=True)
            result = registry.call(tool_name, args, session)
            entry = {
                "step": step_tag,
                "tool": tool_name,
                "args": args,
                "reason": "Auto SQL/decompile seed for large-mode deep RE gate",
                "result": result,
                "error": result.get("error") if isinstance(result, dict) else None,
                "auto_sql": True,
            }
            history.append(entry)
            findings[f"auto_{tool_name}_{step_tag}"] = result
            if _tool_call_ok(entry):
                return True
        return _history_has_sql_deep(history)

    # Seed SQL immediately after checklist so planner is not the only path to sql_ok
    if checklist_ok and not _history_has_sql_deep(history):
        _seed_sql_deep(0)

    # RC-53 (plan #20, 2026-11-07): the flat ReAct planner loop can be
    # REPLACED by the domain-node graph (the #26 depth substrate,
    # agentic_langgraph.run_langgraph_deep_dive) — one bounded tool-calling
    # node per capability domain instead of one flat loop.
    # RC-97/A4 (2026-11-21, operator-approved holistic plan): the domain
    # phase is now the DEFAULT — region-level understanding is part of every
    # deep dive, not an opt-in validation exercise. An explicit OFF
    # (`REVAI_DEEP_DIVE_GRAPH=0`) restores the flat loop, and a failed graph
    # pass still falls back to it — a stated failure must not cost the whole
    # deep dive. When the graph pass runs, its per-domain determinations and
    # history merge into this run's findings and the planner loop is skipped
    # (the domain graph IS the investigation); the final-verdict step below
    # still runs and reads the merged record.
    domain_phase_done = False
    if os.environ.get("REVAI_DEEP_DIVE_GRAPH", "1").strip().lower() in (
            "1", "true", "yes", "on"):
        # 2026-11-07 review (B6): the langgraph branch forces the domain
        # mode on; the custom branch must too, or custom+flag ran a complete
        # FLAT langgraph dive (no domain_graph in findings), logged the
        # fallback and then ran the planner loop anyway — doubled LLM cost,
        # no domain structure. setdefault: an operator's explicit value wins.
        os.environ.setdefault("REVAI_DOMAIN_GRAPH", "1")
        os.environ.setdefault("REVAI_DOMAIN_STEP_BUDGET", "12")
        try:
            from agentic_langgraph import run_langgraph_deep_dive
            _graph_steps = _full_graph_max_steps()
            print(f"[deep_dive_agentic] RC-53 domain-graph phase "
                  f"(REVAI_DEEP_DIVE_GRAPH=1, steps={_graph_steps})",
                  flush=True)
            dom = run_langgraph_deep_dive(sha, max_steps=_graph_steps) or {}
            _dg = (dom.get("findings") or {}).get("domain_graph") or {}
            if _dg.get("domains"):
                findings["domain_graph"] = _dg
                findings["domain_findings"] = str(
                    (dom.get("findings") or {}).get("domain_findings") or "")
                history.extend([h for h in (dom.get("history") or [])
                                if str(h.get("tool") or "").startswith("domain:")])
                domain_phase_done = True
                print(f"[deep_dive_agentic] domain-graph phase merged: "
                      f"{len(_dg.get('domains') or {})} domains", flush=True)
            else:
                print("[deep_dive_agentic] domain-graph phase produced no "
                      "domain record; falling back to the flat planner loop",
                      flush=True)
        except Exception as exc:  # noqa: BLE001
            print(f"[deep_dive_agentic] domain-graph phase failed "
                  f"({type(exc).__name__}: {exc}); falling back to the flat "
                  "planner loop", flush=True)

    planner_failures = 0
    seen_signatures: set = set()
    redundant_calls = 0
    hallucination_corrected = False
    for step in range(1, max_steps + 1):
        if domain_phase_done:
            break
        sql_ok = _history_has_sql_deep(history)
        messages = build_messages(
            session, step, max_steps, history, findings, source_decisions, tool_list, file_type,
            checklist_ok=checklist_ok, sql_ok=sql_ok, steering=_steering,
        )
        # Feature 1: budget convergence warning (benchmark pattern)
        _bw = _budget_warning(step, max_steps)
        if _bw:
            messages[1]["content"] += "\n\n" + _bw
            print(f"[deep_dive_agentic] budget warning at step {step}/{max_steps}", flush=True)
        try:
            resp = llm_judge(messages[1]["content"], model=planner_model)
            content = resp["choices"][0]["message"]["content"]
            data = _extract_json_object(content)
        except Exception as e:
            planner_failures += 1
            history.append({"step": step, "error": f"planner failed: {e}"})
            # Stopgap: do not abort the whole loop on one bad JSON blob.
            if planner_failures >= 3:
                break
            continue

        actions = _normalize_actions(data)
        if not actions:
            # Nested final_answer without actions
            coerced = _coerce_final_answer(data)
            if coerced:
                actions = [{"type": "final_answer", **coerced}]
            else:
                history.append({"step": step, "error": "no actions returned"})
                planner_failures += 1
                if planner_failures >= 3:
                    break
                continue

        # Reject final until checklist green + ≥1 SQL/decompile tool.
        wants_final = any((a.get("type") or a.get("action")) == "final_answer" for a in actions)
        sql_ok = _history_has_sql_deep(history)
        if wants_final and (not checklist_ok or not sql_ok):
            history.append({
                "step": step,
                "error": (
                    f"LLM tried final_answer too early "
                    f"(checklist_ok={checklist_ok}, sql_ok={sql_ok}); "
                    f"need full TOOL_MANIFEST checklist + ≥1 ghidra/ida SQL or decompile"
                ),
            })
            # Auto-run a seed SQL query once if checklist is ok but SQL missing.
            if checklist_ok and not sql_ok:
                _seed_sql_deep(step)
            continue

        # Execute all tool calls, collect observations
        for action in actions:
            action_type = action.get("type") or action.get("action")
            if action_type == "final_answer":
                candidate = _coerce_final_answer(action) or {
                    "verdict": action.get("verdict"),
                    "confidence": action.get("confidence"),
                    "summary": action.get("summary", ""),
                    "key_evidence": action.get("key_evidence", action.get("evidence", [])),
                    "reasoning": data.get("reasoning", ""),
                }
                if not _final_answer_complete(candidate):
                    history.append({
                        "step": step,
                        "error": "final_answer missing verdict/summary — prompting again",
                    })
                    break
                # Feature 3: hallucination check — claims must have tool evidence
                unsupported = _unsupported_claims(candidate, history, findings)
                if unsupported and not hallucination_corrected:
                    hallucination_corrected = True
                    history.append({
                        "step": step,
                        "error": (
                            "final_answer rejected (hallucination check): no tool evidence for: "
                            + "; ".join(str(u)[:80] for u in unsupported[:3])
                            + " — gather evidence or drop these claims, then resubmit."
                        ),
                    })
                    print(
                        f"[deep_dive_agentic] HALLUCINATION CHECK rejected final_answer "
                        f"({len(unsupported)} unsupported claim(s)); 1 correction turn granted",
                        flush=True,
                    )
                    # do not break — give the planner one correction turn
                else:
                    final_answer = candidate
                    break
                continue
            if action_type != "tool_call":
                history.append({"step": step, "error": f"unknown action type: {action_type}"})
                continue

            tool_name = action.get("tool")
            tool_args = action.get("args") or {}
            reason = action.get("reason", "")
            if not tool_name or tool_name not in registry.tools:
                history.append({
                    "step": step,
                    "error": f"invalid tool_call: tool={tool_name!r}",
                })
                continue

            print(f"[deep_dive_agentic] step {step}: {tool_name} -> {reason}", flush=True)

            # Feature 2: redundant-call detection (benchmark pattern)
            _sig = _call_signature(tool_name, tool_args)
            if _loop_flag("REVAI_REDUNDANT_NUDGE") and _sig in seen_signatures:
                redundant_calls += 1
                history.append({
                    "step": step,
                    "tool": tool_name,
                    "args": tool_args,
                    "error": (
                        "redundant tool call (identical to a previous call) — "
                        "analyze the output you already have or move on"
                    ),
                })
                print(
                    f"[deep_dive_agentic] step {step}: REDUNDANT {tool_name} skipped "
                    f"(total redundant={redundant_calls})",
                    flush=True,
                )
                continue
            seen_signatures.add(_sig)

            result = _call_with_tool_retry(registry, tool_name, tool_args, session)
            history.append({
                "step": step,
                "tool": tool_name,
                "args": tool_args,
                "reason": reason,
                "result": result,
                "error": result.get("error") if isinstance(result, dict) else None,
            })
            findings[f"{tool_name}_{step}"] = result

        if final_answer:
            break

    sql_ok = _history_has_sql_deep(history)
    if not final_answer:
        messages = build_messages(
            session, max_steps, max_steps, history, findings, source_decisions, tool_list, file_type,
            checklist_ok=checklist_ok, sql_ok=sql_ok, steering=_steering,
        )
        messages[1]["content"] += (
            "\n\nYou have used all steps. Return ONLY a flat JSON object with "
            "keys: verdict, confidence, summary, key_evidence (list of strings). "
            "Do NOT wrap in actions/reasoning."
        )
        try:
            resp = llm_judge(messages[1]["content"], model=verdict_model)
            raw = _extract_json_object(resp["choices"][0]["message"]["content"])
            final_answer = _coerce_final_answer(raw) or raw
        except Exception as e:
            final_answer = {
                "verdict": "unknown",
                "confidence": 0,
                "summary": f"Agentic loop failed: {e}",
                "source": "error",
            }

    final_answer = _complete_final_answer_retry(
        final_answer, findings, verdict_model, label="custom"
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
        engine="custom",
        redundant_calls=redundant_calls,
    )


def _finalize_agentic_result(
    *,
    sha: str,
    session: dict,
    history: list,
    findings: dict,
    tools_raw: dict,
    tool_gate: dict,
    checklist_ok: bool,
    sql_ok: bool,
    final_answer: dict | None,
    planner_model: str,
    verdict_model: str,
    intake_validation: dict,
    engine: str,
    redundant_calls: int = 0,
) -> dict:
    succ = _count_successful_tool_calls(history)
    succ_extra = _count_successful_tool_calls(history, non_bootstrap_only=True)
    final_answer = _coerce_final_answer(final_answer) or (final_answer or {})
    fa_ok = _final_answer_complete(final_answer)
    incomplete = not checklist_ok or not fa_ok
    reasons = []
    if not checklist_ok:
        reasons.append("checklist")
    if not sql_ok:
        reasons.append("sql_deep")
    if not fa_ok:
        reasons.append("final_answer_incomplete")
    if incomplete:
        final_answer["verdict"] = final_answer.get("verdict") or "unknown"
        if not (final_answer.get("summary") or "").strip():
            final_answer["summary"] = (
                "Incomplete agentic deep dive — " + (", ".join(reasons) or "unknown gate")
            )
        final_answer["confidence"] = min(_confidence_final(final_answer.get("confidence"), incomplete=True), 40)
        final_answer["summary"] = (
            f"{final_answer.get('summary')} "
            f"[INCOMPLETE: checklist_ok={checklist_ok}, sql_ok={sql_ok}, "
            f"final_ok={fa_ok}, reasons={reasons}, total_ok={succ}, "
            f"hard_failures={tool_gate.get('hard_failures')}]"
        ).strip()
        final_answer["incomplete_tooling"] = True
    else:
        final_answer["incomplete_tooling"] = False
    final_answer["successful_tool_calls"] = succ
    final_answer["successful_non_bootstrap_tools"] = succ_extra
    final_answer["tool_gate"] = tool_gate
    final_answer["checklist_ok"] = checklist_ok
    final_answer["sql_deep_ok"] = sql_ok
    # Honest SQL accounting: an ATTEMPTED SQL/decompile call that failed on
    # infrastructure (ghidrasql server died, no IDA binary, format unsupported)
    # is not an agent skip — record it so the gate can distinguish "SQL broken
    # for this sample" from "agent skipped deep analysis".
    _sql_attempts = [
        h for h in history
        if h.get("tool") in SQL_DEEP_TOOLS
    ]
    _sql_ok_calls = [h for h in _sql_attempts if _tool_call_ok(h)]
    final_answer["sql_deep_attempted"] = bool(_sql_attempts)
    final_answer["sql_deep_succeeded_calls"] = len(_sql_ok_calls)
    if _sql_attempts and not _sql_ok_calls:
        _last = _sql_attempts[-1]
        _reason = str(_last.get("error") or "")
        if "ghidrasql server" in _reason or "died" in _reason or "startup" in _reason:
            final_answer["sql_deep_unavailable"] = "ghidrasql_server_died"
        elif "idasql" in _reason or "No such file" in _reason:
            final_answer["sql_deep_unavailable"] = "idasql_missing"
        else:
            final_answer["sql_deep_unavailable"] = "sql_failed"
        final_answer["sql_deep_fail_reason"] = _reason[:200]
    elif not _sql_attempts:
        final_answer["sql_deep_unavailable"] = "not_attempted"
    final_answer["tools_raw_keys"] = [k for k in tools_raw.keys() if not k.startswith("_")]
    final_answer["confidence"] = _confidence_final(final_answer.get("confidence"), incomplete=bool(incomplete))
    final_answer["source"] = "deep_dive_agentic"
    final_answer["engine"] = engine
    final_answer["planner_model"] = planner_model
    final_answer["verdict_model"] = verdict_model
    final_answer["steps_used"] = len(history)
    final_answer["history"] = history
    final_answer["findings"] = findings
    final_answer["intake_validation"] = intake_validation
    # Feature 2/4: loop-discipline metrics (benchmark-inspired)
    final_answer["redundant_calls"] = redundant_calls
    final_answer["failure_taxonomy"] = _classify_failures(
        history, final_answer,
        checklist_ok=checklist_ok, sql_ok=sql_ok, fa_ok=fa_ok,
    )

    # --- Post-analysis deobfuscation pass (conditional) ---
    # If ENABLE_DEOBFUSCATION_PASS=1, scan LLM analysis for CFF/MBA claims
    # and verify them via Z3/angr. Same pattern as the legacy deterministic deep dive.
    if os.environ.get("ENABLE_DEOBFUSCATION_PASS", "0") == "1" and not incomplete:
        try:
            import re as _re
            _iza, _iza_err = _load_deobfuscation_module()
            if _iza is None:
                raise RuntimeError(_iza_err)
            _iza.ENABLE_DEOBFUSCATION_PASS_DEFAULT = True
            _analysis_text = json.dumps(final_answer, default=str).lower()
            _cff_results = None
            _z3_results = None
            _prior_angr = any(
                isinstance(h, dict) and h.get("tool") == "angr_analyze" and not h.get("error")
                for h in history
            )
            if (
                not _prior_angr
                and (
                    findings.get("cff_candidates")
                    or "dispatcher" in _analysis_text
                    or "control flow flat" in _analysis_text
                    or "cff" in _analysis_text
                )
            ):
                _cff_results = _iza.invoke_z3_or_angr("cff_dispatcher", session["sample_path"], timeout=120)
                final_answer["cff_results"] = _cff_results
                print(f"[deep_dive_agentic] cff_deflatten: {_cff_results.get('result')} ({_cff_results.get('duration_s', 0):.1f}s)", flush=True)
            _mba_match = _re.search(
                r"([\w\s\^\&\|\+\-\*\(\)]{3,80}\s*==\s*[\w\s\^\&\|\+\-\*\(\)]{3,80})",
                _analysis_text,
            )
            if _mba_match and ("mba" in _analysis_text or "obfusc" in _analysis_text or "opaque" in _analysis_text):
                _z3_results = _iza.invoke_z3_or_angr("mba_identity", session["sample_path"], timeout=30, claim_text=_mba_match.group(1).strip())
                final_answer["z3_results"] = _z3_results
                print(f"[deep_dive_agentic] Z3: {_z3_results.get('result')} ({_z3_results.get('duration_s', 0):.2f}s)", flush=True)
        except Exception as _deob_err:
            print(f"[deep_dive_agentic] deobfuscation hook error: {type(_deob_err).__name__}: {_deob_err}", flush=True)
            final_answer["deobfuscation_error"] = f"{type(_deob_err).__name__}: {_deob_err}"

    # Verdict calibration (plan #5, keygenme findings) — SYMMETRIC (2026-08-07):
    # ceiling: malicious without behavioral-intent evidence -> suspicious;
    # floor: benign/legitimate WITH behavioral-intent evidence -> suspicious.
    # Applied BEFORE writes so agentic_deep_dive.json AND 05-deep-dive.json
    # both carry the calibrated verdict (audit reads 05-deep-dive.json).
    # The calibration gate must read EVIDENCE, not the agent's own API-lookup
    # definitions -- see calibration_evidence_text. A packer-only sample stayed
    # `malicious` because looking up CreateRemoteThread satisfied the intent scan.
    _dd_ev = calibration_evidence_text(
        final_answer.get("summary"),
        final_answer.get("key_evidence"),
        {k: v for k, v in list((findings or {}).items())[:50]},
        [h.get("tool") for h in history],
    )
    final_answer = calibrate_verdict(final_answer, _dd_ev)

    # Depth protocol (plan #7) — ONE bounded correction turn, engine-agnostic:
    # if the summary (audit surface: summary + key_evidence, NO findings blob)
    # misses capability domains, ask the LLM once to extend it before writing.
    # Mirrors the hallucination-check pattern; a still-incomplete summary is
    # recorded and the audit fails honestly.
    _cov = evaluate_deep_coverage({
        "summary": final_answer.get("summary", ""),
        "key_evidence": final_answer.get("key_evidence") or [],
    })
    if _cov.get("missing"):
        _cov_msg = (
            f"Your deep-dive summary does not address these capability domains: "
            + ", ".join(_cov["missing"])
            + ". Write ONLY additional coverage sentences for the missing "
            "domains: for each, cite observed evidence (tool/SQL sources) or "
            "explicitly state 'not observed'. Do NOT restate or drop anything "
            "already in the summary. Return the SAME flat JSON shape with the "
            "full summary field (original text + your additions)."
        )
        _orig_sum = str(final_answer.get("summary") or "")
        try:
            # Bounded protocol repair (2026-08-12, svchost-class): the ONE
            # correction turn can return nothing usable (provider abort) or an
            # empty rewrite. Fixed small re-attempt cap, UNGATED — this is the
            # same family as the hallucination-check correction turn and the
            # publish completeness nudges: a quality-gate repair inside the
            # finalize protocol, NOT part of the REVAI_STAGE_RETRIES /
            # REVAI_TOOL_RETRIES retry contract (which covers stage re-runs and
            # tool executions; this turn re-executes neither).
            _max_attempts = 3
            _new_sum = ""
            _tries = 0
            for _tries in range(1, _max_attempts + 1):
                try:
                    _resp = llm_judge(
                        _cov_msg
                        + "\n\nCurrent summary:\n"
                        + _orig_sum[:2000],
                        model=verdict_model,
                    )
                    _raw = _extract_json_object(_resp["choices"][0]["message"]["content"])
                    _fixed = _coerce_final_answer(_raw) or _raw
                    _cand = str(_fixed.get("summary") or _fixed.get("fixed_summary") or "")
                    if _cand.strip():
                        _new_sum = _cand
                        break
                    print(
                        f"[deep_dive_agentic] depth correction attempt {_tries} "
                        f"returned empty; retrying",
                        flush=True,
                    )
                except Exception as _cov_try_err:
                    print(
                        f"[deep_dive_agentic] depth correction attempt {_tries} "
                        f"error: {_cov_try_err}",
                        flush=True,
                    )
            # MERGE, don't replace (full-campaign finding 2026-08-08): the LLM
            # "rewrite" often DROPS domains the original summary already
            # covered (mespinoza_mid: imports coverage lost in correction).
            # The merged summary = original + whatever new coverage the
            # correction produced that the original lacked.
            _merged = _orig_sum
            if _new_sum.strip():
                _cov_new = evaluate_deep_coverage({
                    "summary": _new_sum,
                    "key_evidence": final_answer.get("key_evidence") or [],
                })
                if _cov_new.get("ok"):
                    _merged = _new_sum.strip()
                else:
                    # Partial fix: append only the missing-domain coverage
                    # sentences from the correction (fall back to appending
                    # the correction text, never dropping original claims).
                    _miss = _cov_new.get("missing") or []
                    for dom in (_cov.get("missing") or []):
                        if dom not in _miss:
                            # domain was covered by the correction -> append its
                            # sentences from the corrected summary
                            _sent = _extract_domain_sentences(_new_sum, dom)
                            if _sent:
                                _merged += "\n" + _sent
                    if _merged == _orig_sum:
                        _merged = _orig_sum + "\n" + _new_sum[:1500]
            final_answer["summary"] = _merged.strip()
            final_answer["depth_coverage_missing_before"] = _cov["missing"]
            final_answer["depth_coverage_correction_attempts"] = _tries or _max_attempts
            # Honest flag: corrected=True ONLY when the summary actually
            # changed (vs_780d28e3 finding 2026-08-08: a correction turn that
            # returns nothing usable was previously marked corrected=True with
            # the thin summary unchanged).
            _changed = final_answer["summary"] != _orig_sum.strip()
            final_answer["depth_coverage_corrected"] = _changed
            if not _changed:
                final_answer["depth_coverage_correction_empty"] = True
                print(
                    f"[deep_dive_agentic] DEPTH PROTOCOL correction produced "
                    f"no usable change after {_tries or _max_attempts} attempt(s); keeping "
                    f"original summary (honest fail)",
                    flush=True,
                )
            print(
                f"[deep_dive_agentic] DEPTH PROTOCOL correction turn applied "
                f"(was missing {len(_cov['missing'])} domain(s)); re-checking",
                flush=True,
            )
            _cov2 = evaluate_deep_coverage({
                "summary": final_answer.get("summary", ""),
                "key_evidence": final_answer.get("key_evidence") or [],
            })
            final_answer["depth_coverage"] = _cov2.get("ok")
            if _cov2.get("missing"):
                final_answer["depth_coverage_still_missing"] = _cov2["missing"]
        except Exception as _cov_err:
            print(f"[deep_dive_agentic] depth correction turn error: {_cov_err}", flush=True)
            final_answer["depth_coverage_corrected"] = False
        if "depth_coverage" not in final_answer:
            final_answer["depth_coverage"] = False
            final_answer["depth_coverage_missing"] = _cov["missing"]

    ev_dir = case_dir(sha) / "deep_dive"
    ev_dir.mkdir(parents=True, exist_ok=True)
    _dom_text = str((findings or {}).get("domain_findings") or "").strip()
    if _dom_text:
        (ev_dir / "domain-findings.md").write_text(
            "# Domain Graph Findings\n\n" + _dom_text + "\n",
            encoding="utf-8",
        )
    final_answer = stamp_case_artifact(
        final_answer, sha, "deep_dive/agentic_deep_dive.json")
    (ev_dir / "agentic_deep_dive.json").write_text(json.dumps(final_answer, indent=2, default=str))
    compat = {
        "source": "deep_dive_agentic",
        "engine": engine,
        "verdict": final_answer.get("verdict"),
        "confidence": final_answer.get("confidence"),
        "summary": final_answer.get("summary"),
        "key_evidence": final_answer.get("key_evidence") or [],
        "incomplete_tooling": bool(final_answer.get("incomplete_tooling")),
        "successful_tool_calls": final_answer.get("successful_tool_calls"),
        "successful_non_bootstrap_tools": final_answer.get("successful_non_bootstrap_tools"),
        "checklist_ok": checklist_ok,
        "sql_deep_ok": sql_ok,
        "tool_gate": tool_gate,
        "depth_coverage": final_answer.get("depth_coverage"),
    }
    compat = stamp_case_artifact(compat, sha, "deep_dive/05-deep-dive.json")
    (ev_dir / "05-deep-dive.json").write_text(json.dumps(compat, indent=2, default=str))
    print(f"[deep_dive_agentic] engine={engine} -> {ev_dir / 'agentic_deep_dive.json'}", flush=True)
    print(f"[deep_dive_agentic] -> {ev_dir / '05-deep-dive.json'}", flush=True)
    return final_answer


def _run_custom_engine(sha: str, max_steps: int) -> dict:
    """Entry used when REVAI_AGENTIC_ENGINE=custom (or langgraph fallback)."""
    return _agentic_deep_dive_custom(sha, max_steps=max_steps)


def langgraph_helpers() -> dict:
    """The shared helper/registry dict the LangGraph engine needs.

    Extracted so the depth-full profile (#26) can drive the SAME domain-node
    substrate (`run_langgraph_deep_dive`) instead of a second copy of this
    wiring. One definition: a dict built in two places drifts, and the drift
    would surface as a domain path that silently falls back to the flat
    engine (`domain path unavailable`) in exactly one of the two callers.
    """
    return {
        "ToolRegistry": ToolRegistry,
        "CHECKLIST_PE": CHECKLIST_PE,
        "SQL_DEEP_TOOLS": SQL_DEEP_TOOLS,
        "_run_standard_checklist": _run_standard_checklist,
        "_history_has_sql_deep": _history_has_sql_deep,
        "_tool_call_ok": _tool_call_ok,
        "_coerce_final_answer": _coerce_final_answer,
        "_final_answer_complete": _final_answer_complete,
        "_complete_final_answer_retry": _complete_final_answer_retry,
        "_finalize_agentic_result": _finalize_agentic_result,
        "_normalize_confidence": _normalize_confidence,
        # agent-loop discipline helpers (shared with custom engine)
        "_loop_flag": _loop_flag,
        "_call_signature": _call_signature,
        "_call_with_tool_retry": _call_with_tool_retry,
        "_unsupported_claims": _unsupported_claims,
        "GHIDRA_SCHEMA": GHIDRA_SCHEMA,
        "IDA_SCHEMA": IDA_SCHEMA,
        "load_intake_validation": load_intake_validation,
        "MAX_TOOL_RESULT_CHARS": MAX_TOOL_RESULT_CHARS,
        "MAX_CODE_TOOL_RESULT_CHARS": MAX_CODE_TOOL_RESULT_CHARS,
        "CODE_INSPECTION_TOOLS": CODE_INSPECTION_TOOLS,
    }


def agentic_deep_dive(sha: str, max_steps: int = MAX_STEPS) -> dict:
    engine = (os.environ.get("REVAI_AGENTIC_ENGINE") or "langgraph").strip().lower()
    if engine == "custom":
        raise ValueError("REVAI_AGENTIC_ENGINE=custom was retired in v2.0.0; use langgraph")
    if engine != "langgraph":
        print(f"[deep_dive_agentic] unknown engine={engine!r}; using langgraph", flush=True)
        engine = "langgraph"

    if True:
        # RC-53 (plan #20): REVAI_DEEP_DIVE_GRAPH=1 switches this dive to the
        # DOMAIN-NODE mode of the SAME substrate — agentic_langgraph already
        # implements the domain graph behind REVAI_DOMAIN_GRAPH (the #26
        # depth run proved it live: one bounded tool-calling node per
        # capability domain, statuses with citations, the record landing in
        # findings.domain_graph where build_capability_coverage reads it).
        # Forcing the mode here means the production langgraph path gets the
        # named-domain structure without a second engine. setdefault: an
        # operator's explicit REVAI_DOMAIN_GRAPH value still wins.
        # RC-97/A4: the domain phase is the DEFAULT on BOTH engine paths —
        # the custom loop's gate AND this langgraph gate (RC-53's B6 lesson:
        # two gates for one flag drift when only one is flipped). An explicit
        # REVAI_DEEP_DIVE_GRAPH=0 restores the flat dive on either path.
        if os.environ.get("REVAI_DEEP_DIVE_GRAPH", "1").strip().lower() in (
                "1", "true", "yes", "on"):
            os.environ.setdefault("REVAI_DOMAIN_GRAPH", "1")
            os.environ.setdefault("REVAI_DOMAIN_STEP_BUDGET", "12")
            print("[deep_dive_agentic] RC-53: REVAI_DOMAIN_GRAPH forced on "
                  "(REVAI_DEEP_DIVE_GRAPH=1) — the dive runs the domain-node "
                  "graph", flush=True)
        from agentic_langgraph import run_langgraph_deep_dive  # type: ignore

        print("[deep_dive_agentic] engine=langgraph", flush=True)
        try:
            return run_langgraph_deep_dive(
                sha,
                max_steps=max_steps,
                # inject shared helpers / registry from this module
                helpers=langgraph_helpers(),
            )
        except Exception as e:
            print(
                f"[deep_dive_agentic] langgraph failed ({type(e).__name__}: {e}); "
                "failing fast (retired custom engine fallback removed)",
                flush=True,
            )
            raise


def _agentic_deep_dive_custom(sha: str, max_steps: int = MAX_STEPS) -> dict:
    # Preserve prior function body under a new name — agentic_deep_dive now dispatches.
    # The custom loop implementation lives in the renamed body above via call chain:
    return _custom_loop_body(sha, max_steps)


def main():
    env_info = ensure_pipeline_runtime_env()
    print(f"[deep_dive_agentic] runtime env: model={os.environ.get('REVAI_LLM_MODEL', '')}", flush=True)
    ap = argparse.ArgumentParser()
    ap.add_argument("sha256")
    ap.add_argument("--max-steps", type=int, default=MAX_STEPS)
    ap.add_argument(
        "--engine",
        choices=("langgraph",),
        default=None,
        help="Override REVAI_AGENTIC_ENGINE (default: langgraph)",
    )
    args = ap.parse_args()
    if args.engine:
        os.environ["REVAI_AGENTIC_ENGINE"] = args.engine
    result = agentic_deep_dive(args.sha256, max_steps=args.max_steps)
    print(json.dumps({k: result[k] for k in ("verdict", "confidence", "summary", "engine") if k in result}, indent=2))
    if result.get("incomplete_tooling"):
        sys.exit(1)


if __name__ == "__main__":
    main()
