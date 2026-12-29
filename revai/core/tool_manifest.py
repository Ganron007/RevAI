"""revai/core/tool_manifest.py — TOOL_MANIFEST, tool runners & malcat_analyze."""
from __future__ import annotations

#!/usr/bin/env python3
"""
v2_lib.py — shared helpers for pipeline agents and MCP façades on REMnux.

Session registry, audit logging, ghidra/ida SQL clients, subprocess tools
(capa, floss, yara), malcat_analyze façade, ghidra_decompile helper.
"""


import base64
import csv
import hashlib
import json
import os
import random
import re
import shutil
import time
import subprocess
import threading
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlsplit

# Imported at module level, not lazily: `run_packer_scan` was referenced in the
# packed-stub acceptance path (line ~4113) without ever being imported here, so
# the call raised NameError and the surrounding `except Exception` swallowed it.
# The effect was silent -- a packed stub could never be recognised as
# `packed_stub`, so it fell through to the Mandiant CLI that errors on
# intentionally-corrupt packed headers. Found by pyflakes during the 2026-10-02
# audit; packer_intake imports nothing from v2_lib, so this is not circular.
if __package__ and __package__.startswith("revai"):
    from revai.packer_intake import run_packer_scan
else:
    from packer_intake import run_packer_scan
if __package__ and __package__.startswith("revai"):
    from revai.report_schema import (
        ReportSchemaError,
        normalize_report_document,
        normalize_sections,
        render_report_document,
        report_writer_tool_schema,
    )
else:
    from report_schema import (
        ReportSchemaError,
        normalize_report_document,
        normalize_sections,
        render_report_document,
        report_writer_tool_schema,
    )

if __package__ and __package__.startswith("revai"):
    from revai.core.evidence_pack import (
        CADRE_ENV, HITL_DIR, LOGS_DIR,
        REPORT_SOURCE_EVIDENCE_ARTIFACTS, SESSIONS_DIR, SPEAKEASY_TIMEOUT,
        _format_frida_network_evidence, _network_observation_lines,
        case_dir, current_run_id,
    )
    from revai.core.llm_transport import LARGE_SIZE_BYTES
else:
    from core.evidence_pack import (
        CADRE_ENV, HITL_DIR, LOGS_DIR,
        REPORT_SOURCE_EVIDENCE_ARTIFACTS, SESSIONS_DIR, SPEAKEASY_TIMEOUT,
        _format_frida_network_evidence, _network_observation_lines,
        case_dir, current_run_id,
    )
    from core.llm_transport import LARGE_SIZE_BYTES
if __package__ and __package__.startswith("revai"):
    from revai.ghidra_sql_client import get_ghidra_sql_client
    from revai.core.process_util import run_process_group
else:
    from ghidra_sql_client import get_ghidra_sql_client
    from core.process_util import run_process_group

MALCAT_CAPA = os.environ.get("CADRE_MALCAT_CAPA", "/opt/malcat/bin/malcat.capa.py")
GHIDRA_RPC_MCP = "/opt/scripts/ghidra_rpc_mcp.py"
# YARA rules: scan the full flat/ directory by default (440+ rules including
# APT/RANSOM/MALW/RAT/EK families from rule-sets.yar + the 9 case-study
# rules under case-studies/). The 5 hand-curated CADRE_custom.yar rules are
# also in flat/, so the v2 pipeline picks them up automatically.
# Set CADRE_YARA_RULES env var to override (e.g. a single rule file for
# deterministic reproduction).
import os as _os
YARA_RULES = _os.environ.get("CADRE_YARA_RULES", "/opt/samples/rules/flat/*.yar")
# Mandiant/capa-rs rules tree. Includes Malcat 0.9.15 extras merged under
# anti-analysis/, communication/, linking/ (+ _malcat_0915/ marker).
# Malcat native capa still uses /opt/malcat/data/capa/ (not this path).
CAPA_RULES = os.environ.get("CADRE_CAPA_RULES", "/opt/capa-rules")
CAPA_SIGS = os.environ.get("CADRE_CAPA_SIGS", "/opt/capa-signatures")

MAX_ROWS_DEFAULT = 25
# IDA SQL queries run locally on Remnux via idasql (v0.0.17).
# On a raw binary, the first query triggers idalib analysis (~30-60s);
# subsequent queries on the same session are fast (cached in idasql).
IDA_QUERY_TIMEOUT = int(os.environ.get("REVAI_IDA_QUERY_TIMEOUT", "120"))

MALCAT_VIEW_TOOLS = {
    "anomalies": ("anomalies_list", {}),
    "strings": ("strings_top_list", {"maximum_number_of_strings": 200}),
    "yara_hits": ("yara_list", {}),
    "capa_summary": ("fns_top_list", {"maximum_number_of_functions": 30}),
}


# ============================================================================
# TOOL MANIFEST — single source of truth for all malware analysis tools.
# Adding a new tool = adding ONE entry here. Every script (intake, quick_scan,
# deep_dive, section_publisher, thorough_test) auto-discovers and runs all
# applicable tools via run_all_tools() below.
# ============================================================================
# Each entry: (name, fn, kwargs, applies_to_formats, timeout)
#   - name: short identifier used as key in tools_results dict
#   - fn: callable taking (sample_path, **kwargs) -> dict
#   - kwargs: extra kwargs to pass to fn (beyond sample_path)
#   - applies_to_formats: list of file formats the tool is valid for
#     (["pe","elf","macho","dotnet"] or None for "always runs")
#   - timeout: max seconds for the tool
TOOL_MANIFEST = {
    # MalCat — full MCP toolset (12 views, anomaly locations, decompilations)
    "malcat": {
        "fn": "malcat_analyze",
        "kwargs": {"profile": "deep"},
        "applies_to": ["pe", "elf", "macho", "dotnet", "unknown"],
        "timeout": 120,
    },
    # capa — capability detection (works on PE, ELF, Mach-O).
    # NOT routed to format=unknown (raw shellcode): capa CLI exits rc!=0 on
    # raw files, which would hard-fail every gate. Shellcode gets malcat/yara.
    "capa": {
        "fn": "capa_analyze",
        "kwargs": {},
        "applies_to": ["pe", "elf", "macho", "dotnet"],
        "timeout": 300,
    },
    # PE import signals — separate analysis (NOT capa). High-signal API map via pefile.
    "pe_imports": {
        "fn": "pe_import_signals",
        "kwargs": {},
        "applies_to": ["pe", "dotnet"],
        "timeout": 30,
    },
    # YARA — pattern matching
    "yara": {
        "fn": "yara_scan",
        "kwargs": {},
        "applies_to": ["pe", "elf", "macho", "dotnet", "unknown"],
        "timeout": 60,
    },
    # FLOSS — obfuscated string extraction (PE only — FLOSS doesn't support ELF/Mach-O)
    "floss": {
        "fn": "floss_extract",
        "kwargs": {},
        "applies_to": ["pe", "dotnet"],
        "timeout": 180,
    },
    # .NET analysis — PE-only (mono/dotnet assembly)
    "dotnet": {
        "fn": "dotnet_analyze",
        "kwargs": {},
        "applies_to": ["dotnet", "pe"],
        "timeout": 60,
    },
    # radare2 — disassembly (works on PE, ELF, Mach-O)
    "r2_decomp": {
        "fn": "r2_decompile",
        "kwargs": {},
        "applies_to": ["pe", "elf", "macho", "dotnet", "unknown"],
        "timeout": 90,
    },
    # UPX — packer detection (PE-only, mostly)
    "upx": {
        "fn": "upx_unpack",
        "kwargs": {},
        "applies_to": ["pe", "dotnet", "elf"],
        "timeout": 30,
    },
    # xorsearch — XOR-encoded strings
    "xor": {
        "fn": "xor_string_search",
        "kwargs": {},
        "applies_to": ["pe", "elf", "macho", "dotnet", "unknown"],
        "timeout": 60,
    },
    # olevba — Office VBA macro extraction (Office docs only)
    "olevba": {
        "fn": "olevba_analyze",
        "kwargs": {},
        "applies_to": ["ole", "ooxml"],
        "timeout": 30,
    },
    # peepdf — PDF structure analyzer
    "peepdf": {
        "fn": "peepdf_analyze",
        "kwargs": {},
        "applies_to": ["pdf"],
        "timeout": 30,
    },
    # Speakeasy — Unicorn native PE only. Never route .NET/CLI here.
    "speakeasy": {
        "fn": "speakeasy_emulate",
        "kwargs": {},
        "applies_to": ["pe"],
        "timeout": 180,
    },
    # revai-tools — our internal static-analysis toolchain (ships flat in this
    # repo alongside the pipeline scripts).
    # Evidence-only: fail-open, never required, never gate. sec = mitigations
    # (the pipeline has no other mitigations extractor); sinks = dangerous-API
    # call sites in named functions; audit = sink sites with exploitable
    # provenance; iocs = wallets/defanged extension for the IOC pack.
    "revai_tools_sec": {
        "fn": "revai_tools_sec",
        "kwargs": {},
        "applies_to": ["pe", "elf", "macho", "dotnet"],
        "timeout": 120,
    },
    "revai_tools_sinks": {
        "fn": "revai_tools_sinks",
        "kwargs": {},
        "applies_to": ["pe", "elf", "macho"],
        "timeout": 300,
    },
    "revai_tools_audit": {
        "fn": "revai_tools_audit",
        "kwargs": {},
        "applies_to": ["pe", "elf", "macho"],
        "timeout": 600,
    },
    "revai_tools_iocs": {
        "fn": "revai_tools_iocs",
        "kwargs": {},
        "applies_to": ["pe", "elf", "macho"],
        "timeout": 60,
    },
    # Frida static probe — IAT / availability (works on PE containers incl. .NET)
    "frida_probe": {
        "fn": "frida_static_probe",
        "kwargs": {},
        "applies_to": ["pe", "dotnet"],
        "timeout": 60,
    },
    # Frida full runtime trace — sandbox + native PE only
    "frida_trace": {
        "fn": "frida_trace_runtime",
        "kwargs": {"function_names": []},
        "applies_to": ["pe"],
        "timeout": 120,
    },
    # LIEF — rich binary structure analysis (sections, entropy, imports, overlay, TLS, imphash)
    "lief": {
        "fn": "lief_analyze",
        "kwargs": {},
        "applies_to": ["pe", "elf", "macho", "dotnet"],
        "timeout": 30,
    },
    # pdfid — PDF structure analysis (counts suspicious elements: JS, OpenAction, Launch, etc.)
    "pdfid": {
        "fn": "pdfid_analyze",
        "kwargs": {},
        "applies_to": ["pdf"],
        "timeout": 30,
    },
    # findcrypt — crypto constant detection via Ghidra FindCrypt (AES, SHA, RC4, ChaCha20, RSA, etc.)
    "findcrypt": {
        "fn": "findcrypt_headless",
        "kwargs": {},
        "applies_to": ["pe", "elf", "dotnet"],
        "timeout": 300,
    },
    # diec — packer/compiler/language identification (Detect It Easy CLI)
    "diec": {
        "fn": "diec_analyze",
        "kwargs": {},
        "applies_to": ["pe", "elf", "macho", "dotnet"],
        "timeout": 60,
    },
    # goresym — Go binary symbol recovery (Mandiant GoReSym)
    "goresym": {
        "fn": "goresym_analyze",
        "kwargs": {},
        "applies_to": ["pe", "elf"],
        "timeout": 120,
    },
    # ilspy — .NET C# decompilation (headless ILSpy)
    "ilspy": {
        "fn": "ilspy_decompile",
        "kwargs": {},
        "applies_to": ["dotnet"],
        "timeout": 120,
    },
    # rift — Rust binary analysis (RIFT: Rust version, crates, architecture, compiler)
    "rift": {
        "fn": "rift_analyze",
        "kwargs": {},
        "applies_to": ["pe", "elf"],
        "timeout": 120,
    },
    # pycdc — Python bytecode decompilation (Decompyle++)
    "pycdc": {
        "fn": "pycdc_decompile",
        "kwargs": {},
        "applies_to": ["unknown"],
        "timeout": 60,
    },
    # elf — ELF structural analysis (readelf/objdump/nm)
    "elf": {
        "fn": "elf_analyze",
        "kwargs": {},
        "applies_to": ["elf"],
        "timeout": 30,
    },
    # shellcode — extract shellcode sections from PE or emulate raw shellcode blobs
    "shellcode": {
        "fn": "shellcode_extract",
        "kwargs": {},
        "applies_to": ["pe", "unknown"],
        "timeout": 30,
    },
}


def _detect_format_for_tools(sample_path: str) -> str:
    """Detect file format to filter applicable tools."""
    try:
        import sys as _sys
        if "/opt/scripts" not in _sys.path:
            _sys.path.insert(0, "/opt/scripts")
        from file_type import detect_file_type
        info = detect_file_type(sample_path)
        return info.get("format", "unknown")
    except Exception:
        return "unknown"


def run_all_tools(sample_path: str, profile: str = "deep",
                  tools_filter: list | None = None,
                  parallel: bool = True, max_workers: int = 8) -> dict:
    """Auto-discover and run ALL applicable tools for the file type.

    Args:
        sample_path: path to the sample
        profile: "triage" (fast, smaller caps) or "deep" (full)
        tools_filter: optional list of tool names to run (None = all)
        parallel: run in parallel via ThreadPoolExecutor
        max_workers: thread pool size

    Returns:
        dict mapping tool_name -> tool_result, e.g.
        {"malcat": {...}, "capa": {...}, "yara": {...}, ...}
    """
    fmt = _detect_format_for_tools(sample_path)
    results: dict[str, Any] = {"_format": fmt, "_sample_path": sample_path, "_errors": {}}
    # Build the list of (name, fn, kwargs) tuples
    tasks = []
    for tool_name, spec in TOOL_MANIFEST.items():
        if tools_filter and tool_name not in tools_filter:
            continue
        if tool_name == "frida_trace_runtime" and str(
                os.environ.get("REVAI_ALLOW_LOCAL_EXECUTION", "")).strip() != "1":
            # Safe default: the runtime tracer executes the sample on the host.
            results[tool_name] = {
                "frida_ok": False,
                "skipped": "not_applicable:local_execution_disabled",
                "error": "local execution disabled: set REVAI_ALLOW_LOCAL_EXECUTION=1 inside a disposable VM",
            }
            continue
        applies = spec.get("applies_to") or [fmt]
        if fmt not in applies and "unknown" not in applies:
            continue
        # Look up the function in this module's globals
        fn = globals().get(spec["fn"])
        if fn is None:
            results["_errors"][tool_name] = f"function {spec['fn']} not found"
            continue
        kwargs = dict(spec.get("kwargs") or {})
        if tool_name == "malcat":
            kwargs["profile"] = profile
        wall = int(spec.get("timeout", 120) or 120)
        # Honor TOOL_MANIFEST wall time for tools that accept a timeout kwarg
        # (previously ignored — speakeasy always used SPEAKEASY_TIMEOUT=60).
        try:
            import inspect as _inspect
            if "timeout" in _inspect.signature(fn).parameters:
                kwargs.setdefault("timeout", wall)
        except (TypeError, ValueError):
            pass
        tasks.append((tool_name, fn, kwargs, wall))

    def _run_one(name, fn, kwargs, timeout):
        import time as _t
        t0 = _t.time()
        try:
            r = fn(sample_path, **kwargs)
            return name, r, round(_t.time() - t0, 2), None
        except Exception as e:
            return name, {"error": f"{type(e).__name__}: {e}"}, round(_t.time() - t0, 2), str(e)

    results.setdefault("_timings", {})
    if parallel and len(tasks) > 1:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = {pool.submit(_run_one, n, f, k, t): n for n, f, k, t in tasks}
            for fut in futures:
                name, result, dt, err = fut.result()
                if isinstance(result, dict):
                    result.setdefault("duration_s", dt)
                results[name] = result
                results["_timings"][name] = dt
                if err:
                    results["_errors"][name] = err
    else:
        for name, fn, kwargs, timeout in tasks:
            n, r, dt, err = _run_one(name, fn, kwargs, timeout)
            if isinstance(r, dict):
                r.setdefault("duration_s", dt)
            results[n] = r
            results["_timings"][n] = dt
            if err:
                results["_errors"][n] = err
    return results


# Candidate deep-profile tools (filtered by TOOL_MANIFEST applies_to + format).
REQUIRED_DEEP_TOOLS_PE = [
    "malcat", "capa", "pe_imports", "yara", "floss", "dotnet", "r2_decomp",
    "upx", "xor", "speakeasy", "frida_probe",
]
# Allowed to skip without failing the stage (sandbox / format gaps).
# Malcat is a documented optional commercial tool; upx/xorsearch and the
# runtime frida tracer are not installed by every deployment. They remain in
# TOOL_MANIFEST and run when available, but absence is recorded as a soft skip
# rather than poisoning checklist_ok.
OPTIONAL_DEEP_TOOLS = {
    "frida_trace", "frida_probe", "olevba", "peepdf", "malcat", "shellcode",
    "upx", "xor",
}
# On large samples, capa may honestly fail — do not invent capa; continue with
# malcat / ghidra / ida / pe_imports. Still recorded as soft_failure (not green).
SOFT_FAIL_ON_LARGE = frozenset({"capa"})

# Triage tools that quick_scan already runs — deep must reuse, not re-pay.
CACHEABLE_TRIAGE_TOOLS = frozenset({"malcat", "capa", "pe_imports", "yara", "floss"})


def tool_result_reusable(info: dict | None) -> bool:
    """True if a cached tool result is good enough to skip re-running."""
    if not isinstance(info, dict):
        return False
    if info.get("error"):
        # Accept fail-open salvage (e.g. FLOSS → strings(1)) — do not re-burn timeout.
        return bool(info.get("fail_open") and (info.get("salvaged") or info.get("skipped")))
    if info.get("skipped") and not info.get("fail_open"):
        # Soft skip with no work done — deep may still want to try (rare).
        return False
    return True


def load_quick_tools_cache(sha256: str) -> dict:
    """Load quick_scan/00-tools-raw.json if present."""
    path = Path(LOGS_DIR) / sha256 / "quick_scan" / "00-tools-raw.json"
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text())
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def merge_cached_triage_tools(
    tools_results: dict,
    cached: dict,
    *,
    cache_source: str = "quick_scan",
) -> dict:
    """Overlay reusable triage tools from cache; annotate `_cached_from`."""
    if not cached:
        return tools_results
    out = dict(tools_results)
    timings = dict(out.get("_timings") or {})
    cached_list = []
    for name in CACHEABLE_TRIAGE_TOOLS:
        info = cached.get(name)
        if not tool_result_reusable(info):
            continue
        merged = dict(info)
        merged["_cached_from"] = cache_source
        # Keep original duration_s from quick if present; mark reuse as 0 new cost.
        if "duration_s" in merged:
            timings[f"{name}_cached"] = merged["duration_s"]
        timings[name] = 0.0
        out[name] = merged
        cached_list.append(name)
    out["_timings"] = timings
    out["_cache"] = {
        "source": cache_source,
        "reused": cached_list,
        "skipped_rerun": cached_list,
    }
    return out


def run_deep_tools_with_cache(
    sample_path: str,
    sha256: str,
    *,
    profile: str = "deep",
    parallel: bool = True,
    max_workers: int = 10,
) -> dict:
    """Run deep tools once: reuse quick_scan triage cache for capa/floss/yara/malcat."""
    cached = load_quick_tools_cache(sha256)
    reuse_names = [
        n for n in CACHEABLE_TRIAGE_TOOLS
        if tool_result_reusable(cached.get(n))
    ]
    # Run everything applicable except tools we will reuse from cache.
    fmt = _detect_format_for_tools(sample_path)
    to_run = [
        n for n in TOOL_MANIFEST
        if tool_applies_to_format(n, fmt) and n not in reuse_names
    ]
    if to_run:
        fresh = run_all_tools(
            sample_path,
            profile=profile,
            tools_filter=to_run,
            parallel=parallel,
            max_workers=max_workers,
        )
    else:
        fresh = {
            "_format": fmt,
            "_sample_path": sample_path,
            "_errors": {},
            "_timings": {},
        }
    return merge_cached_triage_tools(fresh, cached, cache_source="quick_scan")


def tool_applies_to_format(tool_name: str, fmt: str) -> bool:
    """True if TOOL_MANIFEST says this tool should run for fmt."""
    spec = TOOL_MANIFEST.get(tool_name)
    if not spec:
        return True
    applies = spec.get("applies_to")
    if not applies:
        return True
    return fmt in applies or "unknown" in applies


def required_deep_tools_for(fmt: str) -> list[str]:
    """Required deep tools for a format — only tools that apply (never Speakeasy on .NET)."""
    out: list[str] = []
    for name in REQUIRED_DEEP_TOOLS_PE:
        if name in OPTIONAL_DEEP_TOOLS:
            continue
        if tool_applies_to_format(name, fmt):
            out.append(name)
    return out


def tool_result_ok(result: Any, tool_name: str | None = None) -> tuple[bool, str]:
    """Return (ok, why) for a single tool result dict.

    Format not-applicable skips still pass. CAPA/FLOSS fail_open without real
    signal fails (V5.11 accuracy) — other tools may still fail_open documentedly.
    """
    if result is None:
        return False, "missing"
    if not isinstance(result, dict):
        return True, "non-dict"

    reason = str(result.get("reason") or result.get("error") or "")
    not_applicable = result.get("skipped") and (
        reason.startswith("not_applicable") or "supports PE only" in reason
    )
    if not_applicable:
        return True, f"skipped:{reason or 'not_applicable'}"

    name = (tool_name or "").lower()
    looks_capa = name == "capa" or (
        "rule_count" in result
        and result.get("engine") in (
            "capa", "capa-rs", "capa-pefile", "capa-ghidra", "malcat-capa",
        )
    )
    looks_floss = name == "floss" or "floss_ok" in result or "floss_profile" in result
    looks_pe_imports = name in ("pe_imports", "pe_import_signals") or result.get("engine") == "pe_imports"

    if looks_capa:
        # Never treat import-bridge / pe_imports as capa success.
        if result.get("bridge") or result.get("engine") in ("import_bridge", "pe_imports"):
            return False, "capa_incomplete:not_real_capa"
        rules = result.get("top_rules") or []
        count = int(result.get("rule_count") or (len(rules) if isinstance(rules, list) else 0))
        # Packed-stub acceptance: engine ran clean, 0 rules, packer-flagged
        # sample — "no capabilities pre-unpack" is the honest result.
        if result.get("packed_stub") and not result.get("error"):
            return True, "ok:packed_stub"
        if result.get("error") or result.get("fail_open") or result.get("skipped") or result.get("incomplete"):
            return False, f"capa_incomplete:{result.get('error') or result.get('reason') or 'fail_open'}"
        if count <= 0 and not rules:
            return False, "capa_empty"
        return True, "ok"

    if looks_pe_imports:
        if result.get("error") or result.get("fail_open"):
            return False, f"pe_imports_incomplete:{result.get('error') or result.get('reason')}"
        # Zero high-signal APIs is still a successful scan (common for thin .NET).
        if "import_count" in result or "signals" in result:
            return True, "ok"
        return False, "pe_imports_empty"

    if name == "yara" or result.get("engine") in ("yara", "yara-x", "yara_x"):
        # YARA gate: a scan that never ran is NOT ok. Zero matches from a
        # completed scan is a valid, honest result — but batch_errors means
        # the scanner engine failed and no rules were actually run.
        if result.get("error") or result.get("fail_open"):
            return False, f"yara_incomplete:{result.get('error') or result.get('reason') or 'fail_open'}"
        if result.get("batch_errors"):
            return False, f"yara_incomplete:batch_errors={len(result['batch_errors'])}"
        if result.get("skipped") and str(result.get("reason") or result.get("skipped")).startswith("not_applicable"):
            return True, "skipped:not_applicable"
        return True, "ok"

    if looks_floss:
        if result.get("floss_ok") and int(result.get("string_count") or 0) > 0:
            return True, "ok"
        if result.get("fail_open") or result.get("error") or result.get("skipped"):
            return False, f"floss_incomplete:{result.get('error') or result.get('reason') or 'fail_open'}"
        if int(result.get("string_count") or 0) <= 0:
            return False, "floss_empty"
        return True, "ok"

    if result.get("fail_open"):
        return True, f"fail_open:{result.get('error') or result.get('reason') or 'ok'}"
    if result.get("error"):
        if result.get("skipped"):
            return True, f"skipped:{result.get('error')}"
        return False, f"error:{str(result.get('error'))[:160]}"
    if result.get("skipped"):
        return True, f"skipped:{result.get('reason') or result.get('skipped')}"
    return True, "ok"


def _tools_sample_is_large(tools_results: dict) -> bool:
    """True if any tool result carries a ≥ LARGE_SIZE_BYTES sample size."""
    for name in ("capa", "floss", "pe_imports", "malcat"):
        r = tools_results.get(name)
        if not isinstance(r, dict):
            continue
        sz = int(r.get("sample_size") or r.get("size_bytes") or 0)
        if sz >= LARGE_SIZE_BYTES:
            return True
    return False


def evaluate_tool_checklist(
    tools_results: dict | None,
    required: list[str] | None = None,
) -> dict:
    """Hard-gate: every *format-applicable* required tool must be ok.

    Uses tools_results['_format'] (set by run_all_tools) so Speakeasy is not
    required — and must not be invoked — for format=dotnet.

    Large-sample policy: capa may soft-fail (recorded, not green) when primary
    tools malcat + pe_imports are ok — so one capa timeout does not kill the
    pipeline. Never invent capa success.

    Returns:
        {
          "ok": bool,
          "format": str,
          "required": [name, ...],
          "tools": {name: {"ok": bool, "why": str}},
          "hard_failures": [name, ...],
          "soft_failures": [name, ...],
          "missing": [name, ...],
          "not_applicable": [name, ...],
        }
    """
    tools_results = tools_results or {}
    fmt = str(tools_results.get("_format") or "unknown")
    if required is None:
        req = required_deep_tools_for(fmt)
        not_applicable = [
            n for n in REQUIRED_DEEP_TOOLS_PE
            if n not in OPTIONAL_DEEP_TOOLS and n not in req
        ]
    else:
        # Still drop tools that do not apply to this format (e.g. FLOSS on ELF).
        req = [n for n in required if tool_applies_to_format(n, fmt)]
        not_applicable = [
            n for n in required if n not in req and n not in OPTIONAL_DEEP_TOOLS
        ]
    tools_meta: dict[str, dict] = {}
    hard: list[str] = []
    soft: list[str] = []
    missing: list[str] = []
    large = _tools_sample_is_large(tools_results)
    for name in req:
        if name in OPTIONAL_DEEP_TOOLS:
            continue
        if name not in tools_results:
            missing.append(name)
            tools_meta[name] = {"ok": False, "why": "missing"}
            hard.append(name)
            continue
        ok, why = tool_result_ok(tools_results.get(name), tool_name=name)
        tools_meta[name] = {"ok": ok, "why": why}
        if not ok:
            hard.append(name)
    # Soft-fail capa on large when primary RE/triage tools are green.
    if large and hard:
        malcat_ok = tool_result_ok(tools_results.get("malcat"), "malcat")[0]
        pe_ok = (
            tool_result_ok(tools_results.get("pe_imports"), "pe_imports")[0]
            if "pe_imports" in tools_results or "pe_imports" in req
            else True
        )
        if malcat_ok and pe_ok:
            still_hard = []
            for name in hard:
                if name in SOFT_FAIL_ON_LARGE:
                    soft.append(name)
                    tools_meta[name] = {
                        "ok": False,
                        "why": f"soft_fail_large:{tools_meta.get(name, {}).get('why')}",
                        "soft": True,
                    }
                else:
                    still_hard.append(name)
            hard = still_hard
    # Packed-sample policy: packer-flagged samples legitimately defeat static
    # capability/string tools (packer stub — no real code pre-unpack). Their
    # incomplete results stay RECORDED (never green) but stop blocking the
    # pipeline; the unpack pass + agent carry the analysis. Mirrors the
    # large-sample soft-fail path so no tool failure is hidden.
    if hard:
        _pk = tools_results.get("packer") or {}
        _pk_label = str(_pk.get("label") or "")
        if _pk_label in ("packed", "suspicious"):
            still_hard = []
            for name in hard:
                if name in ("capa", "floss", "dotnet"):
                    soft.append(name)
                    tools_meta[name] = {
                        "ok": False,
                        "why": f"soft_fail_packed:{tools_meta.get(name, {}).get('why')}",
                        "soft": True,
                        "packer": _pk.get("name") or _pk_label,
                    }
                else:
                    still_hard.append(name)
            hard = still_hard
    for name in not_applicable:
        tools_meta[name] = {"ok": True, "why": f"not_applicable:{fmt}"}
    return {
        "ok": len(hard) == 0,
        "format": fmt,
        "required": req,
        "tools": tools_meta,
        "hard_failures": hard,
        "soft_failures": soft,
        "missing": missing,
        "not_applicable": not_applicable,
        "large_sample": large,
    }


# High-signal anomaly names — for these we ask MalCat for the locations
_HIGH_SIGNAL_ANOMALIES = {
    "XorInLoop", "SequentialFunction", "CryptoApiUsage",
    "DynamicString", "BigResourceHighEntropy", "HighEntropy",
    "NonAsciiFunctionName", "SpaghettiFunction", "HighXrefLoopingFunction",
    "ManyUniqueImmediateBytes", "ManyHighValueImmediates",
    "ExternalModule", "NativeMethods", "BigStaticArray",
    "DotnetCryptoApiUsage", "DotnetDownloaderApiUsage", "DotnetDynamicLoadingApiUsage",
    "NoChecksum", "ResourceDirectoryGap", "GuiSubsystemNoWindowApi",
}


def load_session(sha256: str) -> dict:
    path = SESSIONS_DIR / f"{sha256}.json"
    if not path.exists():
        raise FileNotFoundError(f"session registry not found: {path}")
    return json.loads(path.read_text())


def ida_query_remote(ida_session_id: str, sql: str, max_rows: int = MAX_ROWS_DEFAULT + 5) -> dict:
    """Query IDA database via local idasql on Remnux (no SSH)."""
    from ida_sql_client import get_ida_sql_client
    client = get_ida_sql_client()
    return client.ida_query(ida_session_id, sql, max_rows=max_rows)


def _resolve_malcat_capa() -> str | None:
    """Return path to Malcat native capa CLI if present (0.9.15+)."""
    cand = (os.environ.get("CADRE_MALCAT_CAPA") or MALCAT_CAPA or "").strip()
    if cand and os.path.isfile(cand):
        return cand
    for p in (
        "/opt/malcat/bin/malcat.capa.py",
        str(Path("/opt/malcat/bin") / "malcat.capa.py"),
    ):
        if os.path.isfile(p):
            return p
    which = shutil.which("malcat.capa.py")
    return which


def _resolve_capa_bin() -> tuple[str, str]:
    """Pick legacy capa binary (capa-rs / Mandiant). Malcat is separate.

    Returns (binary_path_or_name, engine_label).
    Env:
      CADRE_CAPA_BIN=/path/to/capa-rs|capa
      CADRE_CAPA_ENGINE=auto|malcat|capa-rs|capa  (default auto)
    """
    explicit = (os.environ.get("CADRE_CAPA_BIN") or "").strip()
    if explicit:
        if "malcat" in explicit.lower():
            return explicit, "malcat-capa"
        label = "capa-rs" if "capa-rs" in explicit or "capars" in explicit else "capa"
        return explicit, label
    engine = (os.environ.get("CADRE_CAPA_ENGINE") or "auto").strip().lower()
    rs_candidates = [
        "/opt/revai/bin/capa-rs",
        "/usr/local/bin/capa-rs",
        str(Path.home() / ".local/bin/capa-rs"),
        "capa-rs",
    ]
    if engine in ("malcat", "malcat-capa", "malcat_capa"):
        mc = _resolve_malcat_capa()
        return (mc or MALCAT_CAPA), "malcat-capa"
    if engine in ("capa-rs", "capars", "rs"):
        for cand in rs_candidates:
            if os.path.isfile(cand) or shutil.which(cand):
                return cand, "capa-rs"
        return "capa-rs", "capa-rs"
    if engine in ("capa", "python", "mandiant"):
        return "capa", "capa"
    # auto → prefer capa-rs binary for legacy fallback chain
    for cand in rs_candidates:
        if os.path.isfile(cand) or shutil.which(cand):
            return cand, "capa-rs"
    return "capa", "capa"


def _capa_rule_fields(v: dict) -> tuple[list, list, str | None]:
    """Pull attack/mbc/namespace from flat or Malcat nested meta."""
    meta = v.get("meta") if isinstance(v.get("meta"), dict) else {}
    attack = v.get("attack") if v.get("attack") is not None else v.get("attacks")
    if attack is None:
        attack = meta.get("attack") if meta.get("attack") is not None else meta.get("attacks")
    mbc = v.get("mbc") if v.get("mbc") is not None else meta.get("mbc")
    ns = v.get("namespace") or meta.get("namespace")
    return (attack or []), (mbc or []), ns


def _apply_attack_guardrails(rule_name: str, attack: list) -> list:
    """Fix known noisy/incorrect capa->ATT&CK mappings observed in v2.0.0 audit:
    - 'contain obfuscated stackstrings' mapped to T1027.005 (Indicator Removal
      from Tools) -> remap to T1027 (Obfuscated Files or Information).
    - 'accept command line arguments' mapped to T1059 (Command and Scripting
      Interpreter) -> strip (parsing argv is not a scripting interpreter).
    """
    low = str(rule_name or "").strip().lower()
    if not isinstance(attack, list):
        return attack or []
    cleaned: list = []
    for entry in attack:
        if not isinstance(entry, dict):
            cleaned.append(entry)
            continue
        tid = str(entry.get("id") or "").strip().upper()
        if "accept command line arguments" in low and tid.startswith("T1059"):
            continue
        if "stackstring" in low and tid == "T1027.005":
            fixed = dict(entry)
            fixed["id"] = "T1027"
            fixed["subtechnique"] = ""
            cleaned.append(fixed)
            continue
        cleaned.append(entry)
    return cleaned


def _normalize_capa_rules(payload: dict) -> dict:
    """Normalize capa / capa-rs / malcat-capa JSON into {name: {attack, mbc}}."""
    rules = payload.get("rules")
    if isinstance(rules, dict) and rules:
        out = {}
        for k, v in rules.items():
            if not isinstance(v, dict):
                out[str(k)] = {"attack": [], "mbc": []}
                continue
            attack, mbc, ns = _capa_rule_fields(v)
            out[str(k)] = {
                "attack": _apply_attack_guardrails(str(k), attack),
                "mbc": mbc,
                "namespace": ns,
            }
        return out
    # Some capa-rs builds emit a list
    if isinstance(rules, list):
        out = {}
        for item in rules:
            if not isinstance(item, dict):
                continue
            name = item.get("meta", {}).get("name") if isinstance(item.get("meta"), dict) else None
            name = name or item.get("name") or item.get("rule")
            if not name:
                continue
            attack, mbc, ns = _capa_rule_fields(item)
            out[str(name)] = {
                "attack": _apply_attack_guardrails(str(name), attack),
                "mbc": mbc,
                "namespace": ns,
            }
        return out
    matches = payload.get("matches") or payload.get("capabilities")
    if isinstance(matches, list):
        out = {}
        for item in matches:
            if not isinstance(item, dict):
                continue
            name = item.get("name") or item.get("rule") or item.get("capability")
            if not name:
                continue
            attack, mbc, ns = _capa_rule_fields(item)
            out[str(name)] = {
                "attack": _apply_attack_guardrails(str(name), attack),
                "mbc": mbc,
                "namespace": ns,
            }
        return out
    return {}


def _capa_rules_payload(payload: dict) -> dict:
    """Normalize capa / capa-rs JSON to rules dict (name → meta)."""
    rules = _normalize_capa_rules(payload)
    if not rules and isinstance(payload.get("capability_namespaces"), dict):
        rules = {
            str(name): {"attack": [], "mbc": [], "namespace": ns}
            for name, ns in payload["capability_namespaces"].items()
        }
    return rules


def _capa_success(rules: dict, *, timeout: int, size: int, dt: float,
                  engine: str, capa_bin: str, **extra) -> dict:
    def _sort_key(item: dict) -> tuple:
        name_l = str(item.get("name") or "").lower()
        is_noise = 1 if (name_l.startswith("(internal)") or "contain loop" in name_l) else 0
        has_attack = len(item.get("attack") or []) + len(item.get("mbc") or [])
        return (is_noise, -has_attack, name_l)

    return {
        "rule_count": len(rules),
        "top_rules": sorted(
            [
                {
                    "name": k,
                    "attack": (v.get("attack", []) if isinstance(v, dict) else []),
                    "mbc": (v.get("mbc", []) if isinstance(v, dict) else []),
                }
                for k, v in rules.items()
            ],
            key=_sort_key,
        )[:30],
        "timeout_s": timeout,
        "sample_size": size,
        "duration_s": dt,
        "engine": engine,
        "capa_bin": capa_bin,
        **extra,
    }


def _capa_mandiant_timeout(size: int) -> int:
    """Wall budget for Mandiant capa (accuracy path)."""
    env_t = os.environ.get("CADRE_CAPA_TIMEOUT")
    if env_t and env_t.isdigit():
        return int(env_t)
    if size >= LARGE_SIZE_BYTES:
        # Full Mandiant on ≥30MB Rust/binders routinely exceeds 15m — use bridge.
        return 180
    if size >= 2 * 1024 * 1024:
        return 300
    return 900


# High-signal WinAPI → analyst labels (pe_imports tool — NOT capa).
_PE_IMPORT_SIGNALS = (
    ("VirtualAllocEx", "allocate_memory", ["T1055"]),
    ("WriteProcessMemory", "write_process_memory", ["T1055"]),
    ("CreateRemoteThread", "create_remote_thread", ["T1055"]),
    ("NtUnmapViewOfSection", "unmap_section_view", ["T1055"]),
    ("QueueUserAPC", "queue_apc", ["T1055"]),
    ("SetThreadContext", "set_thread_context", ["T1055"]),
    ("IsDebuggerPresent", "check_debugger", ["T1622"]),
    ("CheckRemoteDebuggerPresent", "check_remote_debugger", ["T1622"]),
    ("CryptEncrypt", "crypto_encrypt", ["T1573"]),
    ("BCryptEncrypt", "bcrypt_encrypt", ["T1573"]),
    ("InternetOpen", "http_client", ["T1071.001"]),
    ("WinHttpOpen", "winhttp_client", ["T1071.001"]),
    ("URLDownloadToFile", "download_file", ["T1105"]),
    ("CreateService", "create_service", ["T1543.003"]),
    ("RegSetValue", "set_registry_value", ["T1112"]),
    ("CreateProcess", "create_process", ["T1106"]),
    ("ShellExecute", "shell_execute", ["T1106"]),
    ("LoadLibrary", "load_library", ["T1129"]),
    ("GetProcAddress", "get_proc_address", ["T1129"]),
    # Bare VirtualProtect / VirtualAlloc are routine memory APIs (CRT/JIT/UPX);
    # do NOT map them to T1055 without cross-process injection APIs.
    ("VirtualProtect", "change_memory_protection", []),
    ("VirtualAlloc", "allocate_memory", []),
)


def pe_import_signals(sample_path: str) -> dict:
    """Separate pipeline tool: PE import table → high-signal API map.

    This is NOT capa and must never be labeled as capa success. Runs for PE/dotnet
    alongside capa so large samples still get structured import evidence when
    Mandiant capa cannot finish.
    """
    t0 = time.time()
    try:
        size = os.path.getsize(sample_path) if sample_path and os.path.exists(sample_path) else 0
    except OSError:
        size = 0
    imports_seen: list[str] = []
    ordinal_count = 0
    dlls_seen: list[str] = []
    try:
        import pefile  # type: ignore
        pe = pefile.PE(sample_path, fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
        )
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            dll_name = (entry.dll.decode("utf-8", "ignore") if getattr(entry, "dll", None) else "") or ""
            if dll_name and dll_name not in dlls_seen:
                dlls_seen.append(dll_name)
            for imp in getattr(entry, "imports", []) or []:
                name = (imp.name.decode("utf-8", "ignore") if imp.name else "") or ""
                if name:
                    imports_seen.append(name)
                else:
                    ordinal_count += 1
        pe.close()
    except Exception as e:
        return {
            "error": f"pe_import_signals failed: {e}",
            "pe_imports_ok": False,
            "engine": "pe_imports",
            "sample_size": size,
            "duration_s": round(time.time() - t0, 2),
            "signal_count": 0,
            "signals": [],
        }
    lower_keys = [n.lower() for n in imports_seen]
    signals: list[dict] = []
    seen_labels: set[str] = set()
    for api, label, tactics in _PE_IMPORT_SIGNALS:
        if any(api.lower() in k for k in lower_keys):
            if label in seen_labels:
                continue
            seen_labels.add(label)
            signals.append({
                "label": label,
                "api_match": api,
                "attack": tactics,
            })
    return {
        "pe_imports_ok": True,
        "engine": "pe_imports",
        "sample_size": size,
        "duration_s": round(time.time() - t0, 2),
        "dlls": dlls_seen,
        "import_count": len(imports_seen) + ordinal_count,
        "named_import_count": len(imports_seen),
        "ordinal_import_count": ordinal_count,
        "signal_count": len(signals),
        "signals": signals,
        "hint": "PE import high-signal map (pefile). Not capa.",
    }


def _capa_mandiant_backend(
    sample_path: str, *, backend: str, timeout: int, size: int, t0: float,
    fallback_from: str = "",
) -> dict:
    """Run Mandiant capa with an explicit -b backend (pefile/ghidra/…)."""
    try:
        proc = run_process_group(
            ["capa", "-j", "-b", backend, "-r", CAPA_RULES, "-s", CAPA_SIGS, sample_path],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        dt = round(time.time() - t0, 2)
        if proc.returncode == 0 and (proc.stdout or "").strip():
            j = json.loads(proc.stdout or "{}")
            rules = _capa_rules_payload(j if isinstance(j, dict) else {})
            if rules:
                extra = {"engine_fallback_from": fallback_from} if fallback_from else {}
                return _capa_success(
                    rules, timeout=timeout, size=size, dt=dt,
                    engine=f"capa-{backend}", capa_bin="capa", **extra,
                )
        return {
            "error": f"capa -b {backend} rc={proc.returncode}:{(proc.stderr or '')[-300:]}",
            "timeout_s": timeout,
            "sample_size": size,
            "duration_s": dt,
            "engine": f"capa-{backend}",
            "incomplete": True,
        }
    except subprocess.TimeoutExpired:
        return {
            "error": f"capa -b {backend} timed out after {timeout}s",
            "timeout_s": timeout,
            "sample_size": size,
            "duration_s": round(time.time() - t0, 2),
            "engine": f"capa-{backend}",
            "incomplete": True,
        }
    except Exception as e:
        return {
            "error": str(e),
            "timeout_s": timeout,
            "sample_size": size,
            "duration_s": round(time.time() - t0, 2),
            "engine": f"capa-{backend}",
            "incomplete": True,
        }


def _capa_mandiant_only(
    sample_path: str, *, timeout: int, size: int, t0: float, fallback_from: str = ""
) -> dict:
    """Run Mandiant capa with its own timeout budget."""
    try:
        proc = run_process_group(
            ["capa", "-j", "-r", CAPA_RULES, "-s", CAPA_SIGS, sample_path],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        dt = round(time.time() - t0, 2)
        if proc.returncode == 0:
            j = json.loads(proc.stdout or "{}")
            rules = _capa_rules_payload(j if isinstance(j, dict) else {})
            if rules:
                extra = {"engine_fallback_from": fallback_from} if fallback_from else {}
                return _capa_success(
                    rules, timeout=timeout, size=size, dt=dt,
                    engine="capa", capa_bin="capa", **extra,
                )
            return {
                "error": "capa returned empty rules",
                "timeout_s": timeout,
                "sample_size": size,
                "duration_s": dt,
                "engine": "capa",
            }
        return {
            "error": f"capa rc={proc.returncode}",
            "stderr": (proc.stderr or "")[-500:],
            "timeout_s": timeout,
            "sample_size": size,
            "duration_s": dt,
            "engine": "capa",
        }
    except subprocess.TimeoutExpired:
        return {
            "error": f"capa timed out after {timeout}s",
            "timeout_s": timeout,
            "sample_size": size,
            "duration_s": round(time.time() - t0, 2),
            "engine": "capa",
            "hint": "Increase CADRE_CAPA_TIMEOUT; capa is required for accuracy.",
        }
    except Exception as e:
        return {
            "error": str(e),
            "timeout_s": timeout,
            "sample_size": size,
            "duration_s": round(time.time() - t0, 2),
            "engine": "capa",
        }


def _capa_malcat_timeout(size: int) -> int:
    """Wall budget for Malcat native capa (orders of magnitude faster)."""
    env_t = os.environ.get("CADRE_MALCAT_CAPA_TIMEOUT")
    if env_t and env_t.isdigit():
        return int(env_t)
    if size >= LARGE_SIZE_BYTES:
        return 180
    if size >= 2 * 1024 * 1024:
        return 90
    return 60


def _capa_malcat_only(
    sample_path: str, *, timeout: int, size: int, t0: float | None = None,
    fallback_from: str | None = None,
) -> dict:
    """Run Malcat 0.9.15+ native capa CLI (`malcat.capa.py -j`)."""
    t0 = t0 if t0 is not None else time.time()
    capa_py = _resolve_malcat_capa()
    if not capa_py:
        return {
            "error": "malcat.capa.py not found",
            "incomplete": True,
            "timeout_s": timeout,
            "sample_size": size,
            "duration_s": round(time.time() - t0, 2),
            "engine": "malcat-capa",
        }
    try:
        proc = run_process_group(
            [sys.executable, capa_py, "-j", sample_path],
            capture_output=True, text=True, timeout=timeout,
        )
        dt = round(time.time() - t0, 2)
        payload = None
        stdout = (proc.stdout or "").strip()
        if proc.returncode == 0 and stdout:
            try:
                payload = json.loads(stdout)
            except Exception:
                payload = None
        if isinstance(payload, dict):
            rules = _capa_rules_payload(payload)
            if rules:
                extra = {"fallback_from": fallback_from} if fallback_from else {}
                return _capa_success(
                    rules, timeout=timeout, size=size, dt=dt,
                    engine="malcat-capa", capa_bin=capa_py, **extra,
                )
        return {
            "error": "malcat-capa empty/no rules",
            "incomplete": True,
            "timeout_s": timeout,
            "sample_size": size,
            "duration_s": dt,
            "engine": "malcat-capa",
            "capa_bin": capa_py,
            "returncode": proc.returncode,
            "stderr": (proc.stderr or "")[:400],
        }
    except subprocess.TimeoutExpired:
        return {
            "error": "malcat-capa timeout",
            "incomplete": True,
            "timeout_s": timeout,
            "sample_size": size,
            "duration_s": round(time.time() - t0, 2),
            "engine": "malcat-capa",
            "capa_bin": capa_py,
        }
    except Exception as e:
        return {
            "error": str(e),
            "incomplete": True,
            "timeout_s": timeout,
            "sample_size": size,
            "duration_s": round(time.time() - t0, 2),
            "engine": "malcat-capa",
            "capa_bin": capa_py,
        }


def capa_analyze(sample_path: str, timeout: int | None = None) -> dict:
    """Run capa with accuracy-first engine selection (V5.11 + Malcat 0.9.15).

    Policy (CADRE_CAPA_ENGINE=auto default):
      - Prefer Malcat native capa (`malcat.capa.py`) when installed — fast + real rules
      - Else / on miss: <2MB → Mandiant; ≥2MB → capa-rs → Mandiant (± pefile on large)
      - Forced: malcat | capa-rs | capa/mandiant
      - Never invent capa via pe_imports; never treat empty/timeout as checklist green
    """
    try:
        size = os.path.getsize(sample_path) if sample_path and os.path.exists(sample_path) else 0
    except OSError:
        size = 0

    mandiant_timeout = timeout if timeout is not None else _capa_mandiant_timeout(size)
    malcat_timeout = timeout if timeout is not None else _capa_malcat_timeout(size)
    engine_env = (os.environ.get("CADRE_CAPA_ENGINE") or "auto").strip().lower()
    large = size >= LARGE_SIZE_BYTES

    def _capa_incomplete(reason: str, *, tried: list[str]) -> dict:
        return {
            "error": f"capa incomplete: {reason}",
            "incomplete": True,
            "timeout_s": mandiant_timeout,
            "sample_size": size,
            "duration_s": 0,
            "engine": "capa",
            "tried": tried,
            "hint": (
                "Use pe_imports + malcat + ghidra/ida for evidence. "
                "Install Malcat ≥0.9.15 for native capa (malcat.capa.py)."
            ),
        }

    def _after_rs_miss(reason: str) -> dict:
        tried = [reason]
        if large:
            brief = _capa_mandiant_only(
                sample_path, timeout=min(90, mandiant_timeout), size=size,
                t0=time.time(), fallback_from=reason,
            )
            tried.append("mandiant-brief")
            if int(brief.get("rule_count") or 0) > 0:
                return brief
            pe_feat = _capa_mandiant_backend(
                sample_path, backend="pefile", timeout=90, size=size,
                t0=time.time(), fallback_from=f"{reason}+mandiant_miss",
            )
            tried.append("capa-pefile")
            if int(pe_feat.get("rule_count") or 0) > 0:
                return pe_feat
            return _capa_incomplete(
                f"{reason}; mandiant+pefile backends failed",
                tried=tried,
            )
        return _capa_mandiant_only(
            sample_path, timeout=mandiant_timeout, size=size,
            t0=time.time(), fallback_from=reason,
        )

    def _try_capa_rs() -> dict:
        t0 = time.time()
        out_path = None
        rs_timeout = min(60, mandiant_timeout)
        rs_bin = None
        for cand in (
            "/opt/revai/bin/capa-rs",
            "/usr/local/bin/capa-rs",
            str(Path.home() / ".local/bin/capa-rs"),
            "capa-rs",
        ):
            if os.path.isfile(cand) or shutil.which(cand):
                rs_bin = cand
                break
        if not rs_bin:
            return _after_rs_miss("no-capa-rs")
        try:
            import tempfile
            fd, out_path = tempfile.mkstemp(prefix="capa-rs-", suffix=".json")
            os.close(fd)
            argv = [rs_bin, "--rules-path", CAPA_RULES, "-o", out_path, sample_path]
            proc = run_process_group(
                argv, capture_output=True, text=True, timeout=rs_timeout,
            )
            dt = round(time.time() - t0, 2)
            stdout = proc.stdout or ""
            stderr = proc.stderr or ""
            smda_fail = "SMDAError" in stdout or "SMDAError" in stderr
            payload = None
            out_bytes = Path(out_path).stat().st_size if out_path and os.path.isfile(out_path) else 0
            if proc.returncode == 0 and out_bytes > 0 and not smda_fail:
                try:
                    payload = json.loads(Path(out_path).read_text())
                except Exception:
                    payload = None
            if isinstance(payload, dict):
                rules = _capa_rules_payload(payload)
                if rules:
                    return _capa_success(
                        rules, timeout=rs_timeout, size=size, dt=dt,
                        engine="capa-rs", capa_bin=rs_bin,
                    )
            return _after_rs_miss("capa-rs-smda" if smda_fail else "capa-rs-empty")
        except subprocess.TimeoutExpired:
            return _after_rs_miss("capa-rs-timeout")
        except FileNotFoundError:
            return _after_rs_miss("capa-rs-missing")
        except Exception as e:
            return {
                "error": str(e),
                "timeout_s": mandiant_timeout,
                "sample_size": size,
                "duration_s": round(time.time() - t0, 2),
                "engine": "capa-rs",
                "capa_bin": rs_bin,
            }
        finally:
            if out_path:
                try:
                    os.unlink(out_path)
                except OSError:
                    pass

    # Forced Mandiant
    if engine_env in ("capa", "python", "mandiant"):
        if large:
            return _after_rs_miss("mandiant-forced-large")
        return _capa_mandiant_only(
            sample_path, timeout=mandiant_timeout, size=size, t0=time.time()
        )

    # Forced capa-rs (skip malcat)
    if engine_env in ("capa-rs", "capars", "rs"):
        return _try_capa_rs()

    # Forced malcat only
    if engine_env in ("malcat", "malcat-capa", "malcat_capa"):
        hit = _capa_malcat_only(
            sample_path, timeout=malcat_timeout, size=size, t0=time.time()
        )
        if int(hit.get("rule_count") or 0) > 0:
            return hit
        return _capa_incomplete(
            hit.get("error") or "malcat-capa miss",
            tried=["malcat-capa"],
        )

    # auto: Malcat native first (0.9.15+), then legacy chain
    if _resolve_malcat_capa():
        hit = _capa_malcat_only(
            sample_path, timeout=malcat_timeout, size=size, t0=time.time()
        )
        if int(hit.get("rule_count") or 0) > 0:
            return hit
        # Malcat ran CLEAN (returncode 0) but found 0 rules. If the packer
        # checklist flags the sample, "0 capabilities" is the honest outcome:
        # a packer stub has no real code to analyze pre-unpack. Accept it as a
        # packed-stub success and NEVER fall through to the Mandiant CLI —
        # which errors on intentionally-corrupt packed headers (e.g. UPack).
        if hit.get("returncode") == 0:
            try:
                pk = run_packer_scan(sample_path)
            except Exception:
                pk = {}
            if str(pk.get("label") or "") in ("packed", "suspicious"):
                hit.pop("error", None)
                hit.pop("incomplete", None)
                hit["ok"] = True
                hit["packed_stub"] = True
                hit["rule_count"] = 0
                hit["packer"] = pk.get("name") or pk.get("label")
                hit["note"] = (
                    "0 capabilities: packer-flagged stub "
                    "(no code to analyze pre-unpack)"
                )
                return hit
        # fall through with reason recorded by next stage
        miss_reason = hit.get("error") or "malcat-capa-miss"
    else:
        miss_reason = "malcat-capa-missing"

    if size < 2 * 1024 * 1024:
        return _capa_mandiant_only(
            sample_path, timeout=mandiant_timeout, size=size,
            t0=time.time(), fallback_from=miss_reason,
        )

    return _try_capa_rs()


#: Strings that carry indicator value rather than prose. These claim the sample
#: budget FIRST, because losing one costs the report real evidence.
#:
#: Found 2026-10-02 on win32k_dll. The DLL contains seven UTF-16 registry paths
#: -- including `Software\Microsoft\Windows NT\CurrentVersion\Winlogon\
#: SpecialAccounts\UserList`, a textbook logon-hijack plus account-enumeration
#: chain -- and FLOSS reported all of them under `static_strings` (817 of them).
#: The sampler took 80 in category-priority order and `static_strings` is
#: consumed LAST, so all 80 slots went to `decoded_strings` (89) and
#: `static_strings` contributed nothing at all.
#:
#: The report was then written without them and filled the gap from training
#: data: Malcat's abbreviated `Software\Microso..Version\Winlogon` came back
#: spelled out as a path that does not exist. The model was reconstructing
#: because the prompt never contained the evidence -- so the sampling, not the
#: model, was what needed fixing.
_IOC_URL_RE = re.compile(r"(?i)\b(?:https?|ftp|file)://|\bwww\.[a-z0-9-]+\.")
_IOC_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IOC_EMAIL_RE = re.compile(r"(?i)\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
#: A registry path: an HK* hive or a SOFTWARE/SYSTEM root (both unambiguous).
_IOC_REGISTRY_RE = re.compile(
    r"(?i)\bHK(?:LM|CU|CR|U|CC|EY_[A-Z_]+)\\|"
    r"\b(?:SOFTWARE|SYSTEM|SAM|SECURITY)\\")
#: Two backslash-separated segments also catch hive-less subkeys -- but a
#: segment pair whose every part is an escape token (`\x41\x42`,
#: `\u0041\u0042`) is decoder/regex text, not a path. Without the filter those
#: strings claimed budget BEFORE filler, displacing exactly the real evidence
#: the priority exists to protect (2026-10-03 review finding).
_IOC_SUBKEY_PAIR_RE = re.compile(r"\\[^\\\s]{2,}\\[^\\\s]{2,}")
_IOC_ESCAPE_TOKEN_RE = re.compile(r"(?i)^[a-z][0-9a-f]{1,4}$")
#: IPv6 (full form, or compressed with a real multi-hex prefix) and a GUID in
#: braces: both are real indicators that previously fell to the filler pool.
#: The compressed form requires a 2-4 hex-char prefix, so C++ scope text
#: (`a::b`, `std::vector`) does not read as an address; the loopback `::1` is
#: deliberately not an indicator, matching the claim checker's placeholder
#: ranges.
_IOC_IPV6_RE = re.compile(
    r"(?i)(?:^|[\s\"'(])("
    r"(?:[0-9a-f]{1,4}:){3,}[0-9a-f:]{0,4}"
    r"|[0-9a-f]{2,4}::[0-9a-f:]{1,}"
    r")(?:$|(?=[\s\"')]))")
_IOC_GUID_RE = re.compile(
    r"(?i)\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}")
_IOC_PATH_RE = re.compile(r"(?i)(?:\b[A-Z]:\\|\\\\|%[A-Z_]+%\\)")
#: Named kernel objects: `Global\` / `Local\` prefixed mutexes and events. One
#: separator only, so the registry rule above does not catch them.
_IOC_MUTEX_RE = re.compile(r"(?i)\b(?:Global|Local)\\[A-Za-z0-9_.$-]{3,}")
#: Extensions worth spending budget on. `dll`, `sys`, `tmp`, `dat`, `log`,
#: `ini` and `cfg` are deliberately EXCLUDED: in a strings dump they are almost
#: entirely import-table and CRT noise (`kernel32.dll` matched on the first
#: attempt, which is precisely the false positive this priority is supposed to
#: avoid), and the import table already records those authoritatively. The
#: script and executable types are the diagnostic ones, and are what a
#: CreateProcess-style invocation actually names.
_IOC_INTERESTING_EXT_RE = re.compile(
    r"(?i)\.(?:exe|bat|cmd|ps1|vbs|vbe|js|jse|hta|scr|pif|cpl|msi|jar|lnk)"
    r"(?:\b|$)")


def _is_ioc_shaped(s: str) -> bool:
    """True when a string looks like an indicator rather than program text.

    Conservative by design. A bare dotted token is far too ambiguous -- it
    matches `kernel32.dll`, capability names and version strings -- so domains
    are only claimed when an explicit scheme, `www.`, or a real TLD appears.
    Registry paths and URLs are unambiguous, and that is where the win32k_dll
    evidence loss actually happened.
    """
    if not s:
        return False
    if _IOC_SUBKEY_PAIR_RE.search(s):
        # Not every backslash-separated string is a path: only when at least
        # one segment is NOT an escape token does it carry path evidence.
        segments = [p for p in re.split(r"\\{2,}|\\", s) if p]
        if not all(_IOC_ESCAPE_TOKEN_RE.match(p) for p in segments):
            return True
    if _IOC_GUID_RE.search(s):
        return True
    if _IOC_IPV6_RE.search(s):
        return True
    return bool(
        _IOC_URL_RE.search(s)
        or _IOC_IP_RE.search(s)
        or _IOC_EMAIL_RE.search(s)
        or _IOC_REGISTRY_RE.search(s)
        or _IOC_PATH_RE.search(s)
        or _IOC_MUTEX_RE.search(s)
        or _IOC_INTERESTING_EXT_RE.search(s)
    )


_FLOSS_NOISE_URL_SUBSTRS = (
    "ns.adobe.com", "purl.org", "w3.org", "schemas.microsoft.com",
    "x:xmpmeta", "adobe.com/xap", "openxmlformats.org",
)
_GO_MARKERS = (b".gopclntab", b"Go build ID", b"\xff Go buildinf:")


def _is_go_binary_fast(sample_path: str) -> bool:
    """Cheap byte probe for Go binaries so FLOSS/GoReSym short-circuit cleanly."""
    try:
        with open(sample_path, "rb") as fh:
            data = fh.read(4 * 1024 * 1024)
        return any(m in data for m in _GO_MARKERS)
    except OSError:
        return False


def _is_floss_noise_string(s: str) -> bool:
    low = (s or "").lower()
    if any(tok in low for tok in _FLOSS_NOISE_URL_SUBSTRS):
        return True
    if low.startswith(("type..eq.", "type:.eq.", "go:itab.", "*struct {", "func(")) and len(low) > 40:
        return True
    return False


def _collect_floss_strings(
    data: dict, max_strings: int = 300
) -> tuple[list[str], dict[str, int], int, dict]:
    """Flatten floss --json -> (sample, per-category counts, total, ioc stats).

    ``max_strings`` caps what reaches the prompt. ``total`` sums category
    lengths (accuracy signal; avoids building a full unique-set on 100k+ string
    dumps).

    Sampling is shape-first: every IOC-shaped string claims budget before any
    filler does, and the counts of what did not fit are returned so a truncated
    indicator set is visible in the artifact instead of silent. Taking the
    first N in category order systematically starved `static_strings`, which is
    where plain registry paths and URLs live.
    """
    def _iter_strings(items):
        for item in items or []:
            if item is None:
                continue
            if isinstance(item, dict):
                s = item.get("string") or item.get("s") or ""
            else:
                s = str(item)
            if not s:
                continue
            s = s.strip()
            if len(s) >= 6:
                yield s[:512] if "://" in s else s[:200]

    per_category: dict[str, int] = {}
    ioc_hits: list[str] = []
    filler: list[str] = []
    seen_sample: set[str] = set()
    ioc_total = 0
    total = 0

    priority_categories = (
        "decoded_strings",
        "stack_strings",
        "tight_strings",
        "language_strings",
        "language_strings_missed",
        "static_strings",
    )

    def _consume(cat: str, items) -> None:
        nonlocal total, ioc_total
        n = 0
        for s in _iter_strings(items):
            n += 1
            total += 1
            if _is_floss_noise_string(s):
                continue
            if _is_ioc_shaped(s):
                ioc_total += 1
                if s not in seen_sample:
                    seen_sample.add(s)
                    ioc_hits.append(s)
            elif s not in seen_sample:
                seen_sample.add(s)
                filler.append(s)
        per_category[cat] = n

    if not isinstance(data, dict):
        data = {}
    inner = data.get("strings")
    if isinstance(inner, dict):
        for cat in priority_categories:
            _consume(cat, inner.get(cat) or [])
        for cat in inner.keys():
            if cat not in priority_categories:
                _consume(cat, inner.get(cat) or [])
    else:
        for cat in priority_categories:
            _consume(cat, data.get(cat) or [])

    ioc_kept = ioc_hits[:max_strings]
    sample = ioc_kept + filler[: max(0, max_strings - len(ioc_kept))]
    ioc_stats = {
        "ioc_shaped_total": ioc_total,
        # ioc_total counts OCCURRENCES across categories; the sampled/dropped
        # pair below is unique-based. Without the unique figure an artifact
        # could read "907 shaped, 300 sampled, 607 dropped" where most of the
        # 907 were the same string seen in several categories -- overstating
        # the evidence loss.
        "ioc_shaped_unique": len(ioc_hits),
        "ioc_shaped_sampled": len(ioc_kept),
        "ioc_shaped_dropped": max(0, len(ioc_hits) - len(ioc_kept)),
        "sample_budget": max_strings,
    }
    return sample, per_category, total, ioc_stats


def floss_extract(sample_path: str, max_strings: int | None = None,
                  timeout: int | None = None) -> dict:
    """Run FLOSS string extraction (V5.11).

    Always pass ``--language none`` so Rust/Go language extractors cannot hang
    large binaries (FLOSS 3.1 still auto-runs Rust under ``--only static``).

    ``timeout`` caps the size-based default so callers (e.g. quick_scan) can
    enforce the TOOL_MANIFEST wall budget.

    ``max_strings`` defaults to ``REVAI_FLOSS_MAX_STRINGS`` (300). It was 80
    until 2026-10-02, which is a volume question with a cheap answer -- 300 is
    still a fraction of a typical string table. The real defect was never the
    size but the ORDER: see _collect_floss_strings.
    """
    import os as _os
    if max_strings is None:
        try:
            max_strings = max(20, int(os.environ.get("REVAI_FLOSS_MAX_STRINGS", "300")))
        except (TypeError, ValueError):
            max_strings = 300
    fmt = _detect_format_for_tools(sample_path)
    if fmt not in ("pe", "dotnet"):
        return {
            "skipped": True,
            "fail_open": True,
            "reason": f"not_applicable:{fmt}",
            "error": f"FLOSS supports PE only (got {fmt})",
            "string_count": 0,
            "strings": [],
            "floss_profile": "skipped",
            "duration_s": 0.0,
        }
    try:
        size = _os.path.getsize(sample_path)
    except OSError:
        size = 0
    floss_limit = 0x1000000  # 16 MiB — hard limit in floss 3.x for decode
    profile = (_os.environ.get("CADRE_FLOSS_PROFILE") or "auto").strip().lower()
    if profile == "auto":
        if size >= LARGE_SIZE_BYTES or size > floss_limit or _is_go_binary_fast(sample_path):
            profile = "static"
        elif size >= 2 * 1024 * 1024:
            profile = "static_stack"
        else:
            profile = "full"
    # --language none: required for Rust/large PEs (hangs otherwise).
    lang_args = ["--language", "none"]
    if profile == "full" and size <= floss_limit:
        floss_timeout = 600
        only_args: list[str] = []
    elif profile == "static_stack" and size <= floss_limit:
        floss_timeout = 180
        only_args = ["--only", "static", "stack", "tight"]
    else:
        profile = "static"
        floss_timeout = 180
        only_args = ["--only", "static"]
    if size >= 2 * 1024 * 1024 and profile == "full":
        floss_timeout = min(floss_timeout, 180)
    if timeout is not None:
        floss_timeout = min(floss_timeout, int(timeout))

    def _strings_fallback(reason: str) -> dict:
        out = {
            "floss_ok": False,
            "static_only": True,
            "size_bytes": size,
            "size_exceeded_deobfuscate_limit": size > floss_limit,
            "fallback": "strings(1)",
            "fail_open": True,
            "reason": reason,
            "error": reason,
            "floss_profile": profile,
        }
        try:
            sp = run_process_group(
                ["strings", "-a", "-n", "8", sample_path],
                capture_output=True, text=True, timeout=120,
            )
            lines = [l.strip() for l in (sp.stdout or "").splitlines()
                     if 6 <= len(l.strip()) <= 300]
            out["static_strings"] = lines[:max_strings]
            out["static_string_count"] = len(lines)
            out["strings"] = lines[:max_strings]
            out["string_count"] = len(lines)
            if lines:
                out["salvaged"] = True
        except Exception as e:
            out["static_strings_error"] = str(e)
            out["fail_open"] = True
        return out

    t0 = time.time()
    cmd = ["floss", *lang_args, *only_args, "--json", sample_path]
    proc = None
    try:
        proc = run_process_group(
            cmd, capture_output=True, text=True, timeout=floss_timeout,
        )
    except subprocess.TimeoutExpired:
        # Full/decoded extraction can stall on installers/packers. Degrade to
        # static-only (fast, high-value) and retry before giving up. stack/tight
        # can still be pathological on installer-packed samples, so skip them.
        print(f"[floss_extract] {profile} timed out; retrying with --only static", flush=True)
        try:
            proc = run_process_group(
                ["floss", "--language", "none", "--only", "static", "--json", sample_path],
                capture_output=True, text=True, timeout=min(floss_timeout, 120),
            )
            if proc.returncode == 0 and (proc.stdout or "").strip():
                profile = "static"
        except subprocess.TimeoutExpired:
            proc = None
        if proc is None:
            return _strings_fallback(f"floss timed out after {floss_timeout}s")
    except Exception as e:
        return _strings_fallback(f"floss error: {e}")

    dt = round(time.time() - t0, 2)
    def _parse_floss(stdout_text: str, active_profile: str) -> dict | None:
        try:
            data = json.loads(stdout_text)
        except Exception as e:
            return _strings_fallback(f"floss json parse failed: {e}")
        strings, per_category, total, ioc_stats = _collect_floss_strings(
            data, max_strings=max_strings
        )
        if total <= 0:
            return None
        return {
            "floss_ok": True,
            "string_count": total,
            "strings_sampled": len(strings),
            "strings": strings,
            "per_category": per_category,
            **ioc_stats,
            "raw_key_total": len(data) if isinstance(data, dict) else 0,
            "floss_profile": active_profile,
            "floss_language": "none",
            "duration_s": dt,
            "size_bytes": size,
            "static_only": active_profile == "static" or size > floss_limit,
            "size_exceeded_deobfuscate_limit": size > floss_limit,
        }

    if proc.returncode == 0 and (proc.stdout or "").strip():
        parsed = _parse_floss(proc.stdout, profile)
        if parsed is not None:
            return parsed
        return _strings_fallback("floss returned zero strings")
    # Retry once with --only static when full/stack floss crashes (e.g. FLOSS
    # 3.x TypeError: 'NoneType' on UPX/resource-heavy PEs) before falling back
    # to strings(1).
    if proc.returncode != 0 and profile != "static":
        print(f"[floss_extract] {profile} failed (rc={proc.returncode}); retrying with --only static", flush=True)
        try:
            retry_proc = run_process_group(
                ["floss", "--language", "none", "--only", "static", "--json", sample_path],
                capture_output=True, text=True, timeout=min(floss_timeout, 120),
            )
            if retry_proc.returncode == 0 and (retry_proc.stdout or "").strip():
                parsed = _parse_floss(retry_proc.stdout, "static")
                if parsed is not None:
                    return parsed
        except Exception:
            pass
    return _strings_fallback(
        f"floss rc={proc.returncode}:{(proc.stderr or '')[-200:]}"
    )


_YARA_RULES_CACHE: dict[tuple[str, int, int], tuple[Any, int, list[str]]] = {}
_YARA_GENERIC_NOISE_RULES = frozenset({
    "domain", "contains_base64", "url", "ip", "ipv4", "ipv6", "email",
})

_YARA_GENERIC_INFORMATIONAL_RULES = frozenset({
    "contains_base64", "url", "domain", "ip", "ipv4", "ipv6", "email",
})


def _filter_yara_match(rule_name: str, str_hits: list[dict], sample_fmt: str) -> bool:
    """Return True if a YARA match is genuine signal, False if known header/format noise."""
    rl = (rule_name or "").lower()
    if rl.startswith("maldoc_") and sample_fmt in ("pe", "elf", "macho", "dotnet"):
        return False
    if rl in _YARA_GENERIC_NOISE_RULES and str_hits:
        if all(
            int(h.get("length") or 0) < 8 or int(h.get("offset") or 0) < 16
            for h in str_hits
        ):
            return False
    return True


def yara_scan(sample_path: str, rules_glob: str = YARA_RULES) -> dict:
    """Scan a sample with YARA rules via the in-process yara-x engine.

    Caches compiled rules in-process keyed by `(rules_glob, file_count, max_mtime)`
    and filters ultra-noisy header-offset generic hits + `maldoc_*` on PE/ELF.
    """
    import glob as _glob
    candidates = []
    for piece in rules_glob.replace(",", " ").split():
        if Path(piece).is_file():
            candidates.append(piece)
            continue
        for m in _glob.glob(piece):
            if Path(m).is_file():
                candidates.append(m)
    if not candidates:
        return {
            "error": f"no YARA rule files matched glob: {rules_glob!r}",
            "fail_open": True, "rule_count": 0, "matches": [], "engine": "yara-x",
        }
    try:
        from yara_x import Compiler, Scanner
    except ImportError:
        return {
            "error": "yara_x python module not installed (pip install yara-x)",
            "fail_open": True, "rule_count": 0, "matches": [], "engine": "yara-x",
        }

    candidates_sorted = sorted(candidates)
    try:
        max_mtime = max(int(os.path.getmtime(p)) for p in candidates_sorted)
    except OSError:
        max_mtime = 0
    cache_key = (rules_glob, len(candidates_sorted), max_mtime)
    cached = _YARA_RULES_CACHE.get(cache_key)
    if cached is not None:
        rules, ok_files, compile_errors = cached
    else:
        compiler = Compiler()
        compiler.enable_includes(True)
        compile_errors = []
        ok_files = 0
        for r in candidates_sorted:
            try:
                with open(r, encoding="utf-8", errors="replace") as fh:
                    compiler.add_source(fh.read(), origin=r)
                ok_files += 1
            except Exception as e:
                compile_errors.append(f"{r}: {e}")
        if ok_files == 0:
            return {
                "error": f"yara: 0/{len(candidates_sorted)} rule files compiled: {compile_errors[0] if compile_errors else 'unknown'}",
                "fail_open": True, "rule_count": 0, "matches": [], "engine": "yara-x",
            }
        try:
            rules = compiler.build()
        except Exception as e:
            return {
                "error": f"yara compile failed: {e}", "fail_open": True,
                "rule_count": 0, "matches": [], "engine": "yara-x",
            }
        _YARA_RULES_CACHE[cache_key] = (rules, ok_files, compile_errors)

    scanner = Scanner(rules)
    scanner.set_timeout(120)
    try:
        res = scanner.scan_file(sample_path)
    except Exception as e:
        return {
            "error": f"yara scan failed: {e}", "fail_open": True,
            "rule_count": 0, "matches": [], "engine": "yara-x",
        }

    sample_fmt = _detect_format_for_tools(sample_path)
    all_matches: list[dict] = []
    informational_matches: list[dict] = []
    filtered_noise = 0
    for mr in res.matching_rules:
        str_hits = []
        for p in list(mr.patterns)[:8]:
            for m in list(p.matches)[:1]:
                str_hits.append({
                    "id": p.identifier,
                    "offset": int(m.offset),
                    "length": int(m.length),
                    "xor_key": int(m.xor_key) if m.xor_key is not None else None,
                })
        if not _filter_yara_match(mr.identifier, str_hits, sample_fmt):
            filtered_noise += 1
            continue
        entry = {
            "rule": mr.identifier,
            "path": sample_path,
            "strings": str_hits,
        }
        if (mr.identifier or "").lower() in _YARA_GENERIC_INFORMATIONAL_RULES:
            informational_matches.append(entry)
            continue
        all_matches.append(entry)

    result: dict[str, Any] = {
        "rule_count": len(all_matches),
        "matches": all_matches[:30],
        "informational_matches": informational_matches[:20],
        "engine": "yara-x",
        "rules_compiled": ok_files,
        "noise_filtered": filtered_noise,
    }
    if compile_errors and cached is None:
        if ok_files > 100:
            # Non-fatal errors in unrelated third-party rules (e.g., Android
            # `androguard` rules when scanning PE/ELF) must not mark a clean
            # scan incomplete or skew downstream verdicts.
            result["skipped_incompatible_rules"] = len(compile_errors)
            result["compile_errors_nonfatal"] = compile_errors[:10]
        else:
            result["compile_errors"] = compile_errors[:10]
            result["incomplete"] = True
    return result


def _unwrap_mcp_result(raw: Any) -> Any:
    if isinstance(raw, dict) and "content" in raw:
        content = raw["content"]
        if isinstance(content, list) and content:
            text = content[0].get("text", "")
            try:
                return json.loads(text)
            except (json.JSONDecodeError, TypeError):
                return text
    return raw


# MalCat feature profiles — what to fetch per pipeline phase
MALCAT_TRIAGE_VIEWS = [
    "anomalies", "yara_hits", "strings", "imports",
    "functions", "constants", "anomaly_locations", "entropy", "sections",
]
MALCAT_TRIAGE_LIMITS = {
    "strings_max": 100, "imports_max": 100, "functions_max": 10,
    "anomaly_locations_max": 5, "decompile_top_n": 1,
}
MALCAT_DEEP_VIEWS = [
    "anomalies", "yara_hits", "strings", "imports", "sections", "entropy",
    "functions", "constants", "anomaly_locations", "carved", "virtual_files",
    "structures", "decompile", "script_decompile", "unpack_donut",
]
MALCAT_DEEP_LIMITS = {
    "strings_max": 300, "imports_max": 300, "functions_max": 30,
    "anomaly_locations_max": 50, "decompile_top_n": 3,
}


def _whole_file_shannon_bits(path: Path) -> float | None:
    """Whole-file Shannon entropy (bits/byte), streaming. None if unreadable.

    Malcat's `entropy` field is NOT whole-file entropy (verified 2026-08-12:
    getdown 5.54 bits/byte vs malcat 104) — reports that cite it unlabeled
    publish factually wrong numbers. This is the ground-truth value we
    annotate onto the malcat result.
    """
    if not path.is_file():
        return None
    freq = [0] * 256
    total = 0
    try:
        with path.open("rb") as f:
            while True:
                chunk = f.read(1 << 20)
                if not chunk:
                    break
                for b in chunk:
                    freq[b] += 1
                total += len(chunk)
    except OSError:
        return None
    if not total:
        return 0.0
    import math
    e = -sum((c / total) * math.log2(c / total) for c in freq if c)
    return e if e else 0.0


def _annotate_malcat_entropy(res: dict | None, sample_path: str) -> dict | None:
    """Replace malcat's misleading `entropy` field with ground truth.

    Keeps the raw value as `entropy_malcat_raw`; the plain `entropy` key
    carries whole-file Shannon bits/byte so every downstream consumer
    (prompts, evidence tables, reports) sees the correct number.
    """
    if not isinstance(res, dict):
        return res
    if "file_summary" not in res or res.get("error"):
        return res
    try:
        bits = _whole_file_shannon_bits(Path(sample_path))
    except Exception as e:
        res["entropy_note"] = f"entropy annotation failed: {e}"
        return res
    if bits is None:
        return res
    fs = res["file_summary"]
    if isinstance(fs, dict):
        raw = fs.get("entropy")
        fs["entropy_malcat_raw"] = raw
        fs["entropy"] = round(bits, 2)
        fs["entropy_source"] = "whole_file_shannon_revai"
        # Annotate PE overlay size/offset directly via pefile when absent.
        if not fs.get("overlay_size") and str(fs.get("type") or "").upper() == "PE":
            try:
                import pefile as _pf
                _pe = _pf.PE(sample_path, fast_load=True)
                ov_off = _pe.get_overlay_data_start_offset()
                _pe.close()
                fsize = os.path.getsize(sample_path)
                if ov_off and 0 < ov_off < fsize:
                    fs["overlay_offset"] = int(ov_off)
                    fs["overlay_size"] = int(fsize - ov_off)
            except Exception:
                pass
    res["entropy_bits"] = round(bits, 2)
    res["entropy_malcat_raw"] = fs.get("entropy_malcat_raw") if isinstance(fs, dict) else None
    return res


def section_source_rels(sha: str, titles: list[str]) -> set[str]:
    """RC-97/B1: the artifact rels a section's writer prompt must carry.

    The writer can only cite rows it can SEE, so a section's prompt slice
    must include exactly the artifacts its row manifest draws from, plus the
    small run-bound artifacts every section's body references (the verdict
    of record, the deep-dive summary, the attested IoCs, the generated rule
    metadata). This is the closed-citation contract (Fix 3) made concrete at
    the prompt layer: the manifest is the source of truth for what the
    writer sees.
    """
    mode = os.environ.get("REVAI_RUN_MODE", "").strip() or None
    if __package__ and __package__.startswith("revai"):
        from revai.core.report_defs import SECTION_NAME_ALIASES, _section_row_sources
    else:
        from core.report_defs import SECTION_NAME_ALIASES, _section_row_sources
    rels = {"dynamic-analysis-status.json"}
    for title in titles:
        canonical = SECTION_NAME_ALIASES.get(title, title)
        resolved = _section_row_sources(sha, canonical, mode)
        if not resolved:
            continue
        _root, sources = resolved
        for rel, _array_path, _label in sources:
            rels.add(rel)
    # The corpus slice can only carry artifacts the corpus renderer knows
    # (REPORT_SOURCE_EVIDENCE_ARTIFACTS); verdict/iocs rows reach the writer
    # through the curated evidence cards, not this block.
    return rels & set(REPORT_SOURCE_EVIDENCE_ARTIFACTS)


def _decompile_budget() -> dict:
    """RC-97/A1: the SAMPLE-WIDE decompilation budget.

    The operator's directive: "we got malcat/Ghidra/IDA Pro with which we
    should be able to decipher every piece of code within the PE." The old
    loop decompiled the first 1/3 functions of malcat's ranked list; the
    budget now walks the whole ranked list under an explicit count cap and
    wall-clock share, recording every skip with its reason. Defaults are ON
    (100 functions / 1200 s) because deciphering the code is the pipeline's
    purpose, not an optional extra; the wall-clock bound keeps a
    thousand-function sample from starving the rest of the deep dive.
    """
    max_funcs = int(os.environ.get("REVAI_DECOMPILE_MAX_FUNCS") or 100)
    budget_s = float(os.environ.get("REVAI_DECOMPILE_BUDGET_S") or 1200)
    return {"max_funcs": max(1, max_funcs), "budget_s": max(30.0, budget_s)}


def malcat_analyze(sample_path: str, views: list[str] | None = None,
                   profile: str = "deep", limits: dict | None = None,
                   timeout: int | None = None) -> dict:
    """Comprehensive MalCat analysis — uses the full MCP toolset.

    Profile = "triage" (fast, signal-only) or "deep" (full).
    Pass `views` to override profile; pass `limits` to override caps.

    Calls (in order): analyse_file, analyse_infos, anomalies_list, yara_list,
    strings_top_list, symbols_search, fns_top_list, constants_list,
    file_list_carved, file_list_virtual_files, structs_list, script_decompile,
    unpack_donut (if .NET), anomaly_list_locations (for each high-signal
    anomaly), and fn_decompile for the top-N functions.

    Returns a dict with keys: analysis_id, path, file_summary, profile, limits,
    views (per-view raw results), functions (top-N), constants (URLs/IPs/
    registry), anomalies (with locations), carved_files, virtual_files,
    structures, decompilations, script_decompile, unpack_result, errors.
    """


    # MCP handshake can race (server prints PERSONAL-use WARNING then
    # closes before initialize). Retry once before failing the stage.
    last: dict | None = None
    deadline = (time.monotonic() + max(1.0, float(timeout))) if timeout is not None else None
    for attempt in range(1, 3):
        rem_timeout: float | None = None
        if deadline is not None:
            rem_timeout = deadline - time.monotonic()
            if rem_timeout <= 0:
                return _annotate_malcat_entropy(
                    last or {"error": f"malcat_analyze timed out after {timeout}s"},
                    sample_path,
                )
        last = _malcat_analyze_once(
            sample_path, views=views, profile=profile, limits=limits,
            timeout=rem_timeout if rem_timeout is not None else timeout,
        )
        err = str((last or {}).get("error") or "")
        retryable = (
            err.startswith("malcat_analyze top-level: MCP malcat closed")
            or ("timed out" in err and "total wall budget" not in err)
        )
        if not retryable:
            return _annotate_malcat_entropy(last, sample_path)
        print(
            f"[malcat_analyze] MCP closed on attempt {attempt}/2 — retrying",
            flush=True,
        )
    return _annotate_malcat_entropy(last, sample_path) or {"error": "malcat_analyze failed with no result"}

def _revai_tools_run(subcmd: str, sample_path: str, timeout: int) -> dict:
    """Run the revai-tools CLI (ships in this repo next to v2_lib.py);
    fail-open (recorded, never gates)."""
    _here = Path(__file__).resolve().parent
    _pkg_root = _here.parent if (_here.parent / "cli.py").is_file() else _here
    cli = _pkg_root / "cli.py"
    try:
        proc = run_process_group(
            [sys.executable, str(cli), subcmd, str(sample_path), "--json"],
            capture_output=True, text=True, timeout=timeout,
            cwd=str(_pkg_root),
        )
    except subprocess.TimeoutExpired:
        return {"error": f"revai_tools_{subcmd}: timeout", "fail_open": True,
                "skipped": True, "reason": "not_applicable:timeout"}
    except Exception as e:
        return {"error": f"revai_tools_{subcmd}: {type(e).__name__}: {e}",
                "fail_open": True, "skipped": True,
                "reason": "not_applicable:error"}
    if proc.returncode != 0 or not (proc.stdout or "").strip():
        return {"error": f"revai_tools_{subcmd}: rc={proc.returncode} {proc.stderr[:200]}",
                "fail_open": True, "skipped": True,
                "reason": "not_applicable:error"}
    try:
        data = json.loads(proc.stdout)
    except Exception as e:
        return {"error": f"revai_tools_{subcmd}: invalid json {e}",
                "fail_open": True, "skipped": True,
                "reason": "not_applicable:error"}
    data.setdefault("engine", f"revai_tools_{subcmd}")
    data.setdefault("source", "revai_tools")
    return data


def revai_tools_sec(sample_path: str, timeout: int | None = None) -> dict:
    """Mitigations with consequence (PE claim-vs-fact, ELF header-fact)."""
    return _revai_tools_run("sec", sample_path, timeout or 120)


def revai_tools_sinks(sample_path: str, timeout: int | None = None) -> dict:
    """Dangerous-API call sites in named functions (r2-backed)."""
    return _revai_tools_run("sinks", sample_path, timeout or 300)


def revai_tools_audit(sample_path: str, timeout: int | None = None) -> dict:
    """Sink sites with exploitable argument provenance (r2-backed)."""
    return _revai_tools_run("audit", sample_path, timeout or 600)


def revai_tools_iocs(sample_path: str, timeout: int | None = None) -> dict:
    """IOC extraction extension: wallets + defanged output."""
    return _revai_tools_run("iocs", sample_path, timeout or 60)


def _malcat_analyze_once(sample_path: str, views: list[str] | None = None,
                         profile: str = "deep", limits: dict | None = None,
                         timeout: float | None = None) -> dict:
    if profile == "triage":
        if views is None:
            views = list(MALCAT_TRIAGE_VIEWS)
        if limits is None:
            limits = dict(MALCAT_TRIAGE_LIMITS)
    elif profile == "deep":
        if views is None:
            views = list(MALCAT_DEEP_VIEWS)
        if limits is None:
            limits = dict(MALCAT_DEEP_LIMITS)
    elif profile == "minimal":
        if views is None:
            views = ["anomalies", "yara_hits", "imports"]
        if limits is None:
            limits = dict(MALCAT_TRIAGE_LIMITS)
    else:
        return {"error": f"unknown profile: {profile}"}

    allowed = {
        "anomalies", "strings", "imports", "sections", "yara_hits",
        "entropy", "capa_summary", "functions", "constants", "carved",
        "virtual_files", "structures", "script_decompile", "unpack_donut",
        "decompile", "anomaly_locations",
    }
    bad = [v for v in views if v not in allowed]
    if bad:
        return {"error": f"unknown views: {bad}", "allowed": sorted(allowed)}

    if __package__ and __package__.startswith("revai"):
        from revai.core.evidence_pack import MCP_MALCAT
        from revai.core.llm_transport import DEFAULT_MCP_SCOPES, McpJsonClient
    else:
        from core.evidence_pack import MCP_MALCAT
        from core.llm_transport import DEFAULT_MCP_SCOPES, McpJsonClient
    if timeout is not None:
        total_budget = max(1.0, float(timeout))
    else:
        try:
            total_budget = float(os.environ.get("REVAI_MALCAT_BUDGET_S", "1200") or "1200")
        except (TypeError, ValueError):
            total_budget = 1200.0
    try:
        cli = McpJsonClient(
            MCP_MALCAT,
            extra_args=["--num_analyses", "5"],
            name="malcat",
            scopes=list(DEFAULT_MCP_SCOPES.values()),
            timeout=min(total_budget, 120.0),
            total_budget_s=total_budget,
        )
    except Exception as e:
        err = f"malcat_analyze top-level: {e}"
        if "personal use only" in err.lower() or "personal-use" in err.lower():
            return {"error": err, "license_limited": True,
                    "license_status": "personal_use_only"}
        return {"error": err}
    out: dict[str, Any] = {
        "analysis_id": None,
        "path": sample_path,
        "profile": profile,
        "limits": limits,
        "file_summary": None,
        "views": {},
        "functions": [],
        "constants": [],
        "anomalies": [],
        "carved_files": [],
        "virtual_files": [],
        "structures": [],
        "decompilations": {},
        "license_limited": False,
        "script_decompile": None,
        "unpack_result": None,
        "errors": [],
    }
    try:
        # 1. Open the file
        info = cli.call_tool("analyse_file", {"path": sample_path})
        if not isinstance(info, dict):
            return {"error": "analyse_file returned non-dict", "raw": info}
        analysis_id = info.get("analysis_id")
        if analysis_id is None:
            return {"error": "analyse_file returned no analysis_id", "raw": info}
        out["analysis_id"] = analysis_id

        # 2. File summary (always — for all views)
        try:
            out["file_summary"] = cli.call_tool("analyse_infos", {"analysis_id": analysis_id})
        except Exception as e:
            out["errors"].append(f"analyse_infos: {e}")

        # 3. Anomalies (with locations for high-signal ones)
        if "anomalies" in views or "anomaly_locations" in views:
            try:
                anoms = cli.call_tool("anomalies_list", {"analysis_id": analysis_id})
                if isinstance(anoms, list):
                    out["anomalies"] = anoms
                    out["views"]["anomalies"] = anoms
            except Exception as e:
                out["errors"].append(f"anomalies_list: {e}")
            if "anomaly_locations" in views:
                locations: dict = {}
                loc_max = limits.get("anomaly_locations_max", 5)
                loc_count = 0
                for anom in (out["anomalies"] or []):
                    if loc_count >= loc_max:
                        break
                    name = anom.get("name") if isinstance(anom, dict) else None
                    if not name or name not in _HIGH_SIGNAL_ANOMALIES:
                        continue
                    try:
                        locs = cli.call_tool(
                            "anomaly_list_locations",
                            {"analysis_id": analysis_id, "anomaly_name": name},
                        )
                        if locs:
                            sample = []
                            for loc in (locs if isinstance(locs, list) else [])[:5]:
                                if isinstance(loc, dict):
                                    sample.append({
                                        "ea": loc.get("ea"),
                                        "context": str(loc.get("context") or loc.get("description") or "")[:200],
                                    })
                            if sample:
                                locations[name] = sample
                                loc_count += 1
                    except Exception as e:
                        out["errors"].append(f"anomaly_list_locations({name}): {e}")
                out["views"]["anomaly_locations"] = locations

        # 4. YARA matches
        if "yara_hits" in views:
            try:
                yara = cli.call_tool("yara_list", {"analysis_id": analysis_id})
                out["views"]["yara_hits"] = yara
            except Exception as e:
                out["errors"].append(f"yara_list: {e}")

        # 5. Strings (top by length, capped per profile)
        if "strings" in views:
            strs_max = limits.get("strings_max", 100)
            try:
                strs = cli.call_tool("strings_top_list", {"analysis_id": analysis_id, "maximum_number_of_strings": strs_max})
                out["views"]["strings"] = strs
            except Exception as e:
                out["errors"].append(f"strings_top_list: {e}")

        # 6. Imports (via symbols_search, capped per profile)
        if "imports" in views:
            imps_max = limits.get("imports_max", 100)
            try:
                syms = cli.call_tool("symbols_search", {"analysis_id": analysis_id, "maximum_number_of_symbols": imps_max, "contains": ""})
                out["views"]["imports"] = syms
            except Exception as e:
                out["errors"].append(f"symbols_search: {e}")

        # 7. Sections + entropy (from file_summary.layout)
        if ("sections" in views or "entropy" in views) and isinstance(out["file_summary"], dict):
            layout = out["file_summary"].get("layout") or []
            if "sections" in views:
                out["views"]["sections"] = layout[:50]
            if "entropy" in views:
                out["views"]["entropy"] = {
                    "file_entropy": out["file_summary"].get("entropy"),
                    "regions": [
                        {"name": r.get("name"), "entropy": r.get("entropy"), "size": r.get("size")}
                        for r in (layout or [])[:50] if isinstance(r, dict)
                    ],
                }

        # 8. Functions (top, capped per profile)
        if "functions" in views or "capa_summary" in views:
            fns_max = limits.get("functions_max", 10)
            # RC-97/A1: when decompilation is requested, the ENUMERATION must
            # cover the decompile budget -- the ranked list is malcat's own
            # relevance order, and a `functions_max` smaller than the
            # decompile budget would hide the rows the budget is meant to
            # reach (re-run 12 lesson: the payload's list was capped at 30).
            if "decompile" in views:
                fns_max = max(fns_max, _decompile_budget()["max_funcs"])
            try:
                fns = cli.call_tool("fns_top_list", {"analysis_id": analysis_id, "maximum_number_of_functions": fns_max})
                if isinstance(fns, list):
                    out["functions"] = fns
                    out["views"]["functions"] = fns
            except Exception as e:
                out["errors"].append(f"fns_top_list: {e}")

        # 9. Constants (URLs, IPs, registry keys, suspicious immediates in code)
        if "constants" in views:
            try:
                consts = cli.call_tool("constants_list", {"analysis_id": analysis_id})
                if isinstance(consts, list):
                    out["constants"] = consts
                    out["views"]["constants"] = consts
            except Exception as e:
                out["errors"].append(f"constants_list: {e}")

        # 10. Carved files (only in deep profile)
        if "carved" in views:
            try:
                carved = cli.call_tool("file_list_carved", {"analysis_id": analysis_id})
                if isinstance(carved, list):
                    out["carved_files"] = carved
                    out["views"]["carved"] = carved
            except Exception as e:
                out["errors"].append(f"file_list_carved: {e}")

        # 11. Virtual files (only in deep profile)
        if "virtual_files" in views:
            try:
                vfiles = cli.call_tool("file_list_virtual_files", {"analysis_id": analysis_id})
                if isinstance(vfiles, list):
                    out["virtual_files"] = vfiles
                    out["views"]["virtual_files"] = vfiles
            except Exception as e:
                out["errors"].append(f"file_list_virtual_files: {e}")

        # 12. Structures (only in deep profile)
        if "structures" in views:
            try:
                structs = cli.call_tool("structs_list", {"analysis_id": analysis_id})
                if isinstance(structs, list):
                    out["structures"] = structs
                    out["views"]["structures"] = structs
            except Exception as e:
                out["errors"].append(f"structs_list: {e}")

        # 13. Decompile top-N functions (N per profile)
        # RC-97/A1 (2026-11-21, operator: "are we even deciphering every
        # piece of code within the PE?"): the old loop decompiled the FIRST
        # `decompile_top_n` functions of the ranked list (1 triage / 3 deep)
        # -- the sample's code was never the analysis target, only a sample
        # of it. The loop now walks malcat's OWN relevance-ranked list under
        # an explicit budget (count + wall clock), records every skip with
        # its reason, and emits a coverage summary the report layer publishes
        # (A3). Default ON: REVAI_DECOMPILE_MAX_FUNCS=100 /
        # REVAI_DECOMPILE_BUDGET_S=1200; the profile `decompile_top_n`
        # remains the floor for callers that do not set the env.
        if "decompile" in views:
            budget = _decompile_budget()
            fns = out["functions"] or []
            # Prioritize real subroutines ahead of pure import jump thunks so
            # capped decompile budgets examine actual sample code first.
            def _is_thunk(fn_item: object) -> bool:
                if not isinstance(fn_item, dict):
                    return False
                fname = str(fn_item.get("name") or "").strip().lower()
                return fname.startswith(("jmp_", "j_jmp_", "__imp_"))

            ordered_fns = [f for f in fns if not _is_thunk(f)] + [f for f in fns if _is_thunk(f)]
            cov = {
                "enumerated": len(fns),
                "budget_max_funcs": budget["max_funcs"],
                "budget_s": budget["budget_s"],
                "attempted": 0, "decompiled": 0, "failed": 0,
                "skipped_budget": 0, "skipped_cap": 0, "license_skipped": 0,
            }
            decomp_rows: list[dict] = []
            deadline = time.monotonic() + budget["budget_s"]
            for idx, fn in enumerate(ordered_fns):
                if idx >= budget["max_funcs"]:
                    cov["skipped_cap"] = len(fns) - idx
                    break
                if time.monotonic() > deadline:
                    cov["skipped_budget"] = len(fns) - idx
                    break
                if not isinstance(fn, dict):
                    continue
                ea = fn.get("ea") or fn.get("address")
                if ea is None:
                    continue
                cov["attempted"] += 1
                try:
                    decomp = cli.call_tool("fn_decompile", {"analysis_id": analysis_id, "ea": ea})
                    text = str(decomp) if decomp else ""
                    _stderr_fn = getattr(cli, "_stderr_text", None)
                    _stderr_txt = _stderr_fn() if callable(_stderr_fn) else ""
                    _combined_low = (text + "\n" + str(_stderr_txt or "")).lower()
                    if "personal use only" in _combined_low or "personal-use" in _combined_low:
                        # Malcat personal-use builds return a license stub or
                        # stderr warning instead of decompiled code; stop early
                        # so callers fall back cleanly to Ghidra/r2.
                        out["license_limited"] = True
                        out["license_status"] = "personal_use_only"
                        cov["license_skipped"] += 1
                        break
                    if decomp:
                        out["decompilations"][str(ea)] = {
                            "name": fn.get("name", ""),
                            "decompilation": text[:4000],
                        }
                        decomp_rows.append({
                            "ea": ea, "name": fn.get("name", ""),
                            "decompilation": text[:4000],
                        })
                        cov["decompiled"] += 1
                    else:
                        cov["failed"] += 1
                except Exception as e:
                    _err_s = str(e)
                    _stderr_fn = getattr(cli, "_stderr_text", None)
                    _stderr_txt = _stderr_fn() if callable(_stderr_fn) else ""
                    if any(tok in (_err_s + "\n" + str(_stderr_txt or "")).lower()
                           for tok in ("personal use only", "personal-use")):
                        out["license_limited"] = True
                        out["license_status"] = "personal_use_only"
                        cov["license_skipped"] += 1
                        break
                    out["errors"].append(f"fn_decompile({ea}): {e}")
                    cov["failed"] += 1
            cov["decompiled"] = len(out["decompilations"])
            out["decompile_coverage"] = cov
            out["decompilation_rows"] = decomp_rows

        # 14. Script decompile (VBS, VBA, JS, PS1, Python, AutoIT — MalCat detects script engines)
        if "script_decompile" in views:
            try:
                scripts_in_file = any(
                    isinstance(v, dict) and (
                        "script" in str(v.get("kind", "")).lower() or
                        v.get("extension") in ("vbs", "vba", "js", "ps1", "py", "au3")
                    )
                    for v in (out["virtual_files"] or [])
                )
                if scripts_in_file:
                    out["script_decompile"] = cli.call_tool(
                        "script_decompile",
                        {"analysis_id": analysis_id, "output_path": "/tmp/script_decomp.txt"},
                    )
            except Exception as e:
                out["errors"].append(f"script_decompile: {e}")

        # 15. Donut unpack (for .NET samples — MalCat knows the Donut loader format)
        if "unpack_donut" in views:
            file_type = (out["file_summary"] or {}).get("type", "").lower() if isinstance(out["file_summary"], dict) else ""
            if "dotnet" in file_type or "msil" in file_type:
                try:
                    out["unpack_result"] = cli.call_tool(
                        "unpack_donut", {"analysis_id": analysis_id}
                    )
                except Exception as e:
                    out["errors"].append(f"unpack_donut: {e}")

        return out
    except Exception as e:
        msg = str(e)
        _stderr_fn = getattr(cli, "_stderr_text", None)
        _stderr_txt = _stderr_fn() if callable(_stderr_fn) else ""
        out["error"] = f"malcat_analyze top-level: {msg}"
        if any(tok in (msg + "\n" + str(_stderr_txt or "")).lower()
               for tok in ("personal use only", "personal-use")):
            out["license_limited"] = True
            out["license_status"] = "personal_use_only"
        return out
    finally:
        cli.close()


def paginate_decompilation_text(
    text: str,
    line_offset: int = 0,
    max_lines: int = 250,
) -> tuple[str, dict]:
    """Slice decompiled pseudocode by line range and return pagination metadata."""
    lines = (text or "").splitlines()
    total = len(lines)
    start = max(0, int(line_offset or 0))
    limit = max(1, int(max_lines or 250))
    end = min(total, start + limit)
    sliced = "\n".join(lines[start:end])
    has_more = end < total
    meta = {
        "line_offset": start,
        "max_lines": limit,
        "total_lines": total,
        "returned_lines": max(0, end - start),
        "has_more": has_more,
        "next_line_offset": end if has_more else None,
    }
    return sliced, meta


def _ghidra_decompile_via_sql(
    session_id: str,
    sha: str,
    function: str,
    *,
    line_offset: int = 0,
    max_lines: int = 250,
    ida_loaded: bool = False,
) -> dict:
    """Decompile/fetch pseudocode for one function directly from ghidrasql."""
    fn = str(function or "").strip()
    if not fn:
        return {"session_id": session_id, "sha256": sha, "function": function, "error": "empty function"}
    dec_addr: int | None = None
    m_fun = re.match(r"^(?:FUN_|func_|sub_)([0-9a-fA-F]+)$", fn)
    try:
        if fn.lower().startswith("0x") or fn.isdigit():
            dec_addr = int(fn, 0)
        elif m_fun:
            dec_addr = int(m_fun.group(1), 16)
    except ValueError:
        dec_addr = None

    esc_name = fn.replace("'", "''")
    clauses = [f"LOWER(func_name) = LOWER('{esc_name}')"]
    if dec_addr is not None:
        clauses.insert(0, f"CAST(func_addr AS TEXT) = '{dec_addr}'")
    sql = (
        "SELECT func_addr, func_name, prototype, text, is_stale "
        f"FROM pseudocode WHERE {' OR '.join(clauses)} "
        "ORDER BY CASE WHEN COALESCE(CAST(is_stale AS INTEGER), 0) = 0 THEN 0 ELSE 1 END "
        "LIMIT 1"
    )
    client = get_ghidra_sql_client()
    res = client.ghidra_query(session_id, sql, max_rows=1)
    rows = res.get("rows") or []
    if not rows:
        hint = " (IDA is loaded — try ida_decompile instead)" if ida_loaded else ""
        return {
            "session_id": session_id,
            "sha256": sha,
            "function": function,
            "error": f"function {fn!r} not found in ghidrasql pseudocode{hint}",
        }
    row = rows[0]
    raw_text = row.get("text") or ""
    sliced_text, page_meta = paginate_decompilation_text(
        raw_text, line_offset=line_offset, max_lines=max_lines
    )
    return {
        "session_id": session_id,
        "sha256": sha,
        "function": function,
        "decompilation": {
            "function": row.get("func_name") or fn,
            "func_addr": row.get("func_addr"),
            "prototype": row.get("prototype"),
            "pseudocode": sliced_text,
            "source": "ghidrasql.pseudocode",
            **page_meta,
        },
    }


def ghidra_decompile(
    session_id: str,
    function: str,
    *,
    line_offset: int = 0,
    max_lines: int = 250,
) -> dict:
    """Decompile one function directly via ghidrasql.pseudocode (or optional ghidra-rpc MCP)."""
    if __package__ and __package__.startswith("revai"):
        from revai.core.llm_transport import DEFAULT_MCP_SCOPES, McpJsonClient, load_session_for_id
    else:
        from core.llm_transport import DEFAULT_MCP_SCOPES, McpJsonClient, load_session_for_id
    session = load_session_for_id(session_id)
    sha = session["sha256"]
    ida_loaded = bool(session.get("ida_session_id") or session.get("ida_db_path"))
    binary = Path(session["sample_path"]).name

    if not GHIDRA_RPC_MCP or not Path(GHIDRA_RPC_MCP).is_file():
        return _ghidra_decompile_via_sql(
            session_id, sha, function,
            line_offset=line_offset, max_lines=max_lines, ida_loaded=ida_loaded,
        )

    cli = McpJsonClient(
        GHIDRA_RPC_MCP,
        name="ghidra_rpc",
        scopes=list(DEFAULT_MCP_SCOPES.values()),
    )
    try:
        load = cli.call_tool("load_binary", {"path": session["sample_path"]})
        if isinstance(load, dict) and load.get("binary"):
            binary = load["binary"]
        result = cli.call_tool(
            "decompile_function",
            {"binary": binary, "function": function},
        )
        if isinstance(result, dict):
            code = result.get("pseudocode") or result.get("decompiled") or result.get("text")
            if isinstance(code, str):
                sliced_code, page_meta = paginate_decompilation_text(
                    code, line_offset=line_offset, max_lines=max_lines
                )
                key = "pseudocode" if "pseudocode" in result else ("decompiled" if "decompiled" in result else "text")
                result = {**result, key: sliced_code, **page_meta}
        return {
            "session_id": session_id,
            "sha256": sha,
            "function": function,
            "decompilation": result,
        }
    except Exception:
        return _ghidra_decompile_via_sql(
            session_id, sha, function, line_offset=line_offset, max_lines=max_lines
        )
    finally:
        try:
            cli.call_tool("save_project", {"binary": binary})
        except Exception:
            pass
        cli.close()


def cap_rows_for_prompt(evidence_table: dict) -> str:
    result = evidence_table.get("result") or {}
    rows = result.get("rows", []) or []
    rows = rows[:MAX_ROWS_DEFAULT]
    engine = evidence_table.get("engine", "?")
    out = [f"engine: {engine}", f"label: {evidence_table.get('label', '?')}"]
    out.append(f"sql: {evidence_table.get('sql', '')}")
    if evidence_table.get("error"):
        out.append(f"error: {evidence_table['error']}")
    elif not rows:
        out.append("rows: (empty)")
    else:
        keys = list(rows[0].keys())
        out.append("columns: " + ", ".join(keys))
        for r in rows:
            out.append("  " + " | ".join(str(r.get(k, "")) for k in keys))
    return "\n".join(out)


def synthesize_verdict_v1(evidence: dict) -> dict:
    """Rule-based secondary verdict.

    Generic YARA/capa counts alone can never select `malicious` (one generic
    rule used to score 50 = instant malicious). Malicious requires a strict
    behavioral-intent signal in the actual evidence (rule names, pe_imports,
    Ghidra/IDA, Malcat, revai-tools, Speakeasy); protection/obfuscation-only
    evidence is calibrated with the shared `calibrate_verdict` gate.
    """
    score = 0
    findings: list[str] = []
    yara = evidence.get("yara", {}) or {}
    yara_names: list[str] = []
    family_hints: list[str] = []
    family_high = False
    _family_tokens = (
        "rat", "stealer", "trojan", "backdoor", "ransomware", "loader",
        "botnet", "worm", "rootkit", "spyware", "keylogger", "banker",
        "infostealer",
    )
    try:
        from core.evidence_pack import (  # type: ignore
            _YARA_NOISE_PREFIXES, _YARA_NOISE_RULES,
        )
    except Exception:
        try:
            from revai.core.evidence_pack import (  # type: ignore
                _YARA_NOISE_PREFIXES, _YARA_NOISE_RULES,
            )
        except Exception:
            _YARA_NOISE_RULES = {
                "hasrichsignature", "hasdebugdata", "hasdigitalsignature",
                "ispe32", "ispe64", "isconsole", "isgui", "isdll",
                "win_files_operation", "win_registry", "win_mutex",
                "win_token", "win_hook", "win_private_profile",
                "anti_dbg", "screenshot", "pe_features",
            }
            _YARA_NOISE_PREFIXES = (
                "ispe", "iswindows", "microsoft_", "microsoft_visual_", "msvc_",
            )

    def _is_noise_yara(name: str) -> bool:
        low = name.strip().lower()
        return (
            not low
            or low in _YARA_NOISE_RULES
            or low.startswith(_YARA_NOISE_PREFIXES)
            or (low.startswith("cadre_v2_") and not family_high)
        )

    for m in (yara.get("matches") or yara.get("hits") or []):
        if isinstance(m, dict):
            nm = str(m.get("rule") or m.get("name") or "").strip()
            meta = m.get("meta") if isinstance(m.get("meta"), dict) else {}
            sev = str(m.get("severity") or meta.get("severity") or "").lower()
            fam = str(m.get("family") or meta.get("family") or "").lower()
            low_nm = nm.lower()
            is_noise = (
                not low_nm
                or low_nm in _YARA_NOISE_RULES
                or low_nm.startswith(_YARA_NOISE_PREFIXES)
            )
            if nm and not is_noise and (
                any(t in low_nm for t in _family_tokens)
                or (fam and fam not in {"unknown", "generic", "auto"})
            ):
                family_hints.append(nm)
                if sev == "high":
                    family_high = True
        else:
            nm = str(m or "").strip()
            low_nm = nm.lower()
            is_noise = (
                not low_nm
                or low_nm in _YARA_NOISE_RULES
                or low_nm.startswith(_YARA_NOISE_PREFIXES)
            )
            if nm and not is_noise and any(t in low_nm for t in _family_tokens):
                family_hints.append(nm)
        if nm and not _is_noise_yara(nm):
            yara_names.append(nm)
    yara_count = len(yara_names)
    if yara_count > 0:
        # Generic rule-count alone can only raise the verdict to suspicious;
        # malicious additionally requires behavioral intent (or a high-severity
        # family rule).
        score += min(35, 20 * max(yara_count, len(yara_names)))
        findings.append(f"yara: {yara_count} matches")
    if family_hints:
        score += 20
        findings.append(f"yara_family: {', '.join(family_hints[:5])}")
    if family_high:
        score += 25
        findings.append("yara_family_high_severity")
    capa = evidence.get("capa", {}) or {}
    capa_names: list[str] = []
    for r in (capa.get("top_rules") or []):
        if isinstance(r, dict):
            nm = str(r.get("name") or "").strip()
        else:
            nm = str(r or "").strip()
        if nm:
            capa_names.append(nm)
    capa_count = int(capa.get("rule_count") or len(capa_names) or 0)
    if capa_count > 0:
        score += min(30, 10 * max(capa_count, len(capa_names)))
        findings.append(f"capa: {capa_count} rules")

    ev_parts = [json.dumps({"yara": yara_names, "capa": capa_names}, default=str)]
    for _k in ("pe_imports", "ghidra", "ida", "malcat", "revai_tools_sec",
               "revai_tools_sinks", "speakeasy", "summary", "key_evidence"):
        _v = evidence.get(_k)
        if _v:
            ev_parts.append(json.dumps(_v, default=str)[:20000])
    evidence_text = "\n".join(ev_parts)

    intent_hits: list[str] = []
    try:
        from core.evidence_pack import (  # type: ignore
            _BEHAVIORAL_INTENT_SIGNALS_STRICT, _signal_hits,
        )
    except Exception:
        try:
            from revai.core.evidence_pack import (  # type: ignore
                _BEHAVIORAL_INTENT_SIGNALS_STRICT, _signal_hits,
            )
        except Exception:
            _signal_hits = None  # type: ignore
            _BEHAVIORAL_INTENT_SIGNALS_STRICT = (
                "process injection", "persistence", "keylog", "exfil",
                "ransom", "credential", "c2", "registry", "createprocess",
                "writeprocessmemory", "createremotethread", "internetopen",
                "winhttp", "socket",
            )
    if callable(_signal_hits):
        intent_hits = _signal_hits(evidence_text, _BEHAVIORAL_INTENT_SIGNALS_STRICT)
    else:
        low = evidence_text.lower()
        intent_hits = [s for s in _BEHAVIORAL_INTENT_SIGNALS_STRICT if s in low]
    if intent_hits:
        score += min(55, 25 * len(intent_hits))
        findings.append(f"behavioral_intent: {', '.join(intent_hits[:5])}")

    if score >= 50 and (intent_hits or family_high):
        verdict = "malicious"
    elif score >= 20:
        verdict = "suspicious"
    else:
        verdict = "clean"
    out = {
        "verdict": verdict,
        "score": score,
        "findings": findings,
        "source": "fallback_v1",
    }
    try:
        from core.evidence_pack import calibrate_verdict  # type: ignore
    except Exception:
        try:
            from revai.core.evidence_pack import calibrate_verdict  # type: ignore
        except Exception:
            calibrate_verdict = None  # type: ignore
    if callable(calibrate_verdict):
        out = calibrate_verdict(out, evidence_text)
    return out




SANDBOX_WRAPPER = Path("/opt/scripts/run_agent_sandbox.sh")


def speakeasy_emulate(sample_path: str, timeout: int = SPEAKEASY_TIMEOUT) -> dict:
    """Windows native PE emulation (Mandiant Speakeasy / Unicorn).

    Callers must route via TOOL_MANIFEST (applies_to=["pe"] only). If invoked
    on .NET by mistake, refuse without loading Speakeasy — do not "try and fail".
    """
    out: dict[str, Any] = {"speakeasy_ok": False, "sample": sample_path}
    fmt = _detect_format_for_tools(sample_path)
    if fmt != "pe":
        # Defense in depth — routing should have skipped this entirely.
        out.update({
            "skipped": True,
            "reason": f"not_applicable:{fmt}",
        })
        return out
    # Real Speakeasy API is load_module() + run_module() + get_json_report().
    # Old code called se.run_binary() which was removed in speakeasy 3.x.
    # Also: speakeasy depends on unicorn which on Python 3.12 needs distutils
    # (removed in 3.12+). Detect this and report cleanly.
    script = f"""
import json
from pathlib import Path
p = Path({sample_path!r})
if not p.is_file():
    print(json.dumps({{"speakeasy_ok": False, "error": "file missing"}}))
    raise SystemExit(0)
try:
    from speakeasy import Speakeasy
    se = Speakeasy()
    module = se.load_module(str(p))
    se.run_module(module)
    raw_report = se.get_json_report()
    if isinstance(raw_report, str):
        try:
            report = json.loads(raw_report)
        except Exception:
            report = {{"raw": raw_report[:4000]}}
    elif isinstance(raw_report, dict):
        report = raw_report
    else:
        report = {{"raw": str(raw_report)[:4000]}}
    # Support both Speakeasy 3.x (image_base/runs/processes/errors) and legacy v2 keys.
    def _as_list(val):
        if val is None:
            return []
        if isinstance(val, list):
            return val
        if isinstance(val, tuple):
            return list(val)
        if isinstance(val, dict):
            flat = []
            for k in sorted(val.keys(), key=str):
                v = val[k]
                if isinstance(v, (list, tuple)):
                    flat.extend(v)
                elif v not in (None, "", [], {{}}):
                    flat.append(v)
            return flat
        return [val]

    def _normalize_speakeasy_strings(raw, limit=30):
        out_s = []
        seen_s = set()
        for item in _as_list(raw):
            if isinstance(item, str):
                s = item.strip()
            elif isinstance(item, dict):
                s = str(item.get("value") or item.get("string") or item.get("data") or "").strip()
            elif item is None:
                s = ""
            else:
                s = str(item).strip()
            if not s:
                continue
            s = s[:200]
            if s in seen_s:
                continue
            seen_s.add(s)
            out_s.append(s)
            if len(out_s) >= limit:
                break
        return out_s

    runs = _as_list(report.get("runs"))
    api_calls = _as_list(report.get("api_calls"))
    key_events = _as_list(report.get("key_events"))
    entry_point = report.get("entry_point")
    net_events = []
    file_events = []
    reg_events = []
    for run in runs:
        if not isinstance(run, dict):
            continue
        if entry_point is None and run.get("start_addr") is not None:
            entry_point = run.get("start_addr")
        for api in _as_list(run.get("apis")):
            if len(api_calls) < 40:
                api_calls.append(api)
        ne = run.get("network_events") or {{}}
        if isinstance(ne, dict):
            for k, v in ne.items():
                if v:
                    net_events.append({{"kind": k, "count": len(v) if isinstance(v, list) else 1}})
        elif isinstance(ne, list):
            net_events.extend(ne[:10])
        fe = _as_list(run.get("file_access"))
        file_events.extend(fe[:15])
        re_ = _as_list(run.get("registry_access"))
        reg_events.extend(re_[:15])
    if not key_events and (net_events or file_events or reg_events):
        key_events = [
            *(("net:" + str(x))[:120] for x in net_events[:5]),
            *(("file:" + str(x))[:120] for x in file_events[:5]),
            *(("reg:" + str(x))[:120] for x in reg_events[:5]),
        ]
    errors = _as_list(report.get("errors"))
    summary = {{
        "speakeasy_ok": True,
        "report_version": report.get("report_version"),
        "arch": report.get("arch"),
        "file_type": report.get("file_type"),
        "module_base": report.get("image_base") or report.get("module_base"),
        "entry_point": entry_point,
        "key_events": key_events[:20],
        "api_calls": api_calls[:40],
        "network_events": net_events[:15],
        "file_access": file_events[:15],
        "registry_access": reg_events[:15],
        "errors": [str(e)[:200] for e in errors[:10]],
        "strings": _normalize_speakeasy_strings(report.get("strings"), limit=30),
    }}
    print(json.dumps(summary, default=str)[:12000])
except ModuleNotFoundError as e:
    # Python 3.12+ removed distutils; unicorn/speakeasy need it.
    print(json.dumps({{
        "speakeasy_ok": False,
        "error": f"module not found: {{e}}",
        "hint": "install setuptools<81 or python3-distutils; speakeasy is unsupported on Python 3.12+"
    }}))
except Exception as e:
    not_sup = "NotSupportedError" in type(e).__name__ or "not currently supported" in str(e).lower()
    print(json.dumps({{
        "speakeasy_ok": False,
        **({{"skipped": True, "reason": "not_supported"}} if not_sup else {{}}),
        "error": str(e)[:500],
    }}))
"""
    try:
        proc = run_process_group(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if proc.stdout.strip():
            try:
                parsed = json.loads(proc.stdout.strip().splitlines()[-1])
                out.update(parsed)
            except json.JSONDecodeError:
                out["stdout"] = proc.stdout[:2000]
        if proc.stderr:
            out["stderr"] = proc.stderr[:500]
        out["speakeasy_ok"] = out.get("speakeasy_ok", proc.returncode == 0)
    except subprocess.TimeoutExpired:
        out["error"] = "speakeasy: timeout"
    except Exception as e:
        out["error"] = str(e)
    return out


def frida_static_probe(sample_path: str) -> dict:
    """Lightweight Frida availability + PE import probe (no live injection).

    The output labels itself explicitly, because this result is cited by the
    report author: a static availability/import probe must never be narratable
    as a runtime execution. Found 2026-10-12 on msil_crypt_dotnet: the report
    claimed "Frida probing (version 17.18.0) with a hook on
    `mscoree.dll!_CorExeMain` ran but observed no runtime events" from exactly
    this output — a fabricated dynamic execution the cross-report gate caught.
    """
    out: dict[str, Any] = {
        "frida_available": False,
        "probe_kind": "static",
        "executed": False,
        "runtime_events": None,
        "note": (
            "This RevAI component is a static probe only: Frida "
            "availability/version plus PE import-derived hook CANDIDATES. "
            "No sample code was executed and no injection occurred through "
            "this component. Runtime traces are collected and attributed "
            "through separate paths such as WinRE. hook_candidates are import "
            "references a future runtime probe COULD hook, not hooks that ran."
        ),
    }
    try:
        proc = run_process_group(
            ["frida-ps", "--version"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        out["frida_available"] = proc.returncode == 0
        out["frida_version"] = (proc.stdout or proc.stderr).strip()[:80]
    except FileNotFoundError:
        out["error"] = "frida-tools not installed"
        return out
    except Exception as e:
        out["error"] = str(e)
        return out

    script = f"""
import json
from pathlib import Path
p = Path({sample_path!r})
info = {{"path": str(p), "exists": p.is_file()}}
if p.suffix.lower() in (".exe", ".dll", "") and p.is_file():
    try:
        import pefile
        pe = pefile.PE(str(p), fast_load=True)
        pe.parse_data_directories()
        imports = []
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT[:12]:
                dll = entry.dll.decode(errors="replace")
                for imp in entry.imports[:5]:
                    if imp.name:
                        imports.append(f"{{dll}}!{{imp.name.decode(errors='replace')}}")
        info["hook_candidates"] = imports[:30]
    except Exception as e:
        info["pe_error"] = str(e)[:200]
print(json.dumps(info))
"""
    try:
        proc = run_process_group(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if proc.stdout.strip():
            out["pe_probe"] = json.loads(proc.stdout.strip().splitlines()[-1])
    except Exception as e:
        out["pe_probe_error"] = str(e)
    return out


def hitl_checkpoint(agent: str, step: str, payload: dict, auto_approve: bool | None = None) -> dict:
    """
  HITL gate — writes /tmp/cadre-hitl/<agent>-<step>.json and (when
  CADRE_HITL_WAIT=1) polls until a human flips `approved` to true.

  Env vars:
    CADRE_HITL_WAIT=1      pause for human review before returning
    CADRE_HITL_TIMEOUT=N    fail-safe timeout in seconds (default 3600)
    CADRE_HITL_AUTO=1      force auto-approve (overrides CADRE_HITL_WAIT)

  Behavior:
    - CADRE_HITL_WAIT=1 + CADRE_HITL_AUTO unset: write `approved: False`,
      poll every 2s for `approved: True`, raise TimeoutError on expiry.
    - CADRE_HITL_AUTO=1 (or env unset): write `approved: True`, return
      immediately (fire-and-forget checkpoint for audit only).
    - The `auto_approve` arg defaults to None and is overridden by
      CADRE_HITL_AUTO/CADRE_HITL_WAIT. Pass True/False explicitly to
      force override either way (useful for tests).
  """
    def _write_checkpoint(path: Path, rec: dict) -> bool:
        try:
            path.write_text(json.dumps(rec, indent=2))
            return True
        except PermissionError:
            return False

    HITL_DIR.mkdir(parents=True, exist_ok=True)
    path = HITL_DIR / f"{agent}-{step}.json"

    wait = os.environ.get("CADRE_HITL_WAIT") == "1"
    auto = os.environ.get("CADRE_HITL_AUTO") == "1"

    if auto_approve is None:
        approved = auto or (not wait)
    else:
        approved = auto_approve

    record = {
        "agent": agent,
        "step": step,
        "ts": time.time(),
        "payload": payload,
        "approved": bool(approved),
        "wait_mode": wait,
        "auto_mode": auto,
    }
    if _write_checkpoint(path, record):
        pass
    elif wait and not auto:
        # Human gate REQUIRES the shared dir — fail loudly with a clear cause.
        raise PermissionError(
            f"HITL wait-mode requires writable {path} (fix ownership: "
            f"sudo chown -R $(id -un):$(id -gn) /tmp/cadre-hitl)"
        )
    else:
        # Telemetry write must NEVER kill a stage. Degrade to a per-user dir,
        # then to in-memory-only if even that fails.
        alt_dir = Path(
            f"/tmp/cadre-hitl-{getattr(os, 'getuid', lambda: 0)()}"
        )
        try:
            alt_dir.mkdir(parents=True, exist_ok=True)
        except OSError:
            alt_dir = None
        if alt_dir is not None and _write_checkpoint(
            alt_dir / f"{agent}-{step}.json", record
        ):
            pass
        else:
            record["checkpoint_write_failed"] = True
            return record

    if wait and not auto:
        deadline = time.time() + int(os.environ.get("CADRE_HITL_TIMEOUT", "3600"))
        while time.time() < deadline:
            try:
                data = json.loads(path.read_text())
                if data.get("approved"):
                    return data
            except Exception:
                pass
            time.sleep(2)
        raise TimeoutError(f"HITL timeout waiting for approval: {path}")
    return record


def run_sandboxed(argv: list[str], use_sandbox: bool | None = None) -> None:
    """Run agent via bwrap when CADRE_USE_SANDBOX=1 or use_sandbox=True."""
    if use_sandbox is None:
        use_sandbox = os.environ.get("CADRE_USE_SANDBOX", "1") == "1"
    cmd = (["bash", str(SANDBOX_WRAPPER), *argv]
           if use_sandbox and SANDBOX_WRAPPER.is_file()
           else [sys.executable, *argv])
    result = run_process_group(cmd, timeout=3600, capture_output=False, text=False)
    if result.returncode:
        raise subprocess.CalledProcessError(result.returncode, cmd)


def goodware_fp_scan(yar_path: Path, goodware_dir: Path | None = None) -> dict:
    """Scan generated YARA rule against goodware corpus; flag if any match.

    Uses the in-process yara-x Python engine (no external `yr` binary).
    """
    gw = goodware_dir or GOODWARE_DIR
    out: dict[str, Any] = {"goodware_dir": str(gw), "fp_count": 0, "fp_samples": []}
    if not yar_path.is_file():
        out["error"] = "missing rule"
        return out
    if not gw.is_dir():
        out["skipped"] = "goodware corpus not staged"
        return out
    try:
        from yara_x import Compiler, Scanner
    except ImportError:
        out["error"] = "yara_x python module not installed (pip install yara-x)"
        return out
    try:
        with open(yar_path, encoding="utf-8", errors="replace") as fh:
            compiler = Compiler()
            compiler.enable_includes(True)
            compiler.add_source(fh.read(), origin=str(yar_path))
            rules = compiler.build()
    except Exception as e:
        out["error"] = f"rule compile failed: {e}"
        return out
    scanner = Scanner(rules)
    scanner.set_timeout(120)
    for p in sorted(gw.glob("*")):
        if not p.is_file():
            continue
        try:
            res = scanner.scan_file(str(p))
        except Exception:
            continue
        if res.matching_rules:
            out["fp_count"] += 1
            out["fp_samples"].append(str(p))
            if len(out["fp_samples"]) >= 10:
                break
    return out


def yara_rule_validate(yar_path: Path) -> tuple[bool, str]:
    """Validate a YARA rule file using the in-process yara-x compiler.

    A rule that fails to compile is a hard failure — never silently skipped.
    """
    try:
        from yara_x import Compiler
    except ImportError:
        return False, "yara_x python module not installed (pip install yara-x)"
    try:
        with open(yar_path, encoding="utf-8", errors="replace") as fh:
            compiler = Compiler()
            compiler.enable_includes(True)
            compiler.add_source(fh.read(), origin=str(yar_path))
            compiler.build()
        return True, "ok"
    except Exception as e:
        return False, str(e)[:200]


GOODWARE_DIR = Path("/opt/samples/goodware")


def _sha256_of(path: str | Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def is_known_goodware(sample_path: str | Path) -> tuple[bool, str | None]:
    """Return (True, name) if sample_path's sha256 matches a staged goodware
    fingerprint under /opt/samples/goodware/<sha256>.json with key 'name'.

    Used by quick_scan_v2 to short-circuit on legitimate utility software
    (busybox, openssl, system DLLs) and avoid LLM false-positives.
    """
    try:
        sha = _sha256_of(sample_path)
    except (OSError, FileNotFoundError):
        return False, None
    fp_path = GOODWARE_DIR / f"{sha}.json"
    if not fp_path.is_file():
        return False, None
    try:
        data = json.loads(fp_path.read_text())
    except (OSError, json.JSONDecodeError):
        return False, None
    name = data.get("name") if isinstance(data, dict) else None
    if not name:
        return False, None
    return True, name



def dotnet_analyze(sample_path: str, il_max_lines: int = 275) -> dict:
    """Analyze a .NET (Mono/CoreCLR) assembly: runtime, language, P/Invoke, anti-RE markers.

    Uses dnfile (Python dnlib port) for PE/CLI header metadata and monodis for IL
    disassembly. Returns a dict with is_dotnet, runtime_version, assembly_name,
    module_name, language_hint, external_assembly_refs, suspicious_native_refs,
    suspicious_methods, interesting_pinvoke, has_suppress_ildasm,
    shellcode_embed_hint, il_total_lines, il_excerpt. Fail-safe: returns
    is_dotnet=False on any non-PE / non-CLI file.
    """
    import os, subprocess
    out: dict = {
        "is_dotnet": False,
        "runtime_version": None,
        "assembly_name": None,
        "module_name": None,
        "language_hint": None,
        "external_assembly_refs": [],
        "suspicious_native_refs": [],
        "suspicious_methods": [],
        "interesting_pinvoke": [],
        "has_suppress_ildasm": False,
        "shellcode_embed_hint": False,
        "il_total_lines": 0,
        "il_excerpt": "",
    }
    if not sample_path or not os.path.isfile(sample_path):
        out["error"] = "file not found"
        return out
    try:
        import dnfile  # type: ignore
    except Exception:
        out["error"] = "dnfile not installed (pip install dnfile)"
        return out
    try:
        pe = dnfile.dnPE(sample_path)
    except Exception as e:
        out["error"] = f"dnfile open failed: {e}"
        return out
    if not pe.net or not getattr(pe.net, "metadata", None):
        return out
    out["is_dotnet"] = True
    md = pe.net.metadata
    try:
        if md.struct:
            # Version is a bytes string like b'v4.0.30319\x00\x00'
            ver = md.struct.Version
            if isinstance(ver, (bytes, bytearray)):
                out["runtime_version"] = ver.decode("ascii", errors="ignore").rstrip("\x00")
            else:
                out["runtime_version"] = str(ver)
    except Exception:
        pass
    # Access the #~ (MetaDataTables) stream for table rows
    tables_stream = None
    try:
        for s in md.streams_list:
            if s.struct.Name == b"#~":
                tables_stream = s
                break
    except Exception:
        pass
    if tables_stream is not None:
        try:
            mod_rows = tables_stream.Module.rows
            if mod_rows:
                name = getattr(mod_rows[0], "Name", None)
                if name:
                    if isinstance(name, (bytes, bytearray)):
                        name = name.decode("ascii", errors="ignore").rstrip("\x00")
                    out["module_name"] = str(name)
        except Exception:
            pass
        try:
            asmref_rows = tables_stream.AssemblyRef.rows
            for ref in asmref_rows:
                name = getattr(ref, "Name", None)
                if name:
                    if isinstance(name, (bytes, bytearray)):
                        name = name.decode("ascii", errors="ignore").rstrip("\x00")
                    name = str(name).strip()
                    if name:
                        out["external_assembly_refs"].append(name)
                        if "Microsoft.VisualBasic" in name:
                            out["language_hint"] = "VB.NET"
                        if out["language_hint"] is None and name.startswith("System"):
                            out["language_hint"] = "C#"
        except Exception:
            pass
        # P/Invoke: walk ImplMap rows (DllImport directives)
        # ImportScope is a ModuleRef table index; dereference to get the DLL name
        # Also collect ImportName (the function name) for full P/Invoke picture
        try:
            implmap_rows = tables_stream.ImplMap.rows
            moduleref_rows = tables_stream.ModuleRef.rows
            for im in implmap_rows[:50]:
                scope = getattr(im, "ImportScope", None)
                dll = None
                if scope is not None and hasattr(scope, "row_index"):
                    idx = scope.row_index
                    if 0 <= idx < len(moduleref_rows):
                        dll = getattr(moduleref_rows[idx], "Name", None)
                if dll:
                    if isinstance(dll, (bytes, bytearray)):
                        dll = dll.decode("ascii", errors="ignore").rstrip("\x00")
                    dll = str(dll).strip()
                    # only include if it looks like a DLL (ends in .dll) or has a path
                    if dll and (dll.lower().endswith(".dll") or "\\" in dll or "/" in dll):
                        if dll not in out["interesting_pinvoke"]:
                            out["interesting_pinvoke"].append(dll)
                # Also track the imported function name (ImportName)
                fn = getattr(im, "ImportName", None)
                if fn:
                    if isinstance(fn, (bytes, bytearray)):
                        fn = fn.decode("ascii", errors="ignore").rstrip("\x00")
                    fn = str(fn).strip()
                    if fn and "pinvoke_imports" not in out:
                        out["pinvoke_imports"] = []
                    if fn and fn not in out.get("pinvoke_imports", []):
                        out.setdefault("pinvoke_imports", []).append(fn)
        except Exception:
            pass
        # CustomAttribute scan for SuppressIldasmAttribute
        try:
            ca_rows = tables_stream.CustomAttribute.rows
            # TypeRef indices used by CAs - just check for SuppressIldasm string in member names
            typeref_rows = tables_stream.TypeRef.rows
            for tr in typeref_rows:
                tn = getattr(tr, "TypeName", None) or ""
                if isinstance(tn, (bytes, bytearray)):
                    tn = tn.decode("ascii", errors="ignore")
                if "SuppressIldasm" in str(tn):
                    out["has_suppress_ildasm"] = True
                    break
        except Exception:
            pass
    suspicious_native = {"avicap32", "winmm", "urlmon", "wininet", "ws2_32", "dnsapi"}
    try:
        with open(sample_path, "rb") as _f:
            raw = _f.read()
        for needle in suspicious_native:
            if needle.encode() in raw and needle not in out["suspicious_native_refs"]:
                out["suspicious_native_refs"].append(needle)
    except Exception:
        pass
    try:
        # monodis prints to stdout by default (no --output flag)
        r = run_process_group(
            ["monodis", sample_path],
            capture_output=True, text=True, timeout=30,
        )
        il_text = r.stdout or ""
        out["il_total_lines"] = il_text.count("\n")
        if il_text:
            out["il_excerpt"] = "\n".join(il_text.splitlines()[:il_max_lines])
        if "ldc.i4" in il_text and "newarr" in il_text and any(
            tok in il_text for tok in ("InitializeArray", "stelem.i1", "stelem.i2", "stelem.i4")
        ):
            out["shellcode_embed_hint"] = True
        for needle in ("Download", "ShellExecute", "CreateRemote", "VirtualAlloc",
                       "WriteProcess", "Inject", "Keylog", "Persist", "Schedule",
                       "Capture", "Webcam", "Microphone", "Screenshot", "Steal",
                       "Decrypt", "Base64Decode", "Aes", "RC4", "RC2", "DES",
                       "HttpClient", "WebClient", "TcpClient", "UdpClient",
                       "Process", "Thread", "Mutex", "Registry", "Crypto",
                       "RegCreate", "RegSet", "RegDelete", "ServiceController",
                       "Assembly", "Reflection", "DynamicMethod", "InvokeMember",
                       "Async", "Task", "Socket", "Stream", "FileSystem"):
            if needle in il_text and needle not in out["suspicious_methods"]:
                out["suspicious_methods"].append(needle)
        for line in il_text.splitlines():
            s = line.strip()
            if s.startswith(".module") and "vba" in s.lower():
                if not out["language_hint"]:
                    out["language_hint"] = "VB.NET"
            if ("DllImport" in s or "DllImportAttribute" in s) and '"' in s:
                parts = s.split('"')
                if len(parts) >= 2 and parts[1] not in out["interesting_pinvoke"]:
                    out["interesting_pinvoke"].append(parts[1])
    except FileNotFoundError:
        out["monodis_warning"] = "monodis not on PATH (apt install mono-utils)"
    except Exception as e:
        out["monodis_error"] = f"monodis failed: {e}"
    return out



def upx_unpack(sample_path: str, timeout: int = 30,
               output_dir: str | Path | None = None) -> dict:
    """Detect and unpack UPX-packed binaries into an isolated output directory."""
    import os, subprocess
    out: dict = {"upx_ok": False, "is_packed": False, "sample": sample_path}
    if not os.path.isfile(sample_path):
        out["error"] = "file not found"
        return out
    try:
        probe = run_process_group(["upx", "-t", sample_path], capture_output=True, text=True, timeout=timeout)
        is_packed = (probe.returncode == 0)
        out["is_packed"] = is_packed
        out["upx_probe_stdout"] = probe.stdout[:200]
        if not is_packed:
            return out
        if output_dir is not None:
            dest_dir = Path(output_dir)
            dest_dir.mkdir(parents=True, exist_ok=True)
            unpacked = str(dest_dir / (Path(sample_path).name + ".unpacked"))
        else:
            unpacked = sample_path + ".unpacked"
        if os.path.exists(unpacked):
            try:
                os.unlink(unpacked)
            except OSError:
                pass
        r = run_process_group(["upx", "-d", "-q", sample_path, "-o", unpacked], capture_output=True, text=True, timeout=timeout)
        out["upx_returncode"] = r.returncode
        out["upx_stdout"] = (r.stdout or "")[-400:]
        out["upx_stderr"] = (r.stderr or "")[-400:]
        out["upx_ran_ok"] = (r.returncode == 0)
        if r.returncode == 0 and os.path.isfile(unpacked) and os.path.getsize(unpacked) > 0:
            out["unpacked_path"] = unpacked
            out["upx_ok"] = True
        return out
    except Exception as e:
        out["error"] = f"upx_unpack failed: {e}"
        return out


def xor_string_search(sample_path: str, max_results: int = 30) -> dict:
    """Find XOR/ROL/ROT/SHIFT/ADD encoded strings using xorsearch (Mandiant/FireEye).

    Uses -S to print all strings, -p for PE-aware decoding. -i means "ignore case"
    (not input file — the file path is the positional arg). Returns parsed candidates.
    """
    import os, subprocess
    out: dict = {"xorsearch_ok": False, "sample": sample_path, "candidates": []}
    if not os.path.isfile(sample_path):
        out["error"] = "file not found"
        return out
    try:
        r = run_process_group(
            ["xorsearch", "-S", "-p", str(sample_path)],
            capture_output=True, text=True, timeout=60,
        )
        out["xorsearch_stdout"] = (r.stdout or "")[:3000]
        out["xorsearch_stderr"] = (r.stderr or "")[:200]
        out["xorsearch_returncode"] = r.returncode
        # Parse candidate lines, dropping XOR 00 (plaintext DOS stub, not encoded).
        for line in (r.stdout or "").splitlines()[:max_results * 3]:
            if line.startswith("Found") or "encoded" in line.lower():
                stripped = line.strip()[:300]
                if not stripped:
                    continue
                if re.search(r"\bXOR\s+0?0\b", stripped, re.I):
                    continue
                if stripped not in out["candidates"]:
                    out["candidates"].append(stripped)
                    if len(out["candidates"]) >= max_results:
                        break
        # Tool success = clean exit, decoupled from whether hits were found.
        out["xorsearch_ok"] = (r.returncode in (0, 1))
        return out
    except Exception as e:
        out["error"] = f"xorsearch failed: {e}"
        return out


def olevba_analyze(sample_path: str, timeout: int = 30) -> dict:
    """Extract VBA macros from Office documents (oletools/olevba)."""
    import os, subprocess
    out: dict = {"olevba_ok": False, "sample": sample_path, "is_office_doc": False, "macros": []}
    if not os.path.isfile(sample_path):
        out["error"] = "file not found"
        return out
    try:
        with open(sample_path, "rb") as f:
            magic = f.read(16)
        is_ole2 = magic[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
        is_zip = magic[:4] == b"PK"
        out["is_ole2"] = is_ole2
        out["is_zip"] = is_zip
        if not (is_ole2 or is_zip):
            return out
        out["is_office_doc"] = True
        r = run_process_group(
            ["olevba", "--decode", "-c", sample_path],
            capture_output=True, text=True, timeout=timeout
        )
        out["olevba_returncode"] = r.returncode
        out["olevba_stdout"] = r.stdout[:8000]
        out["olevba_stderr"] = r.stderr[:500]
        has_filepass = False
        has_xlm_macro = False
        hidden_sheets: list[str] = []
        summary_flags: dict[str, int] = {}
        for line in r.stdout.splitlines()[:400]:
            low = line.lower()
            if "filepass" in low or "password protected" in low:
                has_filepass = True
            if "xlm_macro" in low or "excel 4.0" in low:
                has_xlm_macro = True
            if "boundsheet" in low and "hidden" in low:
                hidden_sheets.append(line.strip()[:160])
            if line.startswith("|") and "|" in line[1:]:
                cols = [c.strip() for c in line.strip().strip("|").split("|")]
                if len(cols) >= 2 and cols[0] in ("AutoExec", "Suspicious", "IOC", "Hex String", "Base64 String", "Dridex String"):
                    summary_flags[cols[0]] = summary_flags.get(cols[0], 0) + 1
            if any(k in low for k in [
                "autoexec", "document_open", "auto_open", "shell",
                "createobject", "wscript", "powershell", "auto_", "document_"
            ]):
                if line.strip() and not line.startswith("+"):
                    out["macros"].append(line.strip()[:200])
        out["has_filepass"] = has_filepass
        out["has_xlm_macro"] = has_xlm_macro
        out["hidden_sheets"] = hidden_sheets[:10]
        out["summary_flags"] = summary_flags
        out["olevba_ok"] = (r.returncode == 0)
        return out
    except Exception as e:
        out["error"] = f"olevba failed: {e}"
        return out


def peepdf_analyze(sample_path: str, timeout: int = 30) -> dict:
    """Analyze PDF for malicious objects / JavaScript / embedded files."""
    import os, subprocess
    out: dict = {"peepdf_ok": False, "sample": sample_path, "is_pdf": False, "suspicious": []}
    if not os.path.isfile(sample_path):
        out["error"] = "file not found"
        return out
    try:
        with open(sample_path, "rb") as f:
            magic = f.read(5)
        if not magic.startswith(b"%PDF"):
            return out
        out["is_pdf"] = True
        r = run_process_group(
            ["peepdf", "-f", sample_path], capture_output=True, text=True, timeout=timeout
        )
        out["peepdf_returncode"] = r.returncode
        out["peepdf_stdout"] = r.stdout[:6000]
        out["peepdf_stderr"] = r.stderr[:500]
        for line in r.stdout.splitlines()[:200]:
            ls = line.strip()
            ll = ls.lower()
            if ls.startswith("Title:"):
                out["pdf_title"] = ls.split(":", 1)[1].strip()[:160]
            elif ls.startswith("Objects:"):
                try:
                    out["pdf_obj_count"] = int(ls.split(":", 1)[1].strip())
                except ValueError:
                    pass
            elif ls.startswith("Streams:"):
                try:
                    out["pdf_stream_count"] = int(ls.split(":", 1)[1].strip())
                except ValueError:
                    pass
            elif ls.startswith("Updates:"):
                try:
                    out["pdf_updates"] = int(ls.split(":", 1)[1].strip())
                except ValueError:
                    pass
            elif ll.startswith("encoded ("):
                m_enc = re.search(r"encoded\s*\((\d+)\)", ll)
                if m_enc:
                    out["pdf_encoded_count"] = int(m_enc.group(1))
            if any(k in ll for k in [
                "/js", "javascript", "embeddedfile", "openaction", "uri",
                "launch", "action", "submitform", "xfa", "richmedia", "geticon"
            ]):
                if ls and not ls.startswith("PPDF"):
                    out["suspicious"].append(ls[:200])
        out["peepdf_ok"] = (r.returncode == 0)
        return out
    except Exception as e:
        out["error"] = f"peepdf failed: {e}"
        return out


def lief_analyze(sample_path: str, timeout: int | None = 30) -> dict:
    """Rich binary structure analysis using LIEF. Works on PE/ELF/Mach-O.

    Returns: sections (name, entropy, size, characteristics), imports, exports,
    overlay, TLS callbacks, Authenticode status, imphash, resources.
    """
    import threading
    eff_timeout = max(1.0, float(timeout)) if timeout is not None else None
    if eff_timeout is None:
        return _lief_analyze_impl(sample_path)
    box: dict = {}

    def _run():
        try:
            box["out"] = _lief_analyze_impl(sample_path)
        except Exception as exc:  # noqa: BLE001
            box["out"] = {"lief_ok": False, "sample": sample_path,
                          "error": f"lief_analyze failed: {exc}"}

    t = threading.Thread(target=_run, daemon=True, name="revai-lief-analyze")
    t.start()
    t.join(timeout=eff_timeout)
    if t.is_alive():
        return {"lief_ok": False, "sample": sample_path,
                "error": f"lief_analyze timed out after {int(eff_timeout)}s"}
    return box.get("out") or {"lief_ok": False, "sample": sample_path,
                              "error": "lief_analyze returned no result"}


def _lief_analyze_impl(sample_path: str) -> dict:
    """Unbounded inner implementation wrapped by ``lief_analyze``."""
    import os
    import math
    out: dict = {"lief_ok": False, "sample": sample_path}
    if not os.path.isfile(sample_path):
        out["error"] = "file not found"
        return out
    try:
        import lief as _lief
    except ImportError:
        out["error"] = "lief not installed"
        return out
    try:
        binary = _lief.parse(sample_path)
        if binary is None:
            out["error"] = "lief could not parse file"
            return out

        out["format"] = binary.format.name if hasattr(binary.format, "name") else str(binary.format)

        # Sections
        sections = []
        for s in binary.sections:
            sec = {
                "name": s.name,
                "size": s.size,
                "offset": s.offset,
            }
            if hasattr(s, "virtual_size"):
                sec["virtual_size"] = s.virtual_size
            # Entropy
            try:
                data = bytes(s.content)
                if data:
                    import collections
                    counts = collections.Counter(data)
                    total = len(data)
                    entropy = -sum((c / total) * math.log2(c / total) for c in counts.values())
                    sec["entropy"] = round(entropy, 4)
            except Exception:
                pass
            # Characteristics (PE)
            if hasattr(s, "characteristics"):
                try:
                    sec["characteristics"] = hex(int(s.characteristics))
                except Exception:
                    pass
            sections.append(sec)
        out["sections"] = sections

        # Imports (count both DLLs and total imported functions)
        imports = []
        imported_fn_count = 0
        if hasattr(binary, "imports"):
            for entry in binary.imports:
                imp = {"name": entry.name or ""}
                if hasattr(entry, "library") and entry.library:
                    imp["library"] = entry.library.name
                entries = getattr(entry, "entries", None)
                if entries is not None:
                    try:
                        imported_fn_count += len(entries)
                    except TypeError:
                        imported_fn_count += 1
                else:
                    imported_fn_count += 1
                imports.append(imp)
        out["imports"] = imports[:200]
        out["import_count"] = len(imports)
        out["imported_function_count"] = imported_fn_count
        for attr in ("has_nx", "is_pie"):
            if hasattr(binary, attr):
                try:
                    out[attr] = bool(getattr(binary, attr))
                except Exception:
                    pass

        # Exports
        exports = []
        if hasattr(binary, "exported_functions"):
            for fn in binary.exported_functions:
                exports.append({"name": fn.name if hasattr(fn, "name") else str(fn), "address": fn.address if hasattr(fn, "address") else 0})
        out["exports"] = exports[:100]
        out["export_count"] = len(exports)

        # Imphash (PE)
        if hasattr(binary, "imphash"):
            try:
                out["imphash"] = binary.imphash()
            except Exception:
                pass

        # Overlay
        if hasattr(binary, "overlay"):
            try:
                overlay = binary.overlay
                if overlay and len(overlay) > 0:
                    out["overlay"] = {"size": len(overlay), "offset": binary.overlay_offset if hasattr(binary, "overlay_offset") else 0}
            except Exception:
                pass

        # TLS callbacks (PE)
        if hasattr(binary, "tls") and binary.tls:
            try:
                tls = binary.tls
                callbacks = []
                if hasattr(tls, "callbacks"):
                    for cb in tls.callbacks:
                        callbacks.append(hex(cb))
                out["tls_callbacks"] = callbacks
            except Exception:
                pass

        # Authenticode (PE) — check actual `signatures` list, never bool(bound method).
        sigs = list(getattr(binary, "signatures", None) or [])
        signed = bool(sigs)
        auth: dict[str, Any] = {"signed": signed, "signature_count": len(sigs)}
        if signed and callable(getattr(binary, "verify_signature", None)):
            try:
                vr = binary.verify_signature()
                auth["signature_verified"] = bool(str(vr).endswith("OK") or vr == 0)
                auth["verify_result"] = str(vr)[:80]
            except Exception as exc:
                auth["signature_verified"] = False
                auth["verify_error"] = str(exc)[:120]
        out["authenticode"] = auth

        # Resources (PE)
        if hasattr(binary, "resources"):
            try:
                resources = []
                for r in binary.resources[:20]:
                    res = {"type": str(r.type) if hasattr(r, "type") else "unknown"}
                    if hasattr(r, "name"):
                        res["name"] = str(r.name)
                    if hasattr(r, "size"):
                        res["size"] = r.size
                    resources.append(res)
                out["resources"] = resources
                out["resource_count"] = len(binary.resources)
            except Exception:
                pass

        # Entry point
        if hasattr(binary, "entrypoint"):
            out["entrypoint"] = hex(binary.entrypoint)

        # Imagebase
        if hasattr(binary, "imagebase"):
            out["imagebase"] = hex(binary.imagebase)

        out["lief_ok"] = True
        return out
    except Exception as e:
        out["error"] = f"lief_analyze failed: {e}"
        return out


def _run_scdbg_wine(shellcode_path: str, timeout: int) -> dict:
    import shutil
    import tempfile

    scdbg_exe = "/opt/scdbg/scdbg.exe"
    if not os.path.isfile(scdbg_exe):
        return {"error": "scdbg.exe not found"}
    env = os.environ.copy()
    env["WINEDEBUG"] = "-all"
    env["WINEDLLOVERRIDES"] = "mscoree,mshtml="
    wineprefix = tempfile.mkdtemp(prefix="revai_scdbg_wine_")
    env["WINEPREFIX"] = wineprefix
    try:
        r = run_process_group(
            ["wine", scdbg_exe, "-f", shellcode_path],
            capture_output=True, text=True, timeout=timeout, env=env,
        )
        out: dict[str, Any] = {
            "scdbg_stdout": (r.stdout or "")[:3000],
            "scdbg_stderr": (r.stderr or "")[:500],
            "scdbg_returncode": r.returncode,
        }
        for line in (r.stdout or "").splitlines():
            if "Stepcount" in line.strip():
                try:
                    out["step_count"] = int(line.strip().split()[-1])
                except Exception:
                    pass
        out["shellcode_ok"] = (out.get("step_count", 0) > 0)
        return out
    finally:
        try:
            run_process_group(["wineserver", "-k"], env=env, capture_output=True, timeout=5)
        except Exception:
            pass
        shutil.rmtree(wineprefix, ignore_errors=True)


def shellcode_extract(sample_path: str, timeout: int = 30) -> dict:
    """Extract high-entropy executable shellcode sections from PE (or raw shellcode blobs) and emulate with scdbg."""
    import os, tempfile, math, collections
    out: dict = {"shellcode_ok": False, "sample": sample_path, "sections_analyzed": []}
    if not os.path.isfile(sample_path):
        out["error"] = "file not found"
        return out
    # Support raw non-PE/non-doc shellcode blobs cleanly
    try:
        with open(sample_path, "rb") as _fh:
            head = _fh.read(8)
        fsize = os.path.getsize(sample_path)
    except OSError as e:
        out["error"] = f"shellcode_extract read failed: {e}"
        return out
    is_known_container = (
        head[:2] == b"MZ"
        or head[:4] == b"\x7fELF"
        or head[:4] == b"%PDF"
        or head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
        or head[:2] == b"PK"
    )
    if not is_known_container:
        if 16 <= fsize <= 65536:
            out["shellcode_section"] = "(raw_blob)"
            out["shellcode_size"] = fsize
            try:
                out.update(_run_scdbg_wine(sample_path, timeout))
            except Exception as e:
                out["error"] = f"shellcode_extract failed: {e}"
            return out
        out["skipped"] = True
        out["reason"] = "not_pe_or_small_raw_blob"
        return out
    try:
        import lief as _lief
    except ImportError:
        out["error"] = "lief not installed"
        return out
    try:
        binary = _lief.parse(sample_path)
        if binary is None:
            out["error"] = "lief could not parse file"
            return out

        # Find executable (or very high-entropy writable) small shellcode sections
        candidates = []
        for s in binary.sections:
            if s.size < 16:
                continue
            data = bytes(s.content)
            if not data:
                continue
            counts = collections.Counter(data)
            total = len(data)
            entropy = -sum((c / total) * math.log2(c / total) for c in counts.values())
            is_exec = False
            is_writable = False
            if hasattr(s, "characteristics"):
                try:
                    chars = int(s.characteristics)
                    is_exec = bool(chars & 0x20000000)
                    is_writable = bool(chars & 0x80000000)
                except Exception:
                    pass
            sec_info = {"name": s.name, "size": s.size, "entropy": round(entropy, 4),
                        "executable": is_exec, "writable": is_writable}
            out["sections_analyzed"].append(sec_info)
            # Never feed low-entropy non-executable .data sections into Wine scdbg.
            qualifies = (is_exec and entropy > 5.0) or (is_writable and entropy >= 6.5)
            if (qualifies and s.size <= 65536
                    and s.name.lower() not in (".text", "text", ".textbss", "textbss")):
                candidates.append((s, entropy))

        if not candidates:
            out["error"] = "no high-entropy executable/writable shellcode-size section found"
            return out

        candidates.sort(key=lambda x: -x[1])
        best_section, best_entropy = candidates[0]
        shellcode_data = bytes(best_section.content)

        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
            f.write(shellcode_data)
            shellcode_path = f.name

        out["shellcode_section"] = best_section.name
        out["shellcode_size"] = len(shellcode_data)
        out["shellcode_entropy"] = best_entropy
        try:
            out.update(_run_scdbg_wine(shellcode_path, timeout))
        finally:
            try:
                os.unlink(shellcode_path)
            except OSError:
                pass
        return out
    except Exception as e:
        out["error"] = f"shellcode_extract failed: {e}"
        return out


def elf_analyze(sample_path: str, timeout: int = 30) -> dict:
    """ELF structural analysis using readelf/objdump/nm. Returns sections, symbols, imports."""
    import os, subprocess, re
    out: dict = {"elf_ok": False, "sample": sample_path}
    if not os.path.isfile(sample_path):
        out["error"] = "file not found"
        return out
    try:
        # readelf -SW (wide single-line sections for both ELF32 and ELF64)
        r = run_process_group(["readelf", "-SW", sample_path], capture_output=True, text=True, timeout=timeout)
        sections = []
        for line in (r.stdout or "").splitlines():
            m = re.match(r'\s*\[\s*\d+\]\s+(\S+)\s+(\S+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)', line)
            if m:
                sections.append({"name": m.group(1), "type": m.group(2), "addr": m.group(3), "offset": m.group(4), "size": m.group(5)})
        out["sections"] = sections[:50]

        # readelf -sW (wide symbols — avoids [...] truncation on ELF64)
        r2 = run_process_group(["readelf", "-sW", sample_path], capture_output=True, text=True, timeout=timeout)
        symbols = []
        for line in (r2.stdout or "").splitlines():
            m = re.match(r'\s+\d+:\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.*)', line)
            if m:
                symbols.append({"addr": m.group(1), "size": m.group(2), "type": m.group(3), "bind": m.group(4), "name": m.group(7).strip()})
        out["symbols"] = symbols[:200]
        out["symbol_count"] = len(symbols)

        # nm -D --defined-only (dynamic symbols)
        r3 = run_process_group(["nm", "-D", "--defined-only", sample_path], capture_output=True, text=True, timeout=timeout)
        dyn_exports = []
        for line in (r3.stdout or "").splitlines():
            parts = line.split()
            if len(parts) >= 3:
                dyn_exports.append({"addr": parts[0], "type": parts[1], "name": " ".join(parts[2:])})
        out["dynamic_exports"] = dyn_exports[:100]
        out["dynamic_export_count"] = len(dyn_exports)

        # readelf -h (header)
        r4 = run_process_group(["readelf", "-h", sample_path], capture_output=True, text=True, timeout=timeout)
        for line in (r4.stdout or "").splitlines():
            if "Entry point" in line:
                out["entrypoint"] = line.split(":")[-1].strip()
            if "Class:" in line:
                out["elf_class"] = line.split(":")[-1].strip()
            if "Machine:" in line:
                out["machine"] = line.split(":")[-1].strip()

        out["elf_ok"] = bool(sections or symbols)
        return out
    except Exception as e:
        out["error"] = f"elf_analyze failed: {e}"
        return out


def _is_pyc_file(sample_path: str) -> bool:
    """Detect CPython 3.x .pyc magic (`\r\n` at bytes 2..4)."""
    try:
        with open(sample_path, "rb") as fh:
            hdr = fh.read(16)
        return len(hdr) >= 8 and hdr[2:4] == b"\r\n" and hdr[:2] != b"MZ"
    except OSError:
        return False


def _has_pyinstaller_cookie(sample_path: str) -> bool:
    try:
        size = os.path.getsize(sample_path)
        with open(sample_path, "rb") as fh:
            if size > 65536:
                fh.seek(max(0, size - 65536))
            tail = fh.read(65536)
        return b"MEI\x0c\x0b\x0a\x0b\x0e" in tail
    except OSError:
        return False


def pycdc_decompile(sample_path: str, timeout: int = 60) -> dict:
    """Decompile Python bytecode (.pyc) files using pycdc (Decompyle++)."""
    import os, subprocess
    out: dict = {"pycdc_ok": False, "sample": sample_path}
    if not os.path.isfile(sample_path):
        out["error"] = "file not found"
        return out
    if _has_pyinstaller_cookie(sample_path):
        out["pyinstaller_detected"] = True
    if not _is_pyc_file(sample_path):
        out["skipped"] = True
        out["reason"] = "not_pyc_bytecode"
        return out
    try:
        r = run_process_group(
            ["pycdc", sample_path],
            capture_output=True, text=True, timeout=timeout,
        )
        stdout = r.stdout or ""
        stderr = r.stderr or ""
        out["pycdc_stdout"] = stdout[:20000]
        out["pycdc_stderr"] = stderr[:1000]
        out["pycdc_returncode"] = r.returncode
        out["decompiled_length"] = len(stdout)
        out["pycdc_ok"] = (r.returncode == 0 and len(stdout) > 50)
        return out
    except subprocess.TimeoutExpired:
        out["error"] = f"pycdc timed out after {timeout}s"
        return out
    except Exception as e:
        out["error"] = f"pycdc_decompile failed: {e}"
        return out


_RUST_MARKERS = (b"rustc", b".cargo/registry", b".cargo\\registry", b"core::panicking")


def _extract_rust_metadata_static(sample_path: str) -> dict:
    """Deterministic static fallback extractor for Rust commit/version & crates."""
    try:
        with open(sample_path, "rb") as fh:
            data = fh.read(16 * 1024 * 1024)
    except OSError:
        return {"is_rust": False, "crates": []}
    if not any(m in data for m in _RUST_MARKERS):
        return {"is_rust": False, "crates": []}
    commit = ""
    m_c = re.search(rb"/rustc/([0-9a-f]{40})[/\\]", data)
    if m_c:
        commit = m_c.group(1).decode("ascii", "ignore")
    ver = ""
    m_v = re.search(rb"rustc\s+(1\.\d+\.\d+)", data)
    if m_v:
        ver = m_v.group(1).decode("ascii", "ignore")
    crates_seen: list[str] = []
    seen_set: set[str] = set()
    for m in re.finditer(rb"\.cargo[/\\]registry[/\\]src[/\\][^/\\\x00]{1,64}[/\\]([A-Za-z0-9_.-]{2,64})", data):
        cname = m.group(1).decode("ascii", "ignore")
        if cname and cname not in seen_set:
            seen_set.add(cname)
            crates_seen.append(cname)
            if len(crates_seen) >= 100:
                break
    for m in re.finditer(rb"[/\\]library[/\\](std|core|alloc|proc_macro|test)[/\\]", data):
        cname = m.group(1).decode("ascii", "ignore")
        if cname and cname not in seen_set:
            seen_set.add(cname)
            crates_seen.append(cname)
    return {
        "is_rust": bool(commit or ver or crates_seen),
        "rust_version": ver or (f"commit:{commit[:12]}" if commit else ""),
        "commit_hash": commit,
        "crates": crates_seen,
    }


def rift_analyze(sample_path: str, timeout: int = 120) -> dict:
    """Rust binary analysis using RIFT + static rustc/cargo fallback."""
    import os, subprocess, re
    out: dict = {"rift_ok": False, "sample": sample_path}
    if not os.path.isfile(sample_path):
        out["error"] = "file not found"
        return out
    static_meta = _extract_rust_metadata_static(sample_path)
    if not static_meta.get("is_rust"):
        out["is_rust"] = False
        out["skipped"] = True
        out["reason"] = "no_rust_markers"
        return out
    rift_cli = "/opt/rift/rift_cli.py"
    rift_cfg = "/opt/rift/rift_config_linux.cfg"
    if not os.path.isfile(rift_cli):
        out.update({
            "rust_version": static_meta.get("rust_version", ""),
            "commit_hash": static_meta.get("commit_hash", ""),
            "crates": static_meta.get("crates") or [],
            "crate_count": len(static_meta.get("crates") or []),
            "is_rust": True,
            "rift_ok": True,
            "source": "static_fallback",
        })
        return out
    os.makedirs(os.path.expanduser("~/Output"), exist_ok=True)
    try:
        cmd = ["python3", rift_cli, "-f", sample_path, "--only-meta", "-o", os.path.expanduser("~/Output")]
        if os.path.isfile(rift_cfg):
            cmd.extend(["-c", rift_cfg])
        r = run_process_group(cmd, capture_output=True, text=True, timeout=timeout)
        stdout = r.stdout or ""
        stderr = r.stderr or ""
        out["rift_stderr"] = stderr[:2000]
        out["rift_returncode"] = r.returncode

        combined = stdout + "\n" + stderr
        for line in combined.splitlines():
            line_s = line.strip()
            if line_s.startswith("Rust Version:"):
                out["rust_version"] = line_s.split(":", 1)[1].strip()
            elif line_s.startswith("Version Short:"):
                out["version_short"] = line_s.split(":", 1)[1].strip()
            elif line_s.startswith("Commit Hash:"):
                out["commit_hash"] = line_s.split(":", 1)[1].strip()
            elif line_s.startswith("Architecture:"):
                out["architecture"] = line_s.split(":", 1)[1].strip()
            elif line_s.startswith("File Type:"):
                out["file_type"] = line_s.split(":", 1)[1].strip()
            elif line_s.startswith("Compiler:"):
                out["compiler"] = line_s.split(":", 1)[1].strip()
            elif line_s.startswith("Target Triple:"):
                out["target_triple"] = line_s.split(":", 1)[1].strip()

        crates = []
        in_crates = False
        for line in stdout.splitlines():
            if "Crates (" in line:
                in_crates = True
                continue
            if in_crates:
                line_s = line.strip()
                if line_s.startswith("- "):
                    crates.append(line_s[2:])
                elif line_s and not line_s.startswith("-"):
                    in_crates = False
        if not out.get("rust_version") and static_meta.get("rust_version"):
            out["rust_version"] = static_meta["rust_version"]
            out["source"] = "static_fallback"
        if not out.get("commit_hash") and static_meta.get("commit_hash"):
            out["commit_hash"] = static_meta["commit_hash"]
        if not crates and static_meta.get("crates"):
            crates = static_meta["crates"]
            out.setdefault("source", "static_fallback")
        out["crates"] = crates[:100]
        out["crate_count"] = len(crates)
        out["is_rust"] = bool(out.get("rust_version") or crates)
        out["rift_ok"] = out["is_rust"]
        return out
    except subprocess.TimeoutExpired:
        out["error"] = f"rift timed out after {timeout}s"
        return out
    except Exception as e:
        out["error"] = f"rift_analyze failed: {e}"
        return out


def ilspy_decompile(sample_path: str, timeout: int = 120) -> dict:
    """Decompile .NET assemblies to C# source using ilspycmd (headless ILSpy)."""
    import os, subprocess
    out: dict = {"ilspy_ok": False, "sample": sample_path}
    if not os.path.isfile(sample_path):
        out["error"] = "file not found"
        return out
    try:
        r = run_process_group(
            ["ilspycmd", sample_path],
            capture_output=True, text=True, timeout=timeout,
        )
        stdout = r.stdout or ""
        stderr = r.stderr or ""
        out["ilspy_stdout"] = stdout[:20000]
        out["ilspy_stderr"] = stderr[:2000]
        out["ilspy_returncode"] = r.returncode
        out["decompiled_length"] = len(stdout)
        # Extract structured metadata from FULL C# before truncation.
        if stdout:
            out["namespaces"] = sorted(set(re.findall(r"(?m)^\s*namespace\s+([A-Za-z0-9_.]+)", stdout)))[:30]
            out["classes"] = sorted(set(re.findall(r"\b(?:class|struct|interface)\s+([A-Za-z_][A-Za-z0-9_]*)", stdout)))[:50]
            pinvoke_hits: list[str] = []
            for m_pi in re.finditer(
                r'\[DllImport\(\s*"([^"]+)"[^]]*\)\]\s*(?:\[[^\]]+\]\s*)*(?:[\w<>\[\],.?\s]+?\bextern\b\s+[\w<>\[\],.?]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\()',
                stdout,
                re.S,
            ):
                dll_name, fn_name = m_pi.group(1), m_pi.group(2)
                entry_pi = f"{dll_name}!{fn_name}"
                if entry_pi not in pinvoke_hits:
                    pinvoke_hits.append(entry_pi)
            out["pinvoke_methods"] = sorted(pinvoke_hits)[:40]
            out["method_names"] = sorted(set(re.findall(r"\b(?:public|private|internal|protected)\s+(?:static\s+)?(?:async\s+)?[\w<>[\],.?]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", stdout)))[:80]
            out["interesting_strings"] = sorted(set(re.findall(r'"(https?://[^"]{4,140}|[A-Za-z]:\\[^"]{4,140}|SOFTWARE\\[^"]{4,140})"', stdout)))[:30]
        out["ilspy_ok"] = (r.returncode == 0 and len(stdout) > 100)
        return out
    except subprocess.TimeoutExpired:
        out["error"] = f"ilspycmd timed out after {timeout}s"
        return out
    except Exception as e:
        out["error"] = f"ilspy_decompile failed: {e}"
        return out


def goresym_analyze(sample_path: str, timeout: int = 120) -> dict:
    """Go binary symbol recovery using GoReSym (Mandiant). Extracts Go version, modules, functions."""
    import os, subprocess, json as _json
    out: dict = {"goresym_ok": False, "sample": sample_path}
    if not os.path.isfile(sample_path):
        out["error"] = "file not found"
        return out
    if not _is_go_binary_fast(sample_path):
        out["is_go"] = False
        out["skipped"] = True
        out["reason"] = "no_go_markers"
        return out
    goresym_bin = "/opt/goresym/GoReSym"
    if not os.path.isfile(goresym_bin):
        out["error"] = "GoReSym not found at /opt/goresym/GoReSym"
        return out
    try:
        r = run_process_group(
            [goresym_bin, sample_path],
            capture_output=True, text=True, timeout=timeout,
        )
        stdout = r.stdout or ""
        stderr = r.stderr or ""
        out["goresym_stderr"] = stderr[:500]
        out["goresym_returncode"] = r.returncode

        try:
            data = _json.loads(stdout)
        except _json.JSONDecodeError:
            out["error"] = "GoReSym output not valid JSON"
            out["goresym_stdout"] = stdout[:2000]
            return out

        build_info = data.get("BuildInfo") if isinstance(data.get("BuildInfo"), dict) else {}
        out["goversion"] = (
            data.get("Version")
            or data.get("GoVersion")
            or build_info.get("GoVersion")
            or ""
        )
        out["arch"] = data.get("Arch", "")
        out["os"] = data.get("OS", "")
        out["build_id"] = data.get("BuildId", "")
        out["build_path"] = build_info.get("Path", "")
        mods: list[Any] = []
        if isinstance(data.get("Modules"), list):
            mods.extend(data["Modules"])
        if isinstance(build_info.get("Main"), dict) and build_info["Main"].get("Path"):
            mods.append(build_info["Main"]["Path"])
        for dep in (build_info.get("Deps") or []):
            if isinstance(dep, dict) and dep.get("Path"):
                mods.append(dep["Path"])
        if isinstance(data.get("ModuleMeta"), dict) and data["ModuleMeta"]:
            out["module_meta"] = data["ModuleMeta"]
        out["modules"] = mods[:50]
        out["user_functions"] = [
            {
                "name": f.get("FullName", ""),
                "addr": hex(int(f["Start"])) if f.get("Start") is not None else (f.get("StartAddr", "")),
                "end": hex(int(f["End"])) if f.get("End") is not None else "",
                "size": (int(f.get("End") or 0) - int(f.get("Start") or 0)),
            }
            for f in (data.get("UserFunctions") or [])[:100]
        ]
        out["stdlib_functions"] = [
            {
                "name": f.get("FullName", ""),
                "addr": hex(int(f["Start"])) if f.get("Start") is not None else (f.get("StartAddr", "")),
            }
            for f in (data.get("StdFunctions") or [])[:50]
        ]
        out["user_function_count"] = len(data.get("UserFunctions") or [])
        out["stdlib_function_count"] = len(data.get("StdFunctions") or [])
        out["is_go"] = bool(out["goversion"] or out["user_function_count"] > 0)
        out["goresym_ok"] = (r.returncode == 0 and out["is_go"])
        return out
    except subprocess.TimeoutExpired:
        out["error"] = f"GoReSym timed out after {timeout}s"
        return out
    except Exception as e:
        out["error"] = f"goresym_analyze failed: {e}"
        return out


def diec_analyze(sample_path: str, timeout: int = 60) -> dict:
    """Packer/compiler/language identification using diec (Detect It Easy CLI).

    Returns detected packers, compilers, languages, tools, and linkers as structured JSON.
    """
    import os, subprocess, json as _json
    out: dict = {"diec_ok": False, "sample": sample_path}
    if not os.path.isfile(sample_path):
        out["error"] = "file not found"
        return out
    try:
        r = run_process_group(
            ["diec", "-j", "--heuristicscan", sample_path],
            capture_output=True, text=True, timeout=timeout,
        )
        stdout = r.stdout or ""
        stderr = r.stderr or ""
        out["diec_stderr"] = stderr[:500]
        out["diec_returncode"] = r.returncode

        # Parse JSON output (skip warning lines before JSON)
        try:
            json_start = stdout.find("{")
            if json_start < 0:
                out["error"] = "diec output contains no JSON"
                out["diec_stdout"] = stdout[:2000]
                return out
            data = _json.loads(stdout[json_start:])
        except _json.JSONDecodeError:
            out["error"] = "diec output not valid JSON"
            out["diec_stdout"] = stdout[:2000]
            return out

        detects = data.get("detects", [])
        out["filetype"] = detects[0].get("filetype", "") if detects else ""

        # Extract all values across detects
        all_values = []
        for d in detects:
            for v in d.get("values", []):
                all_values.append({
                    "type": v.get("type", ""),
                    "name": v.get("name", ""),
                    "version": v.get("version", ""),
                    "info": v.get("info", ""),
                    "string": v.get("string", ""),
                })
        out["detects"] = all_values

        # Categorize
        out["compilers"] = [v for v in all_values if v["type"] == "Compiler"]
        out["packers"] = [v for v in all_values if v["type"] == "Packer"]
        out["linkers"] = [v for v in all_values if v["type"] == "Linker"]
        out["tools"] = [v for v in all_values if v["type"] == "Tool"]
        out["languages"] = [v for v in all_values if v["type"] == "Language"]
        out["installers"] = [v for v in all_values if v["type"] == "Installer"]

        only_unknown = (
            len(all_values) == 1
            and str(all_values[0].get("type") or "").lower() == "unknown"
            and str(all_values[0].get("name") or "").lower() == "unknown"
        )
        out["detected"] = bool(all_values) and not only_unknown
        out["diec_ok"] = (r.returncode == 0 and bool(all_values))
        return out
    except Exception as e:
        out["error"] = f"diec_analyze failed: {e}"
        return out


def findcrypt_headless(sample_path: str, timeout: int = 300,
                       existing_gpr: str | None = None) -> dict:
    """Detect crypto constants (AES, SHA, RC4, ChaCha20, RSA, etc.) using FindCrypt GhidraScript.

    Reuses `existing_gpr` when supplied (and present on disk) to avoid a
    redundant throwaway import. Decouples `findcrypt_ok` from `crypto_count`.
    """
    import os, subprocess, re, tempfile
    out: dict = {"findcrypt_ok": False, "sample": sample_path, "crypto_found": []}
    if not os.path.isfile(sample_path):
        out["error"] = "file not found"
        return out
    ghidra_home = "/opt/ghidra"
    script_path = "/opt/ghidra/Ghidra/Features/BytePatterns/ghidra_scripts/FindCrypt.java"
    if not os.path.isfile(script_path):
        out["error"] = "FindCrypt.java not found in Ghidra scripts dir"
        return out
    try:
        if existing_gpr and os.path.isfile(existing_gpr):
            gpr_p = Path(existing_gpr)
            cmd = [
                f"{ghidra_home}/support/analyzeHeadless",
                str(gpr_p.parent), gpr_p.stem,
                "-process", os.path.basename(sample_path),
                "-noanalysis",
                "-postScript", "FindCrypt.java",
                "-scriptPath", "/opt/ghidra/Ghidra/Features/BytePatterns/ghidra_scripts",
                "-readOnly",
            ]
            r = run_process_group(cmd, capture_output=True, text=True, timeout=timeout)
        else:
            with tempfile.TemporaryDirectory(prefix="findcrypt_") as project_dir:
                cmd = [
                    f"{ghidra_home}/support/analyzeHeadless",
                    project_dir, "findcrypt_run",
                    "-import", sample_path,
                    "-postScript", "FindCrypt.java",
                    "-scriptPath", "/opt/ghidra/Ghidra/Features/BytePatterns/ghidra_scripts",
                    "-deleteProject",
                ]
                r = run_process_group(cmd, capture_output=True, text=True, timeout=timeout)
        stdout = r.stdout or ""
        stderr = r.stderr or ""
        out["findcrypt_stdout"] = stdout[-8000:]
        out["findcrypt_stderr"] = stderr[-2000:]
        out["findcrypt_returncode"] = r.returncode

        # Parse FindCrypt output lines (supports "%s (%s) -> %s", "%s -> %s", and legacy "Found: ... at ...")
        crypto_found = []
        for line in stdout.splitlines():
            m = re.search(r"Found:\s*(\S+)\s+at\s+(0x[0-9a-fA-F]+)", line)
            if m:
                crypto_found.append({"algorithm": m.group(1), "address": m.group(2)})
            else:
                m_fc = re.match(
                    r"^\s*([^(\n]+?)\s*(?:\(([^)]+)\))?\s*->\s*(0x[0-9a-fA-F]+|[0-9a-fA-F]{4,})\s*$",
                    line,
                )
                if m_fc:
                    entry: dict[str, Any] = {
                        "algorithm": m_fc.group(1).strip(),
                        "address": m_fc.group(3).strip(),
                    }
                    if m_fc.group(2):
                        entry["function"] = m_fc.group(2).strip()
                    crypto_found.append(entry)
            m2 = re.search(r"Loaded\s+(\d+)\s+signatures", line)
            if m2:
                out["signatures_loaded"] = int(m2.group(1))
        out["crypto_found"] = crypto_found
        out["crypto_count"] = len(crypto_found)
        # Tool success = clean exit, decoupled from whether crypto hits were found.
        out["findcrypt_ok"] = (r.returncode == 0)
        return out
    except subprocess.TimeoutExpired:
        out["error"] = f"findcrypt timed out after {timeout}s"
        return out
    except Exception as e:
        out["error"] = f"findcrypt_headless failed: {e}"
        return out


def signature_match(func_name: str, imports: list | None = None,
                    strings: list | None = None, constants: list | None = None,
                    size: int = 0) -> dict:
    """Match a function against signature DBs (crypto/stdlib/winapi).

    Args:
        func_name: function name or address
        imports: list of import/external symbol names referenced by the function
        strings: list of string contents referenced by the function
        constants: list of int constants referenced by the function
        size: function size in bytes

    Returns:
        {'matched': bool, 'name': str, 'score': float, 'matched_rules': [str], 'notes': str}
        or {'matched': False} if no match above threshold.
    """
    import json as _json
    from pathlib import Path

    sig_dirs = [
        # Explicit operator overrides remain first. In both the source tree
        # (`revai/core/tool_manifest.py` -> `revai/`) and the flat VM deployment
        # (`/opt/scripts/core/tool_manifest.py` -> `/opt/scripts/`), the shipped
        # databases sit in the pipeline root (parent of `core/`), with a legacy
        # fallback to this file's directory.
        Path("/opt/revai/signatures"),
        Path(__file__).resolve().parent.parent / "signatures",
        Path(__file__).resolve().parent / "signatures",
        Path(__file__).resolve().parent.parent / "v4-deploy" / "signatures",
    ]

    entries = []
    seen_files = set()
    for d in sig_dirs:
        if not d.exists():
            continue
        for path in sorted(d.glob("*.json")):
            resolved = path.resolve()
            if resolved in seen_files:
                continue
            seen_files.add(resolved)
            try:
                data = _json.loads(path.read_text())
                entries.extend((entry, path.stem)
                               for entry in data.get("signatures", []))
            except Exception:
                continue

    if not entries:
        return {"matched": False, "error": "no signature DBs found"}

    imports_set = {i for i in (imports or [])}
    strings_set = {s.lower() for s in (strings or [])}
    constants_set = set(constants or [])
    threshold = 0.80

    best = None
    for entry, source_db in entries:
        ind = entry.get("indicators", {})
        heur = entry.get("heuristics", {})
        score = 0.0
        hits = []

        # Structural bounds
        min_size = ind.get("min_size")
        max_size = ind.get("max_size")
        if min_size is not None and size < min_size:
            continue
        if max_size is not None and size > max_size:
            continue

        # Import matching
        ext = ind.get("external_symbol_contains", [])
        if ext and any(any(p.lower() in imp.lower() for p in ext) for imp in imports_set):
            score += 0.45
            hits.append("external_symbol")

        # String matching
        want_strings = {s.lower() for s in ind.get("string_refs", [])}
        if want_strings and strings_set & want_strings:
            score += 0.35
            hits.append("string_ref")

        # Constant matching
        want_hex = ind.get("constants_hex", [])
        for h in want_hex:
            try:
                val = int(h, 16)
                if val in constants_set:
                    score += 0.20
                    hits.append(f"constant_{h}")
                    break
            except ValueError:
                continue

        # Heuristic adjustments
        h_cc_max = heur.get("cyclomatic_max")
        if h_cc_max is not None:
            score += 0.10
        h_out_max = heur.get("call_out_max")
        if h_out_max is not None:
            score += 0.10
        h_str = {s.lower() for s in heur.get("string_hints", [])}
        if h_str and strings_set & h_str:
            score += 0.10

        score = min(score, entry.get("score", 0.85))
        if score >= threshold:
            import re as _re
            canonical = _re.sub(r"[^A-Za-z0-9_]", "_", entry["name"])
            if best is None or score > best["score"]:
                best = {
                    "matched": True,
                    "name": canonical,
                    "score": round(score, 3),
                    "matched_rules": hits,
                    "notes": ind.get("notes", ""),
                    "source_db": source_db,
                }

    return best or {"matched": False}


def pdfid_analyze(sample_path: str, timeout: int = 30) -> dict:
    """PDF structure analysis using pdfid (Didier Stevens). Counts suspicious elements."""
    import os
    import shutil
    out: dict = {"pdfid_ok": False, "sample": sample_path}
    if not os.path.isfile(sample_path):
        out["error"] = "file not found"
        return out
    pdfid_bin = (
        shutil.which("pdfid")
        or shutil.which("pdfid.py")
        or ("/usr/local/bin/pdfid.py" if os.path.isfile("/usr/local/bin/pdfid.py") else None)
    )
    if not pdfid_bin:
        out["error"] = "pdfid not found on PATH or at /usr/local/bin/pdfid.py"
        return out
    cmd = ["python3", pdfid_bin, sample_path] if pdfid_bin.endswith(".py") else [pdfid_bin, sample_path]
    try:
        r = run_process_group(
            cmd,
            capture_output=True, text=True, timeout=timeout,
        )
        stdout = r.stdout or ""
        out["pdfid_stdout"] = stdout[:5000]
        out["pdfid_stderr"] = (r.stderr or "")[:500]
        out["pdfid_returncode"] = r.returncode

        # Parse whitespace-aligned counts from PDFiD 0.2.x (no colon after keyword)
        elements: dict[str, int] = {}
        suspicious: dict[str, int] = {}
        for line in stdout.splitlines():
            m_pi = re.match(
                r"^\s*(/[A-Za-z0-9#]+|obj|endobj|stream|endstream|xref|trailer|startxref)\s+(\d+)\b",
                line,
            )
            if m_pi:
                name, count = m_pi.group(1), int(m_pi.group(2))
                elements[name] = count
                if name.startswith("/") and count > 0:
                    suspicious[name] = count
        out["elements"] = elements
        out["suspicious_elements"] = suspicious

        # Flag high-signal elements
        flags = []
        if suspicious.get("/JS", 0) > 0:
            flags.append("JavaScript")
        if suspicious.get("/JavaScript", 0) > 0:
            flags.append("JavaScript")
        if suspicious.get("/JS", 0) > 0 and suspicious.get("/OpenAction", 0) > 0:
            flags.append("JS+OpenAction")
        if suspicious.get("/Launch", 0) > 0:
            flags.append("Launch")
        if suspicious.get("/EmbeddedFile", 0) > 0:
            flags.append("EmbeddedFile")
        if suspicious.get("/AcroForm", 0) > 0:
            flags.append("AcroForm")
        if suspicious.get("/RichMedia", 0) > 0:
            flags.append("RichMedia")
        if suspicious.get("/ObjStm", 0) > 0:
            flags.append("ObjStm")
        out["flags"] = flags
        out["is_suspicious"] = len(flags) > 0
        out["pdfid_ok"] = (r.returncode == 0)
        return out
    except Exception as e:
        out["error"] = f"pdfid_analyze failed: {e}"
        return out


def scdbg_emulate(sample_path: str, timeout: int = 30) -> dict:
    """Emulate x86 shellcode using scdbg (libemu-based). Reports API calls and behavior.

    Calls wine /opt/scdbg/scdbg.exe (console version) headlessly.
    Works on raw shellcode files or extracted shellcode sections.
    """
    import os, subprocess
    out: dict = {"scdbg_ok": False, "sample": sample_path}
    if not os.path.isfile(sample_path):
        out["error"] = "file not found"
        return out
    scdbg_exe = "/opt/scdbg/scdbg.exe"
    if not os.path.isfile(scdbg_exe):
        out["error"] = "scdbg.exe not found at /opt/scdbg/"
        return out
    try:
        env = os.environ.copy()
        env["WINEDEBUG"] = "-all"
        r = run_process_group(
            ["wine", scdbg_exe, "-f", sample_path],
            capture_output=True, text=True, timeout=timeout, env=env,
        )
        stdout = r.stdout or ""
        stderr = r.stderr or ""
        out["scdbg_stdout"] = stdout[:5000]
        out["scdbg_stderr"] = stderr[:1000]
        out["scdbg_returncode"] = r.returncode

        # Parse output
        lines = stdout.splitlines()
        api_calls = []
        step_count = None
        errors = []
        for line in lines:
            line_s = line.strip()
            if "Stepcount" in line_s:
                try:
                    step_count = int(line_s.split()[-1])
                except Exception:
                    pass
            if "error" in line_s.lower() and "accessing" in line_s.lower():
                errors.append(line_s[:200])
            if any(api in line_s for api in ["GetProcAddress", "LoadLibrary", "WinExec", "URLDownload",
                                              "CreateProcess", "VirtualAlloc", "WriteProcessMemory",
                                              "CreateFile", "RegOpenKey", "InternetOpen", "HttpOpen",
                                              "connect", "send", "recv", "socket", "bind"]):
                api_calls.append(line_s[:300])

        out["step_count"] = step_count
        out["api_calls"] = api_calls[:50]
        out["errors"] = errors[:10]
        out["scdbg_ok"] = (r.returncode == 0 and step_count is not None and step_count > 0)
        return out
    except subprocess.TimeoutExpired:
        out["error"] = f"scdbg timed out after {timeout}s"
        return out
    except Exception as e:
        out["error"] = f"scdbg_emulate failed: {e}"
        return out


def r2_decompile(sample_path: str, function_addrs: list | None = None, timeout: int = 60) -> dict:
    """Disassemble functions using radare2 (asm-only, 2nd decompiler alongside Ghidra).

    Tries pdg (Ghidra decompiler plugin for r2) when available; otherwise falls back
    to pdf (asm tree). NOTE: output is asm text, not pseudo-C. Field is named
    `disassembly` (not `decompilations`) so downstream code does not mislabel it.
    One r2 invocation per function for clean output capture.

    Large binders (≥30MB): skip r2 `aaa` discovery (hangs/timeouts). Documented
    fail_open — Ghidra/IDA SQL decompile owns deep RE in large mode.
    """
    import os, subprocess
    out: dict = {"r2_ok": False, "sample": sample_path, "disassembly": {},
                 "engine": "pdf (disasm)", "fallback": True}
    if not os.path.isfile(sample_path):
        out["error"] = "file not found"
        return out
    try:
        size = os.path.getsize(sample_path)
    except OSError:
        size = 0
    # Auto-discover function addresses if not provided
    if not function_addrs:
        if size >= LARGE_SIZE_BYTES:
            return {
                "r2_ok": False,
                "sample": sample_path,
                "disassembly": {},
                "size_bytes": size,
                "fail_open": True,
                "skipped": True,
                "reason": (
                    f"r2 aaa discovery skipped for large sample "
                    f"({size} bytes ≥ {LARGE_SIZE_BYTES}); use ghidra/ida SQL decompile"
                ),
                "error": "r2 skipped on large sample",
            }
        try:
            disc = run_process_group(
                ["r2", "-q", "-c", "aaa; aflj", sample_path],
                capture_output=True, text=True, encoding="utf-8",
                errors="replace", timeout=120,
            )
            function_addrs = []
            try:
                afl_rows = json.loads((disc.stdout or "").strip() or "[]")
            except Exception:
                afl_rows = []
            if isinstance(afl_rows, list) and afl_rows:
                # Filter out tiny 1-instruction ret/jmp stubs and pure IAT import thunks,
                # then pick the largest substantial functions plus entry0.
                entry_addrs: list[str] = []
                substantial: list[tuple[int, str]] = []
                for row in afl_rows:
                    if not isinstance(row, dict):
                        continue
                    off = row.get("offset")
                    if off is None:
                        continue
                    addr_s = hex(int(off))
                    fname = str(row.get("name") or "")
                    fsize = int(row.get("size") or 0)
                    if fname == "entry0":
                        entry_addrs.append(addr_s)
                        continue
                    if fname.startswith(("sym.imp.", "sub.KERNEL32", "sub.ADVAPI32",
                                         "sub.USER32", "sub.NTDLL", "sub.WS2_32",
                                         "sub.WININET", "sub.WINHTTP")) or fsize <= 12:
                        continue
                    substantial.append((fsize, addr_s))
                substantial.sort(key=lambda item: item[0], reverse=True)
                seen_r2: set[str] = set()
                for addr_s in entry_addrs + [a for _, a in substantial]:
                    if addr_s not in seen_r2:
                        seen_r2.add(addr_s)
                        function_addrs.append(addr_s)
                    if len(function_addrs) >= 12:
                        break
            if not function_addrs:
                disc = run_process_group(
                    ["r2", "-q", "-c", "aa; afl~[0,3]", sample_path],
                    capture_output=True, text=True, encoding="utf-8",
                    errors="replace", timeout=120,
                )
                for line in (disc.stdout or "").splitlines():
                    line = line.strip()
                    # r2 afl output: 0x401000  32  sub.foo
                    parts = line.split()
                    if parts and parts[0].startswith("0x"):
                        try:
                            int(parts[0], 16)
                            function_addrs.append(parts[0])
                        except ValueError:
                            pass
                    if len(function_addrs) >= 12:
                        break
            if not function_addrs:
                out["error"] = "could not auto-discover function addresses"
                return out
        except Exception as e:
            if size >= LARGE_SIZE_BYTES:
                return {
                    "r2_ok": False,
                    "sample": sample_path,
                    "disassembly": {},
                    "size_bytes": size,
                    "fail_open": True,
                    "reason": f"r2 discovery failed on large sample: {e}",
                    "error": str(e),
                }
            out["error"] = f"function address discovery failed: {e}"
            return out
    # Probe for pdg (Ghidra decompiler plugin)
    pdg_available = False
    try:
        help_probe = run_process_group(
            ["r2", "-h"], capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=10,
        )
        if "pdg" in (help_probe.stdout or "").lower():
            pdg_available = True
            out["engine"] = "pdg (Ghidra decompiler)"
            out["fallback"] = False
    except Exception:
        pass
    decomp_cmd = "pdg" if pdg_available else "pdf"
    max_r2_funcs = max(12, len(function_addrs)) if len(function_addrs) <= 15 else 15
    aa_cmd = "aa" if size >= LARGE_SIZE_BYTES else "aaa"
    try:
        for addr in function_addrs[:max_r2_funcs]:
            r2_script = f"{aa_cmd}; s {addr}; af; {decomp_cmd} @ {addr}"
            cmd = ["r2", "-q", "-c", r2_script, sample_path]
            try:
                r = run_process_group(cmd, capture_output=True, text=True,
                                   encoding="utf-8", errors="replace",
                                   timeout=timeout)
                body = (r.stdout or "").strip()
                if body:
                    import re
                    body = re.sub(r"\x1b\[[0-9;]*m", "", body)
                    out["disassembly"][addr] = body[:4000]
            except subprocess.TimeoutExpired:
                out["disassembly"][addr] = f"r2 timeout ({timeout}s) for {addr}"
            except Exception as e:
                out["disassembly"][addr] = f"r2 error: {e}"
        out["r2_ok"] = bool(out["disassembly"])
        out["functions_attempted"] = function_addrs[:max_r2_funcs]
        return out
    except Exception as e:
        out["error"] = f"r2_decompile failed: {e}"
        return out


def r2_ai_decompile(sample_path: str, function_addrs: list, ollama_url: str | None = None, timeout: int = 90) -> dict:
    """AI-assisted decompilation using r2ai / decai plugins (r2 with Ollama LLM)."""
    import os, subprocess
    if ollama_url is None:
        ollama_url = os.environ.get("REVAI_OLLAMA_URL", "http://127.0.0.1:11434")
    out: dict = {"r2ai_ok": False, "sample": sample_path, "explanations": {}}
    if not os.path.isfile(sample_path):
        out["error"] = "file not found"
        return out
    try:
        r = None
        for addr in function_addrs[:2]:
            cmd = [
                "r2", "-q", "-A", "-c",
                f"pdg @{addr}; r2ai Explain this function in detail; q",
                sample_path
            ]
            r = run_process_group(cmd, capture_output=True, text=True,
                               encoding="utf-8", errors="replace", timeout=timeout)
            if r.stdout.strip():
                out["explanations"][addr] = r.stdout[:3000]
        out["r2ai_ok"] = bool(out["explanations"])
        if not out["r2ai_ok"]:
            out["r2ai_stderr"] = (r.stderr[:500] if r and r.stderr else "")
        return out
    except Exception as e:
        out["error"] = f"r2_ai_decompile failed: {e}"
        return out


def frida_trace_runtime(sample_path: str, function_names: list | None = None, timeout: int = 60) -> dict:
    """Full Frida instrumentation: hook functions, trace API calls at runtime.

    LOCAL EXECUTION GATE: this function executes the sample on the analysis
    host (`frida -f`). It is refused unless REVAI_ALLOW_LOCAL_EXECUTION=1 is
    set explicitly and loudly (use only inside a disposable sandbox VM). The
    safe static default is `frida_static_probe`.

    When `function_names` is empty (the default in TOOL_MANIFEST), auto-discovers
    high-signal Windows API names from the PE import table using pefile. This
    fixes the "no function names to hook" failure that occurred on every sample.
    """
    import os, subprocess
    out: dict = {"frida_ok": False, "sample": sample_path, "traced": [], "api_calls": {}}
    if str(os.environ.get("REVAI_ALLOW_LOCAL_EXECUTION", "")).strip() != "1":
        print(
            "[frida_trace_runtime] REFUSED: local sample execution is disabled "
            "(set REVAI_ALLOW_LOCAL_EXECUTION=1 only inside a disposable VM; "
            "use frida_static_probe for the safe default)",
            flush=True,
        )
        out["error"] = "local execution disabled: set REVAI_ALLOW_LOCAL_EXECUTION=1 inside a disposable VM"
        out["skipped"] = "not_applicable:local_execution_disabled"
        return out
    if not os.path.isfile(sample_path):
        out["error"] = "file not found"
        return out
    # Auto-discover from PE imports if not provided
    if not function_names:
        try:
            import pefile
            pe = pefile.PE(sample_path, fast_load=True)
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                names = []
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    for imp in entry.imports[:200]:
                        if imp.name:
                            names.append(imp.name.decode("utf-8", "replace"))
                if not names:
                    out["skipped"] = "PE has no imports (packed or stripped); no hook targets"
                    out["frida_ok"] = False
                    return out
                # Prioritize high-signal APIs
                high_signal = ("CreateFileA", "CreateFileW", "WriteFile", "ReadFile",
                               "RegOpenKeyExA", "RegOpenKeyExW", "RegSetValueExA",
                               "CreateProcessA", "CreateProcessW", "CreateServiceA",
                               "InternetOpenA", "InternetOpenUrlA", "WinHttpOpen",
                               "CryptEncrypt", "CryptDecrypt", "VirtualAlloc",
                               "VirtualProtect", "LoadLibraryA", "GetProcAddress",
                               "ShellExecuteA", "ShellExecuteW", "URLDownloadToFileA",
                               "IsDebuggerPresent", "NtCreateThreadEx")
                picked = [n for n in names if n in high_signal][:5]
                function_names = picked if picked else names[:5]
                out["auto_discovered"] = function_names
                out["total_imports"] = len(names)
            else:
                out["skipped"] = "PE has no DIRECTORY_ENTRY_IMPORT; cannot auto-discover"
                out["frida_ok"] = False
                return out
        except ImportError:
            out["error"] = "pefile not installed; cannot auto-discover function names"
            return out
        except Exception as e:
            out["error"] = f"auto-discover failed: {e}"
            return out
    if not function_names:
        out["skipped"] = "no hookable function names found"
        out["frida_ok"] = False
        return out
    try:
        hook_chunks = []
        for fn in function_names[:5]:
            fn_js = json.dumps(str(fn))
            hook_chunks.append(
                "Interceptor.attach(Module.findExportByName(null, "
                + fn_js
                + "), { onEnter: function(a) { send({fn: "
                + fn_js
                + ", args: a.length}); }, onLeave: function(r) { send({fn: "
                + fn_js
                + ", ret: r}); } });"
            )
        hooks_js = "; ".join(hook_chunks)
        r = run_process_group(
            ["frida", "-H", "127.0.0.1", "-f", sample_path,
             "-l", "/dev/stdin", "--runtime=v14", "-q"],
            input=hooks_js, capture_output=True, text=True, timeout=timeout
        )
        out["frida_stdout"] = r.stdout[:3000]
        out["frida_stderr"] = r.stderr[:500]
        out["frida_returncode"] = r.returncode
        out["frida_ok"] = (r.returncode == 0 and r.stdout.strip() != "")
        return out
    except Exception as e:
        out["error"] = f"frida_trace_runtime failed: {e}"
        return out


# ============================================================================
# Evidence card system — converts raw tool output into LLM-optimized cards
# ============================================================================
# Each tool exposes a `to_card(result, budget)` that produces a compact,
# signal-prioritized string representation. EvidenceAssembler orchestrates
# them under a total budget so we never blow the LLM context window.

# Windows API signal score (higher = more malware-relevant)
_API_SIGNAL_KEYWORDS = [
    # crypto (10)
    ("Crypt", 10), ("BCrypt", 10), ("AES", 10), ("RC4", 10), ("DES", 10),
    # network (9)
    ("Internet", 9), ("WinHttp", 9), ("URLDownload", 9), ("HttpSend", 9),
    ("WSAStartup", 9), ("connect", 8), ("send", 7), ("recv", 7),
    # process injection (10)
    ("CreateRemote", 10), ("WriteProcessMemory", 10), ("VirtualAllocEx", 10),
    ("NtUnmapViewOfSection", 10), ("QueueUserAPC", 9), ("SetThreadContext", 9),
    # persistence (9)
    ("RegCreateKey", 9), ("RegSetValue", 9), ("CreateService", 9),
    ("StartService", 8), ("CreateToolhelp32Snapshot", 8),
    # dynamic loading (6)
    ("LoadLibrary", 6), ("GetProcAddress", 6), ("GetModuleHandle", 5),
    # file I/O (5)
    ("CreateFile", 5), ("WriteFile", 4), ("DeleteFile", 6),
    # anti-debug (10)
    ("IsDebuggerPresent", 10), ("CheckRemoteDebuggerPresent", 10),
    ("NtQueryInformationProcess", 9), ("QueryPerformanceCounter", 7),
    # process (7)
    ("CreateProcess", 7), ("TerminateProcess", 7), ("OpenProcess", 7),
    ("CreateThread", 7),
    # registry (5)
    ("RegOpenKey", 5), ("RegCloseKey", 4), ("RegQueryValue", 5),
    # IPC (6)
    ("CreatePipe", 6), ("CreateNamedPipe", 6), ("DuplicateHandle", 5),
    # memory (4)
    ("VirtualAlloc", 8), ("VirtualProtect", 8), ("HeapAlloc", 3),
    # service / token (8)
    ("OpenSCManager", 8), ("AdjustTokenPrivileges", 8), ("LookupPrivilege", 8),
]

# String IOC categories
_URL_RE = __import__("re").compile(r"https?://[^\s\"']{4,200}")
_REG_RE = __import__("re").compile(r"(?:HK[EL]M|HKEY_[A-Z_]+|Software\\[A-Za-z0-9_. \\\\]+|CurrentControlSet\\[A-Za-z0-9_. \\\\]+)", __import__("re").IGNORECASE)
_MUTEX_RE = __import__("re").compile(r"(?:Global|Local|AppInit)\\[A-Za-z0-9_\\. -]{3,80}")
_IPV4_RE = __import__("re").compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_FILEPATH_RE = __import__("re").compile(r"(?:[A-Z]:\\[A-Za-z0-9_. \\\\-]{3,80}|\\\\[A-Za-z0-9_.\\-]{3,80})")
_BASE64_RE = __import__("re").compile(r"[A-Za-z0-9+/]{40,}={0,2}")
_SUSPICIOUS_KEYWORDS = ("powershell", "cmd.exe", "wscript", "cscript",
                        "rundll32", "regsvr32", "mshta", "bitsadmin",
                        "schtasks", "taskkill", "vssadmin", "wbadmin",
                        "bcdedit", "wevtutil", "net user", "net localgroup",
                        "winrm", "psexec", "wmic", "wmiprvse")


def _score_api(name: str) -> int:
    """Return signal score 0-10 for a Windows API name."""
    if not name:
        return 0
    n = name.lower()
    score = 0
    for kw, s in _API_SIGNAL_KEYWORDS:
        if kw.lower() in n:
            score = max(score, s)
    return score


def _categorize_string(s: str) -> str:
    """Return IOC category for a string, or 'misc'."""
    if not s or len(s) < 3:
        return "misc"
    if _URL_RE.search(s):
        return "urls"
    low = s.lower()
    # Command-line self-delete tricks ("ping 127.0.0.1 -n 2 > nul & del ...")
    # belong under suspicious, not bare IPs.
    if _IPV4_RE.search(s) and not any(tok in low for tok in ("ping ", " > nul", "& del ", "cmd.exe")):
        return "ips"
    # Registry keys (handle truncated "oftware\\..." too — sometimes stripped by binary loaders)
    if _REG_RE.search(s) or low.startswith("oftware\\") or low.startswith("software\\"):
        return "registry"
    if _MUTEX_RE.search(s) or s.startswith("Global\\") or s.startswith("Local\\"):
        return "mutex"
    if _FILEPATH_RE.search(s):
        return "paths"
    if _BASE64_RE.search(s):
        return "base64"
    # Windows API function names (CloseHandle, CreateProcessA, etc.) — high signal
    # Pattern: PascalCase or UpperCase with optional A/W suffix and version digits
    api_pat = __import__("re").compile(r"^[A-Z][a-z]+(?:[A-Z][a-z]+)+[AW]?$|^[A-Z]{4,}[0-9]?[AW]?$")
    if api_pat.match(s) and any(api in s for api in [
        "Handle", "Process", "Thread", "File", "Service", "Library", "Memory",
        "Alloc", "Protect", "Read", "Write", "Create", "Open", "Close",
        "Reg", "Crypt", "Socket", "Connect", "Send", "Recv", "Window",
        "Pipe", "Mutex", "Event", "Wait", "Signal", "Hook", "Query",
        "Set", "Get", "Load", "Free", "Call", "Exec", "Run", "Start",
        "Stop", "Delete", "Find", "Init", "Term", "Virtual",
    ]):
        return "apis"
    low = s.lower()
    for kw in _SUSPICIOUS_KEYWORDS:
        if kw in low:
            return "suspicious"
    return "misc"


def _malcat_to_card(result: dict) -> str:
    """Convert MalCat raw output → compact evidence card (uses full MCP toolset).

    Sections, in order: file_summary → anomalies (+locations for high-signal) →
    yara_hits → functions (top by score) → imports (top by signal) → constants
    (URLs/IPs/registry as code immediates) → strings (grouped IOCs) → carved
    files → virtual files → structures → decompilations → script_decompile →
    unpack_result → errors.
    """
    if not isinstance(result, dict) or result.get("error"):
        return f"## MalCat\n  error: {result.get('error', 'unknown')}\n"
    lines = ["## MalCat evidence"]
    fs = result.get("file_summary") or {}

    # 1. File summary
    if isinstance(fs, dict) and fs:
        keys_of_interest = ("format", "type", "architecture", "compiler", "linker",
                            "entrypoint", "subsystem", "is_dll", "is_driver",
                            "is_packed", "entropy", "size", "md5", "sha1", "sha256",
                            "dos_name", "overlay_size")
        parts = []
        for k in keys_of_interest:
            if k in fs and fs[k] not in (None, "", 0, False):
                v = fs[k]
                if isinstance(v, (bytes, bytearray)):
                    v = v.decode("ascii", errors="ignore").rstrip("\x00")
                parts.append(f"{k}={v}")
        if parts:
            lines.append(f"  File: {', '.join(parts[:15])}")

    # 2. Anomalies (curated + locations for high-signal)
    anomalies = result.get("anomalies") or result.get("views", {}).get("anomalies") or []
    if anomalies:
        items = []
        for a in anomalies:
            if not isinstance(a, dict):
                continue
            name = a.get("name", "?")
            num = a.get("num_hits", 0)
            cat = a.get("category", "")
            if num and num > 1:
                items.append(f"{name}×{num}" + (f" ({cat})" if cat else ""))
            else:
                items.append(name + (f" ({cat})" if cat else ""))
        lines.append(f"  Anomalies ({len(anomalies)}): {', '.join(items[:30])}")
        # Locations for high-signal anomalies (proves they're real)
        locs = result.get("views", {}).get("anomaly_locations") or {}
        if locs:
            loc_lines = []
            for anom_name, hits in list(locs.items())[:10]:
                if not isinstance(hits, list):
                    continue
                eas = [str(h.get("ea")) for h in hits[:3] if isinstance(h, dict) and h.get("ea")]
                if eas:
                    loc_lines.append(f"{anom_name}@{','.join(eas)}")
            if loc_lines:
                lines.append(f"  High-signal anomaly locations: {'; '.join(loc_lines)}")

    # 3. YARA matches (signal vs info)
    yh = result.get("views", {}).get("yara_hits") or []
    if isinstance(yh, list) and yh:
        sig = []
        info = []
        for y in yh:
            if not isinstance(y, dict):
                continue
            yid = y.get("id") or y.get("rule") or y.get("name") or "?"
            t = (y.get("type") or y.get("category") or "INFO").upper()
            if t in ("MALWARE", "SUSPICIOUS", "WARNING", "RAT", "BACKDOOR", "TROJAN",
                     "RANSOMWARE", "DOWNLOADER", "STEALER", "KEYLOGGER", "ROOTKIT"):
                sig.append(yid)
            else:
                info.append(yid)
        if sig:
            lines.append(f"  YARA (signal): {', '.join(sig[:20])}")
        if info:
            lines.append(f"  YARA (info, {len(info)} total): {', '.join(info[:10])}{'…' if len(info) > 10 else ''}")

    # 4. Functions (prioritize user/non-stdlib functions, then size desc)
    functions = result.get("functions") or []
    if isinstance(functions, list) and functions:
        annotated = []
        for f in functions[:40]:
            if not isinstance(f, dict):
                continue
            name = f.get("name") or "?"
            ea = f.get("ea") or f.get("address") or "?"
            sz = f.get("size") or 0
            is_user = 0 if (name.startswith("main.") or name.startswith("sub_") or name == "EntryPoint") else 1
            annotated.append((is_user, -(sz or 0), name, ea, sz))
        annotated.sort()
        if annotated:
            sample = [f"{n}@{ea} (size={sz})" for _, _, n, ea, sz in annotated[:15] if (sz or 0) > 0]
            if sample:
                lines.append(f"  Top functions: {', '.join(sample)}")
            else:
                lines.append(f"  Functions ({len(annotated)}): {', '.join(f'{n}@{ea}' for _, _, n, ea, _ in annotated[:15])}")

    # 5. Imports (top by signal score)
    imports = result.get("views", {}).get("imports") or []
    if isinstance(imports, list) and imports:
        scored = []
        for imp in imports:
            if not isinstance(imp, dict):
                continue
            if imp.get("type") and imp.get("type") != "IMPORT":
                continue
            name = imp.get("name", "")
            if not name or "." not in name:
                continue
            score = _score_api(name)
            scored.append((score, name, imp.get("num_refs", 0)))
        scored.sort(key=lambda x: (-x[0], -x[2], x[1]))
        total = len(scored)
        high = [s for s in scored if s[0] >= 8]
        mid = [s for s in scored if 5 <= s[0] < 8]
        if high:
            lines.append(f"  Top high-signal imports (score≥8, {len(high)} of {total}):")
            for sc, name, refs in high[:30]:
                ref_str = f" ×{refs}" if refs > 1 else ""
                lines.append(f"    [{sc}] {name}{ref_str}")
        if mid:
            names = ", ".join(n for _, n, _ in mid[:25])
            lines.append(f"  Mid-signal imports: {names}{'…' if len(mid) > 25 else ''}")
        if total > len(high) + len(mid):
            lines.append(f"  (low-signal/noise imports: {total - len(high) - len(mid)} omitted)")

    # 6. Constants (URLs / IPs / registry keys / crypto algorithms found as code immediates)
    constants = result.get("constants") or []
    if isinstance(constants, list) and constants:
        # Constants come as {id, category, type, num_hits} — group by category
        by_cat: dict = {}
        for c in constants:
            if not isinstance(c, dict):
                continue
            cid = c.get("id") or c.get("value") or c.get("constant") or ""
            cat = c.get("category") or "misc"
            if not cid:
                continue
            by_cat.setdefault(str(cat), []).append((str(cid), c.get("num_hits", 0) or 0))
        # Emit the high-signal categories first
        cat_order = ("registry", "crypto", "url", "ip", "ip_port", "mutex",
                     "filename", "process", "service", "pipe", "credential",
                     "interesting")
        for cat in cat_order:
            items = by_cat.get(cat)
            if not items:
                continue
            seen = set()
            dedup = []
            for v, nh in items:
                if v in seen:
                    continue
                seen.add(v)
                dedup.append(f"{v}×{nh}" if nh > 1 else v)
                if len(dedup) >= 12:
                    break
            icon = "*" if cat in ("registry", "crypto", "url", "ip", "ip_port",
                                    "mutex", "credential", "service") else "  "
            lines.append(f"  {icon} Constants/{cat} ({len(items)}): {', '.join(dedup)}")
        # Other categories
        for cat, items in by_cat.items():
            if cat in cat_order:
                continue
            seen = set()
            dedup = []
            for v, nh in items:
                if v in seen:
                    continue
                seen.add(v)
                dedup.append(v)
                if len(dedup) >= 8:
                    break
            if dedup:
                lines.append(f"    Constants/{cat} ({len(items)}): {', '.join(dedup)}")

    # 7. Strings (grouped by IOC category)
    strings = result.get("views", {}).get("strings") or []
    if isinstance(strings, list) and strings:
        groups: dict = {}
        misc_count = 0
        for s in strings:
            if not isinstance(s, dict):
                continue
            summary = s.get("summary") or s.get("text") or s.get("value") or ""
            if not summary:
                continue
            cat = _categorize_string(summary)
            if cat == "misc":
                misc_count += 1
            else:
                groups.setdefault(cat, []).append(summary)
        for cat in ("urls", "ips", "registry", "mutex", "paths", "suspicious", "base64", "apis"):
            items = groups.get(cat) or []
            if not items:
                continue
            seen = set()
            deduped = []
            for s in items:
                key = s.strip()
                if key in seen:
                    continue
                seen.add(key)
                deduped.append(key)
                if len(deduped) >= 15:
                    break
            lines.append(f"  Strings/{cat} ({len(items)} total): {', '.join(deduped)}")
        if misc_count:
            if not groups:
                # Avoid dropping 100% of strings (e.g., Rust PE64): surface top interesting printable samples,
                # skipping pure hex lookup-table blobs.
                _hex_blob_re = re.compile(r"^[0-9a-fA-F\s.]{16,}$")
                other_samples = []
                for s in strings:
                    if not isinstance(s, dict):
                        continue
                    sv = str(s.get("summary") or s.get("text") or s.get("value") or "").strip()
                    if len(sv) < 8 or _hex_blob_re.match(sv):
                        continue
                    other_samples.append(sv[:100])
                    if len(other_samples) >= 12:
                        break
                if other_samples:
                    lines.append(f"  Strings/sample ({misc_count} total): {', '.join(other_samples)}")
                else:
                    lines.append(f"  Strings (other, {misc_count} items, hex/short only)")
            else:
                lines.append(f"  Strings (other, {misc_count} items, omitted)")

    # 8. Carved files (binaries MalCat extracted from this file)
    carved = result.get("carved_files") or []
    if carved:
        items = []
        for c in carved[:10]:
            if isinstance(c, dict):
                tp = c.get("type") or c.get("type_category") or "?"
                sz = c.get("size") or 0
                ea = c.get("ea") or c.get("offset") or "?"
                items.append(f"{tp}@{ea} ({sz} bytes)")
            else:
                items.append(str(c)[:100])
        lines.append(f"  Carved files ({len(carved)}): {', '.join(items)}")

    # 9. Virtual files (scripts inside Office docs, payloads in installers)
    vfiles = result.get("virtual_files") or []
    if vfiles:
        items = []
        for v in vfiles[:10]:
            if isinstance(v, dict):
                p = v.get("path") or v.get("name") or "?"
                ext = v.get("extension") or ""
                items.append(f"{p}{(' [' + ext + ']') if ext else ''}")
            else:
                items.append(str(v)[:100])
        lines.append(f"  Virtual files ({len(vfiles)}): {', '.join(items)}")

    # 10. Structures (recovered C structs)
    structs = result.get("structures") or []
    if structs:
        items = []
        for s in structs[:15]:
            if isinstance(s, dict):
                n = s.get("name") or s.get("struct_name") or "?"
                items.append(n)
            else:
                items.append(str(s)[:100])
        lines.append(f"  Recovered structures ({len(structs)}): {', '.join(items)}")

    # 11. Decompilations (top-3 functions)
    decs = result.get("decompilations") or {}
    if decs:
        lines.append(f"  Decompilations ({len(decs)} top functions):")
        for addr, info in list(decs.items())[:3]:
            if isinstance(info, dict):
                nm = info.get("name", "?")
                sc = info.get("score", "?")
                body = (info.get("decompilation") or "").strip()
                if body:
                    import re as _re
                    body = _re.sub(r"\x1b\[[0-9;]*m", "", body)
                    lines.append(f"    ### {addr} ({nm}, score={sc})")
                    lines.append("```c")
                    lines.append(body[:2000])
                    lines.append("```")

    # 12. Script decompile (VBS, VBA, JS, PS1)
    sd = result.get("script_decompile")
    if sd:
        lines.append(f"  Script decompile: {str(sd)[:1000]}")

    # 13. Unpack (Donut loader)
    unp = result.get("unpack_result")
    if unp:
        lines.append(f"  Unpack (Donut): {str(unp)[:500]}")

    # 14. Errors (if any)
    errs = result.get("errors") or []
    if errs:
        lines.append(f"  - {len(errs)} errors: {errs[:3]}")
    return "\n".join(lines)


def _revai_tools_to_card(tool_name: str):
    """Factory: card formatter for revai_tools_sec / revai_tools_sinks results."""
    def to_card(result) -> str:
        if not isinstance(result, dict):
            return f"## {tool_name}\n  error: {result}\n"
        if result.get("error"):
            return f"## {tool_name}\n  error: {result.get('error')}\n"
        if result.get("skipped"):
            return f"## {tool_name}\n  skipped: {result.get('reason') or result.get('skipped')}\n"
        lines = [f"## {tool_name} ({result.get('format') or '?'}, {result.get('engine') or 'revai_tools'})"]
        if tool_name == "revai_tools_sec":
            findings = result.get("findings") or []
            for f in findings[:12]:
                if not isinstance(f, dict):
                    lines.append(f"  {f}")
                    continue
                state = "present" if f.get("present") else "missing"
                note = f.get("note") or ""
                lines.append(f"  {f.get('name') or '?'}: {state} — {note}")
            if not findings:
                lines.append("  (no mitigations findings)")
        elif tool_name == "revai_tools_sinks":
            sinks = result.get("sinks") or []
            if not sinks:
                return ""
            lines.append(f"  sink_count: {result.get('sink_count') or len(sinks)}")
            for s in sinks[:15]:
                if isinstance(s, dict):
                    lines.append(f"  {s.get('api') or '?'} @ {s.get('address') or '?'} ({s.get('function') or '?'})")
                else:
                    lines.append(f"  {s}")
        elif tool_name == "revai_tools_audit":
            findings = result.get("findings") or []
            if not findings:
                return ""
            lines.append(f"  finding_count: {len(findings)}")
            for f in findings[:15]:
                if isinstance(f, dict):
                    pats = ",".join(f.get("patterns") or [])
                    lines.append(f"  {f.get('api') or '?'} @ {f.get('address') or '?'} [{pats}]")
                else:
                    lines.append(f"  {f}")
        elif tool_name == "revai_tools_iocs":
            parts = []
            for k in ("urls", "ips", "domains", "emails", "wallets_btc", "wallets_eth", "registry_keys"):
                vals = result.get(k) or []
                if vals:
                    parts.append(f"  {k} ({len(vals)}): {', '.join(str(v) for v in vals[:10])}")
            if not parts:
                return ""
            lines.extend(parts)
        return "\n".join(lines)
    return to_card
