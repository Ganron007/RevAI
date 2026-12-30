#!/usr/bin/env python3
"""
agentic_recover_v4.py — v4 agentic function-recovery stage.

Runs between deep_dive_v2.py and publish_report_v2.py when
ENABLE_AGENTIC_RECOVERY=1.

Pipeline:
  Triage -> Signature match -> Deobfuscation flags ->
  Bottom-up LLM analysis -> Semantic synthesis -> Ghidra writeback ->
  function_recovery.json
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# v2_lib is on /opt/scripts; recovery package is co-located with this script.
V2_SCRIPTS = "/opt/scripts"
V4_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(V4_ROOT))
sys.path.insert(0, V2_SCRIPTS)

from ghidra_sql_client import get_ghidra_sql_client  # noqa: E402
from v2_lib import (  # noqa: E402
    case_dir,
    audit_write,
    ensure_pipeline_runtime_env,
    get_llm_model,
    llm_judge,
    llm_call_metadata,
    load_session,
    load_attested_case_json,
    require_execution_context,
    stamp_case_artifact,
)

from recovery import (  # noqa: E402
    CallGraph,
    ContextBuilder,
    DeobfuscatorPass,
    GhidraWriteback,
    Normalizer,
    SignatureDB,
    Synthesizer,
    addr_key as _shared_addr_key,
)


LOGS_DIR = Path("/opt/samples/logs")
# Defaults tuned so the whole pipeline finishes in < 30 min on a typical sample.
# Override with env vars for deep-dive/full recovery runs. REVAI_* names are
# canonical; legacy AGENTIC_RECOVERY_* names still honored for back-compat.


def _env_int(name: str, legacy: str, default: int) -> int:
    raw = os.environ.get(name) or os.environ.get(legacy) or ""
    try:
        return int(raw)
    except (TypeError, ValueError):
        return default


def _env_float(name: str, legacy: str, default: float) -> float:
    raw = os.environ.get(name) or os.environ.get(legacy) or ""
    try:
        return float(raw)
    except (TypeError, ValueError):
        return default


def recovery_enabled() -> bool:
    """Gated by REVAI_ENABLE_AGENTIC_RECOVERY=1."""
    return os.environ.get("REVAI_ENABLE_AGENTIC_RECOVERY", "0").strip().lower() in (
        "1", "true", "yes", "on")


DEFAULT_MAX_FUNCS = _env_int("REVAI_AGENTIC_RECOVERY_MAX_FUNCS", "AGENTIC_RECOVERY_MAX_FUNCS", 200)
DEFAULT_BENIGN_RECOVERY_CAP = _env_int("REVAI_BENIGN_RECOVERY_CAP", "BENIGN_RECOVERY_CAP", 12)
DEFAULT_CONFIDENCE_THRESHOLD = _env_float("REVAI_AGENTIC_RECOVERY_CONF_THRESHOLD", "AGENTIC_RECOVERY_CONF_THRESHOLD", 0.7)
DEFAULT_FUNC_CAP_PER_TIER = _env_int("REVAI_AGENTIC_RECOVERY_TIER_CAP", "AGENTIC_RECOVERY_TIER_CAP", 20)
DEFAULT_WORKERS = _env_int("REVAI_AGENTIC_RECOVERY_WORKERS", "AGENTIC_RECOVERY_WORKERS", 8)
PROMPT_DIR = V4_ROOT / "prompts"


def load_prompt_templates() -> tuple[str, str]:
    system = (PROMPT_DIR / "agentic_recovery_system.txt").read_text()
    user = (PROMPT_DIR / "agentic_recovery_user.txt").read_text()
    return system, user


def render_user_prompt(template: str, context: dict) -> str:
    """Simple Mustache-ish substitution."""
    out = template
    # Replace provided keys
    for key, val in context.items():
        marker = "{{" + key + "}}"
        if marker in out:
            rendered = _render_value(val)
            out = out.replace(marker, rendered)
    # Replace any remaining markers with (not provided)
    out = re.sub(r"\{\{\s*\w+\s*\}\}", "(not provided)", out)
    return out


def _render_value(val: Any) -> str:
    if isinstance(val, (list, tuple)):
        if not val:
            return "(none)"
        lines = []
        for item in val:
            if isinstance(item, dict):
                lines.append("- " + ", ".join(f"{k}={v}" for k, v in item.items()))
            else:
                lines.append(f"- {item}")
        return "\n".join(lines)
    if isinstance(val, dict):
        return json.dumps(val, indent=2)
    return str(val)


def _addr_key(addr: Any) -> str:
    return _shared_addr_key(addr)


# High-value import APIs: breakpoints on high-value Windows API calls that
# suggest logic, evasion, or communication; API references identify
# user-defined functionality. Functions referencing these are prime
# LLM-analysis candidates regardless of size.
HIGH_VALUE_IMPORT_FRAGMENTS = (
    # evasion / anti-analysis
    "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
    "OutputDebugString", "GetTickCount", "QueryPerformanceCounter",
    "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "NtProtectVirtualMemory",
    "WriteProcessMemory", "NtWriteVirtualMemory", "ReadProcessMemory",
    "CreateRemoteThread", "SetThreadContext", "NtCreateThreadEx", "QueueUserAPC",
    # persistence
    "RegSetValueEx", "RegCreateKeyEx", "RegOpenKeyEx", "CreateService",
    "OpenSCManager", "StartService", "MoveFileEx",
    # C2 / network
    "InternetOpen", "InternetConnect", "HttpSendRequest", "WinHttpOpen",
    "WinHttpConnect", "WSAStartup", "socket", "connect", "send", "recv",
    "URLDownloadToFile", "WSASend", "WSARecv",
    # credentials / theft
    "GetAsyncKeyState", "SetWindowsHookEx", "GetKeyState", "OpenProcess",
    "OpenProcessToken", "LookupPrivilegeValue", "AdjustTokenPrivileges",
    "CreateToolhelp32Snapshot", "CryptAcquireContext", "CryptEncrypt",
    "CryptDecrypt", "NtReadVirtualMemory", "MiniDumpWriteDump",
    # defense impairment
    "TerminateProcess", "NtTerminateProcess", "CreateToolhelp32Snapshot",
    "EnumProcesses", "NtUnmapViewOfSection", "ZwUnmapViewOfSection",
)


def _high_value_import_sql() -> str:
    """Build a WHERE-clause fragment matching high-value API names by prefix.

    Prefix (LIKE 'name%') matching is intentional: Win32 imports commonly
    carry A/W/Ex suffixes (RegSetValueExW, VirtualAllocEx) and bare variants
    (VirtualAlloc vs VirtualAllocEx); exact IN-list matching missed those.
    """
    return " OR ".join(
        f"dst_func_name LIKE '{f.replace(chr(39), chr(39)*2)}%'"
        for f in HIGH_VALUE_IMPORT_FRAGMENTS
    )


def enumerate_functions(
    client,
    session_id: str,
    max_funcs: int,
    *,
    case_root: Path | None = None,
    ida_funcs: list[dict] | None = None,
) -> list[dict]:
    """Select candidate functions by RELEVANCE, not size (2026-08-09).

    "Focus on functions that are not identified as library functions" plus
    API-reference density; breakpoints on "high-value API calls that suggest
    logic, evasion, or communication"; dequeue functions by a relevance
    score, not size.

    Score = call_in_count (hub importance) * 2
          + string_ref_count (behavioral signal) * 1
          + high-value import count (logic/evasion/comm APIs) * 3

    Real ghidrasql schema (verified 2026-08-09):
      - imports appear in callgraph_edges as dst (dst_func_name like
        GetModuleHandleA, VirtualAllocEx, ...)
      - string_refs: ref_addr (EA of the referencing instruction) -> map to
        containing function via funcs address range
      - function_metrics.string_ref_count / call_in_count are populated

    NOTE: a single SQL statement joining funcs/function_metrics/callgraph_edges
    hung the ghidrasql server (verified 2026-08-09); the three lightweight
    queries below are fast (~2-7s each) and equivalent.

    HYBRID SLOTS (verified need 2026-08-09 on small darkgate 8cffdc409...):
    pure relevance scoring degenerates to call_in on samples whose
    string_ref_count is unpopulated and whose high-value-import callers have
    few callers themselves (VirtualAlloc callers ranked ~190, out of top-40).
    Guaranteed slots keep the highest-ranked high-value-import callers, the
    largest logic functions (size floor), and dynamic-import-resolve sites in
    the pool regardless of score:
      - REVAI_AGENTIC_RECOVERY_HV_SLOTS       (default 8)
      - REVAI_AGENTIC_RECOVERY_SIZE_SLOTS     (default 5, size >= MIN_SIZE)
      - REVAI_AGENTIC_RECOVERY_MIN_SIZE       (default 200 bytes)
      - REVAI_AGENTIC_RECOVERY_RESOLVE_SLOTS  (default 3; packed-sample core
        logic: functions calling GetProcAddress/resolvers >= 2x)
      - REVAI_AGENTIC_RECOVERY_ORACLE_SLOTS   (default 3; functions executed
        under the Speakeasy emulation oracle — real code paths, behavioral
        evidence; read from deep_dive/03-oracle.json when present)

    ANTI-ANALYSIS TERM (2026-08-09): deterministic extractor adds each
    function's distinct anti-analysis signal score (debugger APIs, PEB access,
    timing pairs, VM/analysis-tool artifact strings, TLS callbacks) to the
    relevance score — evasion logic is a prime LLM-analysis target.
    Deterministic; library-elimination happens in triage_functions.
    """
    rows = client.ghidra_query(
        session_id,
        "SELECT addr AS address, name, size FROM funcs "
        "WHERE name LIKE 'FUN_%' OR name LIKE 'func_%' OR name LIKE 'main.%' OR name = ''",
        max_rows=100000,
    ).get("rows", [])

    # Merge GoReSym user functions and IDA symbols so named application logic
    # (e.g., main.isSandbox, main.mutateSelf) is never excluded just because
    # Ghidra/GoReSym/IDA gave it a non-FUN_ name.
    resolved_case = case_root
    if resolved_case is None:
        try:
            _sha = str(session_id).rsplit("-", 1)[-1] if "-" in str(session_id) else ""
            if _sha:
                resolved_case = case_dir(_sha)
        except Exception:
            resolved_case = None
    priority_addrs, priority_names = load_priority_symbols(resolved_case) if resolved_case else (set(), set())
    ida_name_map: dict[str, str] = {}
    for _ir in (ida_funcs or []):
        if not isinstance(_ir, dict):
            continue
        _ia = _addr_key(_ir.get("addr") if _ir.get("addr") is not None else _ir.get("address"))
        _in = str(_ir.get("name") or "").strip()
        if _ia and _in:
            ida_name_map[_ia] = _in

    row_by_addr: dict[str, dict] = {}
    for r in rows:
        a = _addr_key(r.get("address"))
        if not a:
            continue
        nm = str(r.get("name") or "")
        if (not nm or nm.startswith(("FUN_", "func_"))) and a in ida_name_map:
            r = dict(r)
            r["name"] = ida_name_map[a]
        row_by_addr[a] = r
    for _ir in (ida_funcs or []):
        if not isinstance(_ir, dict):
            continue
        _ia = _addr_key(_ir.get("addr") if _ir.get("addr") is not None else _ir.get("address"))
        _in = str(_ir.get("name") or "").strip()
        if _ia and _ia not in row_by_addr and _in and not is_boilerplate_function(_in):
            if _is_user_priority_symbol(_in, _ia, priority_addrs, priority_names):
                row_by_addr[_ia] = {
                    "address": _ir.get("addr") if _ir.get("addr") is not None else _ir.get("address"),
                    "name": _in,
                    "size": int(_ir.get("size") or 0),
                }
    if resolved_case and priority_addrs:
        _gs_rows = _load_goresym_user_rows(resolved_case)
        for _gr in _gs_rows:
            _ga = _addr_key(_gr.get("address"))
            _gn = str(_gr.get("name") or "").strip()
            if _ga and _gn and not is_boilerplate_function(_gn):
                if _ga in row_by_addr:
                    cur_n = str(row_by_addr[_ga].get("name") or "")
                    if not cur_n or cur_n.startswith(("FUN_", "func_")):
                        row_by_addr[_ga] = dict(row_by_addr[_ga])
                        row_by_addr[_ga]["name"] = _gn
                else:
                    row_by_addr[_ga] = _gr
    rows = [
        r for r in row_by_addr.values()
        if not is_boilerplate_function(str(r.get("name") or ""))
    ]

    metric_rows = client.ghidra_query(
        session_id,
        "SELECT func_addr, call_in_count, string_ref_count FROM function_metrics",
        max_rows=50000,
    ).get("rows", [])
    metric_map = {_addr_key(m["func_addr"]): m for m in metric_rows}

    # function_metrics.string_ref_count is unpopulated on some samples
    # (0 everywhere on small darkgate, verified 2026-08-09) — compute a
    # fallback from the populated string_refs table.
    sr_rows = client.ghidra_query(
        session_id,
        "SELECT func_addr, COUNT(*) AS c FROM string_refs GROUP BY func_addr",
        max_rows=100000,
    ).get("rows", [])
    sr_counts = {
        _addr_key(r["func_addr"]): int(r.get("c") or 0)
        for r in sr_rows if r.get("func_addr")
    }

    hv_rows = client.ghidra_query(
        session_id,
        f"SELECT src_func_addr, dst_func_name FROM callgraph_edges "
        f"WHERE {_high_value_import_sql()}",
        max_rows=100000,
    ).get("rows", [])
    hv_srcs: dict[str, set[str]] = {}
    for r in hv_rows:
        src = _addr_key(r.get("src_func_addr"))
        dst = str(r.get("dst_func_name") or "")
        if src and dst:
            hv_srcs.setdefault(src, set()).add(dst)

    # Deterministic signal extractors (anti-analysis + dynamic-import-resolve).
    # Anti-analysis signals add a score term (evasion logic = prime analysis
    # target); resolve sites get guaranteed pool slots (packed-sample core
    # logic). Both failure-safe.
    aa_scores: dict[str, int] = {}
    resolve_sites: list[dict] = []
    try:
        from anti_analysis_signals import extract_anti_analysis
        from dynamic_resolve_detect import extract_dynamic_resolve

        aa = extract_anti_analysis(client, session_id)
        if not aa.get("error"):
            aa_scores = {
                a: int(rec.get("score") or 0) for a, rec in (aa.get("functions") or {}).items()
            }
        dr = extract_dynamic_resolve(client, session_id)
        if not dr.get("error"):
            resolve_sites = dr.get("resolve_sites") or []
    except Exception:
        pass

    hv_slots = _env_int("REVAI_AGENTIC_RECOVERY_HV_SLOTS", "AGENTIC_RECOVERY_HV_SLOTS", 8)
    size_slots = _env_int("REVAI_AGENTIC_RECOVERY_SIZE_SLOTS", "AGENTIC_RECOVERY_SIZE_SLOTS", 5)
    min_size = _env_int("REVAI_AGENTIC_RECOVERY_MIN_SIZE", "AGENTIC_RECOVERY_MIN_SIZE", 200)
    resolve_slots = _env_int(
        "REVAI_AGENTIC_RECOVERY_RESOLVE_SLOTS", "AGENTIC_RECOVERY_RESOLVE_SLOTS", 3
    )
    oracle_slots = _env_int(
        "REVAI_AGENTIC_RECOVERY_ORACLE_SLOTS", "AGENTIC_RECOVERY_ORACLE_SLOTS", 3
    )

    # Emulation-oracle executed functions (deep_dive/03-oracle.json, when the
    # oracle ran): functions actually executed under Speakeasy emulation are
    # real code paths — guaranteed pool slots (behavioral).
    oracle_exec: set[str] = set()
    try:
        sha = str(session_id).rsplit("-", 1)[-1] if "-" in str(session_id) else ""
        context = require_execution_context(sha, stage="agentic_recover_v4")
        active_case = case_dir(sha, context["mode"])
        oracle_path = active_case / "deep_dive" / "03-oracle.json"
        if oracle_path.is_file():
            ora = load_attested_case_json(
                active_case, "deep_dive/03-oracle.json", sha, context)
            for f in (ora.get("executed_functions") or []):
                a = _addr_key(f.get("func_addr"))
                if a:
                    oracle_exec.add(a)
    except Exception:
        pass

    scored: list[tuple[int, dict]] = []
    for f in rows:
        m = metric_map.get(_addr_key(f["address"]), {})
        call_in = int(m.get("call_in_count") or 0)
        str_refs = max(
            int(m.get("string_ref_count") or 0),
            sr_counts.get(_addr_key(f["address"]), 0),
        )
        hv = len(hv_srcs.get(_addr_key(f["address"]), set()))
        aa = int(aa_scores.get(_addr_key(f["address"]), 0))
        fname = str(f.get("name") or "")
        a_key = _addr_key(f["address"])
        is_user_pri = _is_user_priority_symbol(fname, a_key, priority_addrs, priority_names)
        score = call_in * 2 + str_refs + hv * 3 + aa + (1000 if is_user_pri else 0)
        f["relevance_score"] = score
        f["call_in_count"] = call_in
        f["string_ref_count"] = str_refs
        f["high_value_imports"] = hv
        f["anti_analysis_signals"] = aa
        f["priority_symbol"] = is_user_pri
        scored.append((score, f))
    scored.sort(key=lambda pair: (-pair[0], -(int(pair[1].get("size") or 0))))

    selected: list[dict] = []
    seen: set[str] = set()

    def _take(pool: list[dict], n: int) -> None:
        added = 0
        for f in pool:
            if len(selected) >= max_funcs:
                return
            if added >= n:
                return
            a = _addr_key(f["address"])
            if a in seen:
                continue
            seen.add(a)
            selected.append(f)
            added += 1

    hv_pool = sorted(
        (f for f in rows if hv_srcs.get(_addr_key(f["address"]))),
        key=lambda f: (-int(f.get("relevance_score") or 0), -(int(f.get("size") or 0))),
    )
    size_pool = sorted(
        (f for f in rows if int(f.get("size") or 0) >= min_size),
        key=lambda f: -(int(f.get("size") or 0)),
    )
    resolve_addr_set = {r.get("func_addr") for r in resolve_sites}
    resolve_pool = sorted(
        (f for f in rows if _addr_key(f["address"]) in resolve_addr_set),
        key=lambda f: -(int(f.get("relevance_score") or 0)),
    )
    oracle_pool = sorted(
        (f for f in rows if _addr_key(f["address"]) in oracle_exec),
        key=lambda f: -(int(f.get("relevance_score") or 0)),
    )
    user_pool = sorted(
        (f for f in rows if f.get("priority_symbol")),
        key=lambda f: (-int(f.get("relevance_score") or 0), -(int(f.get("size") or 0))),
    )
    _take(user_pool, max_funcs)
    _take(hv_pool, hv_slots)
    _take(size_pool, size_slots)
    _take(resolve_pool, resolve_slots)
    _take(oracle_pool, oracle_slots)
    _take([f for _, f in scored], max_funcs)
    return selected


def load_metrics(client, session_id: str) -> dict[str, dict]:
    rows = client.ghidra_query(
        session_id,
        "SELECT func_addr, cyclomatic_complexity, call_in_count, call_out_count, "
        "instruction_count, block_count FROM function_metrics",
        max_rows=50000,
    ).get("rows", [])
    return {_addr_key(r["func_addr"]): r for r in rows}


def load_sig_context(client, session_id: str) -> dict[str, dict]:
    """Populate per-function imports/strings for SignatureDB matching (fail-open)."""
    ctx_map: dict[str, dict] = {}
    try:
        edge_rows = client.ghidra_query(
            session_id,
            "SELECT src_func_addr, dst_func_name FROM callgraph_edges "
            "WHERE dst_func_name IS NOT NULL AND dst_func_name != ''",
            max_rows=100000,
        ).get("rows", [])
        for r in edge_rows:
            src = _addr_key(r.get("src_func_addr"))
            dst = str(r.get("dst_func_name") or "").strip()
            if src and dst and not dst.startswith(("FUN_", "func_")):
                ctx_map.setdefault(src, {"imports": [], "strings": [], "constants": []})["imports"].append(dst)
    except Exception:
        pass
    try:
        sr_rows = client.ghidra_query(
            session_id,
            "SELECT sr.func_addr, s.content FROM string_refs sr "
            "JOIN strings s ON s.addr = sr.str_addr",
            max_rows=50000,
        ).get("rows", [])
        for r in sr_rows:
            src = _addr_key(r.get("func_addr"))
            content = str(r.get("content") or "").strip()
            if src and content:
                ctx_map.setdefault(src, {"imports": [], "strings": [], "constants": []})["strings"].append(content[:120])
    except Exception:
        pass
    return ctx_map


def load_call_edges(client, session_id: str) -> list[dict]:
    return client.ghidra_query(
        session_id,
        "SELECT src_func_addr, dst_func_addr FROM call_edges",
        max_rows=200000,
    ).get("rows", [])


_BOILERPLATE_FUNC_PREFIXES = (
    "__security_init_cookie", "__security_check_cookie", "crt_", "_crt",
    "_rtc_", "__tmain", "__scrt_", "_atexit", "atexit_", "guard_",
    "curl_", "llist_", "mbedtls_", "openssl_", "ssl_", "evp_", "crypto_",
    "zlib_", "inflate", "deflate", "adler32", "crc32_",
    # Go / runtime stdlib boilerplate (keep main.* user functions untouched)
    "runtime.", "runtime/", "internal/", "syscall.", "syscall/", "sync.", "sync/",
    "reflect.", "unicode.", "unicode/", "fmt.", "strconv.", "crypto/", "net.", "net/",
    "type:.eq.", "type:.hash.", "type:.", "go.", "math.", "math/", "sort.",
    "io.", "io/", "os.", "os/", "time.", "bytes.", "strings.", "errors.", "encoding/",
    "path.", "path/", "bufio.", "context.", "flag.", "log.", "regexp.", "compress/",
    "archive/", "database/", "html/", "text/", "hash/", "embed.", "debug/", "plugin.",
)


def _skip_stdlib_enabled() -> bool:
    return os.environ.get("REVAI_RECOVERY_SKIP_STDLIB", "1").strip().lower() not in (
        "0", "false", "no", "off"
    )


def is_boilerplate_function(name: str) -> bool:
    """Return True for CRT startup / statically linked library / Go stdlib
    boilerplate that should not consume LLM function-recovery budget."""
    low = str(name or "").strip().lower()
    if not low:
        return False
    if low.startswith("main."):
        return False
    if not _skip_stdlib_enabled():
        return False
    return low.startswith(_BOILERPLATE_FUNC_PREFIXES)


def _is_user_priority_symbol(
    name: str,
    addr_key: str,
    priority_addrs: set[str],
    priority_names: set[str],
) -> bool:
    low = str(name or "").strip().lower()
    if low.startswith("main."):
        return True
    if addr_key and addr_key in priority_addrs:
        return True
    if low and low in priority_names:
        return True
    return False


def _load_goresym_user_rows(case_root: Path | None) -> list[dict]:
    if case_root is None:
        return []
    out: list[dict] = []
    for rel in ("deep_dive/01-tools-raw.json", "quick_scan/00-tools-raw.json"):
        p = case_root / rel
        if not p.is_file():
            continue
        try:
            doc = json.loads(p.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        gs = doc.get("goresym") if isinstance(doc, dict) else None
        if not isinstance(gs, dict):
            continue
        for fn in (gs.get("user_functions") or []):
            if not isinstance(fn, dict):
                continue
            name = str(fn.get("FullName") or fn.get("name") or fn.get("Name") or "").strip()
            raw_addr = fn.get("Start") if fn.get("Start") is not None else fn.get("addr")
            if raw_addr is None:
                raw_addr = fn.get("address")
            if not name or raw_addr is None:
                continue
            if is_boilerplate_function(name):
                continue
            out.append({
                "address": raw_addr,
                "name": name,
                "size": int(fn.get("End") - fn.get("Start")) if isinstance(fn.get("End"), int) and isinstance(fn.get("Start"), int) and fn["End"] >= fn["Start"] else int(fn.get("size") or 0),
            })
        if out:
            break
    return out


def load_priority_symbols(case_root: Path | None) -> tuple[set[str], set[str]]:
    """Load GoReSym user functions and domain:*-referenced addresses."""
    addrs: set[str] = set()
    names: set[str] = set()
    if case_root is None:
        return addrs, names
    for row in _load_goresym_user_rows(case_root):
        a = _addr_key(row.get("address"))
        n = str(row.get("name") or "").strip().lower()
        if a:
            addrs.add(a)
        if n:
            names.add(n)
    dd_path = case_root / "deep_dive" / "agentic_deep_dive.json"
    if dd_path.is_file():
        try:
            dd = json.loads(dd_path.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            dd = {}
        for h in (dd.get("history") or []):
            if not isinstance(h, dict) or not str(h.get("tool") or "").startswith("domain:"):
                continue
            blob = json.dumps(h.get("result") or {}, default=str)
            for m in re.findall(r"0x[0-9a-fA-F]{4,}", blob):
                try:
                    addrs.add(str(int(m, 16)))
                except ValueError:
                    continue
    return addrs, names


def benign_recovery_cap(case_root: Path | None, max_funcs: int) -> tuple[int, str | None]:
    """Tightly cap function_recovery on high-confidence benign controls."""
    cap = max(1, _env_int("REVAI_BENIGN_RECOVERY_CAP", "BENIGN_RECOVERY_CAP", DEFAULT_BENIGN_RECOVERY_CAP))
    if case_root is None or max_funcs <= cap:
        return max_funcs, None
    _benign_family_markers = (
        "gnu coreutils", "gnu/coreutils", "coreutils utility",
        "ls-like filesystem listing", "windows inbox", "microsoft signed",
        "clean control", "benign gnu",
    )
    verdict_label = ""
    family_guess = ""
    malicious_domains = 0
    for rel in ("deep_dive/agentic_deep_dive.json", "verdict.json"):
        p = case_root / rel
        if not p.is_file():
            continue
        try:
            d = json.loads(p.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        if not isinstance(d, dict):
            continue
        if not verdict_label:
            verdict_label = str(d.get("verdict") or "").strip().lower()
        if not family_guess:
            family_guess = str(d.get("family_guess") or "").strip().lower()
        if rel.endswith("agentic_deep_dive.json"):
            for h in (d.get("history") or []):
                if not isinstance(h, dict) or not str(h.get("tool") or "").startswith("domain:"):
                    continue
                res = h.get("result") if isinstance(h.get("result"), dict) else {}
                ans = str(res.get("answer") or "").lower()
                if "malicious" in ans and "not malicious" not in ans and "no malicious" not in ans:
                    malicious_domains += 1
    art_not_app = False
    for ag_rel in ("artifact_gen/artifact-gen.json", "artifact_gen/artifact_gen.json", "artifact_gen.json"):
        ag_path = case_root / ag_rel
        if ag_path.is_file():
            try:
                ag = json.loads(ag_path.read_text(encoding="utf-8", errors="replace"))
                if isinstance(ag, dict) and (
                    ag.get("not_applicable") is True
                    or str(ag.get("status") or "").strip().lower() == "not_applicable"
                ):
                    art_not_app = True
                    break
            except Exception:
                pass
    is_benign = verdict_label in ("benign", "clean", "legitimate", "likely_legitimate")
    family_benign = any(m in family_guess for m in _benign_family_markers)
    if malicious_domains == 0 and verdict_label != "malicious" and (is_benign or art_not_app or family_benign):
        tag = verdict_label or ("not_applicable" if art_not_app else "benign_family")
        return min(max_funcs, cap), f"benign_control_cap:{tag}:{cap}"
    return max_funcs, None


def resolve_deobfuscation_report(deob: Any, timeout: int = 120) -> dict:
    """Run CFF deflatten, falling back to angr CFGFast when jpype/pyghidra is missing."""
    deob_status = deob.deobfuscation_status()
    if deob_status.get("available"):
        deob_report = deob.run_cff_deflatten(timeout=timeout)
    elif getattr(deob, "cff_candidates", None):
        angr_res = deob.run_z3_or_angr("cff_dispatcher", timeout=timeout)
        ok = isinstance(angr_res, dict) and not angr_res.get("error")
        deob_report = {
            "skipped": not ok,
            "fallback": "angr_cfgfast",
            "reason": deob_status.get("reason"),
            "angr_fallback": angr_res,
            "note": (
                "jpype/pyghidra unavailable; fell back to angr CFGFast "
                "dispatcher analysis on detected CFF candidates"
            ),
        }
    else:
        deob_report = {
            "skipped": True,
            "unavailable": "missing_dependency",
            "reason": deob_status.get("reason"),
            "note": ("deobfuscation did not run, so no function in this "
                     "case received flattened control flow; obfuscation "
                     "flags below are heuristic only"),
        }
    deob_report["status"] = deob_status
    if not deob_report.get("cff_candidates") and getattr(deob, "cff_candidates", None):
        deob_report["cff_detector_candidates"] = list(deob.cff_candidates)
    return deob_report


def resolve_unpacked_recovery_target(case_root: Path) -> str | None:
    """Return an unpacked PE path from deep_dive payload_feedback/payload_sql or
    winre_runtime_leads.json when the sample wrapper had few/no functions."""
    tr_path = case_root / "deep_dive" / "01-tools-raw.json"
    if tr_path.is_file():
        try:
            tr = json.loads(tr_path.read_text(encoding="utf-8", errors="replace"))
            for key in ("payload_sql", "payload_feedback"):
                blk = tr.get(key) if isinstance(tr, dict) else None
                if isinstance(blk, dict):
                    cand = str(blk.get("payload_path") or blk.get("unpacked_path") or "").strip()
                    if cand and Path(cand).is_file():
                        return cand
        except Exception:
            pass
    wrl_path = case_root / "winre_runtime_leads.json"
    if wrl_path.is_file():
        try:
            wrl = json.loads(wrl_path.read_text(encoding="utf-8", errors="replace"))
            _candidates = (
                wrl.get("unpacked_pe_dumps") or wrl.get("staged_dumps") or []
            )
            for item in _candidates:
                if not isinstance(item, dict):
                    continue
                if item.get("is_shellcode") or str(item.get("dump_kind") or "") in {
                        "shellcode", "memory_minidump"}:
                    continue
                cand = str(item.get("path") or "").strip()
                low_cand = cand.lower()
                if low_cand.endswith((".shc", ".dmp")):
                    continue
                if cand and Path(cand).is_file() and "frida-agent" not in low_cand:
                    try:
                        head = Path(cand).read_bytes()[:4096]
                        if head[:2] == b"MZ":
                            return cand
                    except OSError:
                        pass
        except Exception:
            pass
    return None


def prepare_unpacked_recovery_session(sha: str, payload_path: str) -> dict | None:
    """Index an unpacked PE payload into a persistent Ghidra project + session.

    `resolve_unpacked_recovery_target` only swapped `sample_path` (for the
    deobfuscator) while every SQL query still ran against the wrapper's project
    (<=5 stub functions), so packed samples always produced
    `function_recovery=0`. The payload is now imported into its own Ghidra
    project and a session JSON is registered so GhidraSqlClient can query it
    exactly like a normal intake project.
    """
    try:
        from intake_v2 import (
            GPR_ROOT as _GPR_ROOT,
            SESSIONS_DIR as _SESSIONS_DIR,
            index_unpacked_dump_with_ghidra,
        )

        res = index_unpacked_dump_with_ghidra(sha, Path(payload_path))
        if not isinstance(res, dict) or not res.get("ok"):
            return None
        session_id = str(res.get("session_id") or "")
        dump_sha = str(res.get("sha256") or "")
        if not session_id or not dump_sha:
            return None
        # index_unpacked_dump_with_ghidra runs analyzeHeadless with
        # GPR_ROOT as the project location and session_id as the project
        # name, so the .gpr lives directly under GPR_ROOT.
        gpr = Path(_GPR_ROOT) / f"{session_id}.gpr"
        if not gpr.is_file():
            return None
        # GhidraSqlClient._resolve_session(session_id) reads
        # sessions/<last dash segment>.json, which is dump_sha[:12] here.
        sid_tail = session_id.rsplit("-", 1)[-1]
        session_doc = {
            "session_id": session_id,
            "sha256": sha,
            "sample_path": str(payload_path),
            "gpr_path": str(gpr),
            "gpr_dir": str(Path(_GPR_ROOT)),
            "program_name": Path(payload_path).name,
            "payload_session": True,
        }
        out_path = Path(_SESSIONS_DIR) / f"{sid_tail}.json"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(session_doc, indent=2), encoding="utf-8")
        return {
            "session_id": session_id,
            "gpr_path": str(gpr),
            "session_path": str(out_path),
            "dump_sha256": dump_sha,
        }
    except Exception as exc:  # noqa: BLE001 - fail-open like the rest of the stage
        print(
            f"[agentic_recover_v4] unpacked payload session setup failed: "
            f"{type(exc).__name__}: {exc}",
            file=sys.stderr,
            flush=True,
        )
        return None


def triage_functions(
    funcs: list[dict],
    metrics: dict[str, dict],
    sig_db: SignatureDB,
    sig_context: dict[str, dict] | None = None,
) -> tuple[list[dict], dict[str, dict], dict[str, dict]]:
    """Classify functions, match signatures, return (to_analyze, signatures, contexts).

    to_analyze: functions that still need LLM analysis.
    signatures: addr -> signature match result.
    contexts: addr -> gathered context for analysis.
    """
    to_analyze: list[dict] = []
    signatures: dict[str, dict] = {}
    contexts: dict[str, dict] = {}
    sig_context = sig_context or {}

    for f in funcs:
        addr = _addr_key(f["address"])
        m = metrics.get(addr, {})
        sc = sig_context.get(addr) or {}
        ctx = {
            "size": int(f.get("size") or 0),
            "cyclomatic_complexity": int(m.get("cyclomatic_complexity") or 0),
            "call_in_count": int(m.get("call_in_count") or 0),
            "call_out_count": int(m.get("call_out_count") or 0),
            "strings": list(sc.get("strings") or []),
            "imports": list(sc.get("imports") or []),
            "constants": list(sc.get("constants") or []),
        }
        contexts[addr] = ctx

        # Skip known CRT / static-library boilerplate before spending LLM calls.
        fname = str(f.get("name") or "")
        if is_boilerplate_function(fname):
            signatures[addr] = {
                "name": fname,
                "score": 0.9,
                "matched_rules": ["boilerplate_filter"],
                "notes": "skipped CRT/static-library/stdlib boilerplate (symbol preserved)",
                "source": "symbol_table",
                "skipped_reason": "stdlib_skipped",
            }
            continue

        # Direct name lookup (e.g. already-imported APIs)
        sig = sig_db.match_by_name(fname)
        if not sig:
            sig = sig_db.match(f, ctx)
        if sig:
            signatures[addr] = sig
        else:
            to_analyze.append(f)
    return to_analyze, signatures, contexts


def build_base_resolved(funcs: list[dict], signatures: dict[str, dict]) -> dict[str, dict]:
    """Seed resolved map with signature matches and existing non-FUN names."""
    resolved: dict[str, dict] = {}
    for f in funcs:
        addr = _addr_key(f["address"])
        name = f.get("name", "")
        sig = signatures.get(addr)
        if sig:
            is_stdlib = sig.get("skipped_reason") == "stdlib_skipped"
            resolved[addr] = {
                "function_name": sig["name"],
                "confidence": sig["score"],
                "parameters": [],
                "return_type": "void",
                "notes": f"signature match: {sig['matched_rules']}; {sig['notes']}",
                "source": "symbol_table" if is_stdlib else "signature_db",
                **({"skipped_reason": "stdlib_skipped"} if is_stdlib else {}),
            }
        elif name and not name.startswith("FUN_") and name != "entry":
            resolved[addr] = {
                "function_name": name,
                "confidence": 0.95,
                "parameters": [],
                "return_type": "void",
                "notes": "existing symbol from Ghidra analysis",
                "source": "existing_symbol",
            }
    return resolved


def analyze_function(func: dict, context: dict, resolved: dict[str, dict],
                     system_template: str, user_template: str,
                     model: str, cb: ContextBuilder,
                     prebuilt_ctx: dict | None = None) -> dict:
    """Send one function to the LLM and parse the JSON result.

    `prebuilt_ctx` is the Ghidra context fetched by the caller's deterministic
    phase. When omitted the context is built here (single-function path).
    """
    addr = _addr_key(func["address"])
    if prebuilt_ctx is not None and "__error__" not in prebuilt_ctx:
        ctx = prebuilt_ctx
    else:
        ctx = cb.build(func, resolved,
                       obfuscation_flags=context.get("obfuscation", {}))

    # Render user prompt; cap total size to ~16k tokens budget by truncating pseudocode
    user = render_user_prompt(user_template, {
        "target_address": ctx["target_address"],
        "target_name": ctx["target_name"],
        "target_size": ctx["target_size"],
        "obfuscation_flags": _render_value(ctx["obfuscation"]),
        "normalized_pseudocode": ctx["normalized_pseudocode"],
        "string_refs": _render_value(ctx["string_refs"]),
        "data_xrefs": _render_value(ctx["data_xrefs"]),
        "callees": _render_value(ctx["callees"]),
        "callers": _render_value(ctx["callers"]),
        "neighbors": _render_value(ctx["neighbors"]),
    })

    prompt = f"{system_template}\n\n{user}"
    result = {
        "function_address": addr,
        "function_name": f"unknown_{addr}",
        "confidence": 0.0,
        "parameters": [],
        "return_type": "void",
        "notes": "LLM call failed or produced invalid JSON",
        "behavior_tags": ["unknown"],
        "source": "llm_judge",
        "prompt_length": len(prompt),
    }

    try:
        resp = llm_judge(prompt, model=model)
        meta = llm_call_metadata(resp)
        result["llm_audit"] = meta
        content = resp["choices"][0]["message"]["content"]
        parsed = json.loads(content)
        for key in ("function_name", "confidence", "parameters", "return_type", "notes", "behavior_tags"):
            if key in parsed:
                result[key] = parsed[key]
        result["confidence"] = max(0.0, min(1.0, float(result.get("confidence") or 0)))
    except Exception as e:
        result["error"] = f"{type(e).__name__}: {e}"

    # Attach normalized pseudocode for synthesis
    result["normalized_pseudocode"] = ctx["normalized_pseudocode"]
    result["raw_pseudocode"] = ctx["raw_pseudocode"]
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("sha256")
    ap.add_argument("--max-funcs", type=int, default=DEFAULT_MAX_FUNCS)
    ap.add_argument("--tier-cap", type=int, default=DEFAULT_FUNC_CAP_PER_TIER)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--no-writeback", action="store_true")
    ap.add_argument("--workers", type=int, default=DEFAULT_WORKERS)
    args = ap.parse_args()

    if not recovery_enabled():
        print("[agentic_recover_v4] REVAI_ENABLE_AGENTIC_RECOVERY is not set; skipping.", file=sys.stderr)
        return

    ensure_pipeline_runtime_env()

    sha = args.sha256
    session = load_session(sha)
    session_id = session["session_id"]
    sample_path = session["sample_path"]

    ev_dir = case_dir(sha) / "agentic_recovery"
    ev_dir.mkdir(parents=True, exist_ok=True)

    model = get_llm_model()
    system_template, user_template = load_prompt_templates()

    # Honest not-applicable contract: formats without a Ghidra project
    # (doc/script/raw) have no functions to recover — write an explicit
    # not_applicable result and exit 0, never a crash rc.
    if not session.get("gpr_path") or session.get("skip_ghidra"):
        recovery = {
            "sha256": sha,
            "sample_path": sample_path,
            "ok": True,
            "not_applicable": True,
            "reason": "no ghidra project (doc/script/raw format) — nothing to recover",
            "triage": {"total_functions": 0, "analyzed_in_pipeline": 0,
                       "signature_matches": 0, "llm_candidates": 0},
            "function_results": {},
            "model": model,
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }
        recovery = stamp_case_artifact(recovery, sha, "function_recovery.json")
        recovery_path = case_dir(sha) / "function_recovery.json"
        recovery_path.write_text(json.dumps(recovery, indent=2, default=str))
        (ev_dir / "06-function_recovery.json").write_text(json.dumps(recovery, indent=2, default=str))
        audit_write(sha, {
            "source": "agentic_recover_v4",
            "phase": "complete",
            "function_recovery_path": str(recovery_path),
            "not_applicable": True,
            "llm_calls": 0,
        })
        print(f"[agentic_recover_v4] not_applicable (no ghidra project) -> {recovery_path}")
        return

    client = get_ghidra_sql_client()
    ida_session_id = session.get("ida_session_id")
    ida_client = None
    ida_funcs: list[dict] = []
    if ida_session_id:
        try:
            from ida_sql_client import get_ida_sql_client
            ida_client = get_ida_sql_client()
            _ir = ida_client.query(ida_session_id, "SELECT addr, name, size FROM funcs LIMIT 50000")
            if isinstance(_ir, dict):
                ida_funcs = list(_ir.get("rows") or [])
        except Exception:
            ida_client = None
            ida_funcs = []
    eff_max_funcs, cap_reason = benign_recovery_cap(case_dir(sha), args.max_funcs)
    if cap_reason:
        print(f"[agentic_recover_v4] {cap_reason} -> max_funcs={eff_max_funcs}", file=sys.stderr, flush=True)
    try:
        audit_write(sha, {"source": "agentic_recover_v4", "phase": "start", "model": model,
                          **({"benign_cap_reason": cap_reason} if cap_reason else {})})

        # ---- Triage ----
        try:
            all_funcs = enumerate_functions(
                client, session_id, eff_max_funcs,
                case_root=case_dir(sha), ida_funcs=ida_funcs,
            )
            total_funcs = int(client.ghidra_query(
                session_id, "SELECT count(*) as c FROM funcs", max_rows=1
            )["rows"][0]["c"])
        except (FileNotFoundError, RuntimeError):
            all_funcs = []
            total_funcs = 0
        # If the wrapper yielded <=5 functions (e.g. UPX stub even when
        # upx_probe reported is_packed=false), check for an unpacked PE payload.
        _unpacked_target = resolve_unpacked_recovery_target(case_dir(sha)) if total_funcs <= 5 else None
        if total_funcs == 0 and not _unpacked_target:
            # gpr_path exists but Ghidra never created a program (raw/script
            # formats whose import silently failed) — honest not-applicable.
            recovery = {
                "sha256": sha,
                "sample_path": sample_path,
                "ok": True,
                "not_applicable": True,
                "reason": "no ghidra program (import failed for this format) — nothing to recover",
                "triage": {"total_functions": 0, "analyzed_in_pipeline": 0,
                           "signature_matches": 0, "llm_candidates": 0},
                "function_results": {},
                "model": model,
                "generated_at": datetime.now(timezone.utc).isoformat(),
            }
            recovery = stamp_case_artifact(recovery, sha, "function_recovery.json")
            recovery_path = case_dir(sha) / "function_recovery.json"
            recovery_path.write_text(json.dumps(recovery, indent=2, default=str))
            (ev_dir / "06-function_recovery.json").write_text(
                json.dumps(recovery, indent=2, default=str))
            audit_write(sha, {
                "source": "agentic_recover_v4",
                "phase": "complete",
                "function_recovery_path": str(recovery_path),
                "not_applicable": True,
                "llm_calls": 0,
            })
            print(f"[agentic_recover_v4] not_applicable (no ghidra program) -> {recovery_path}")
            return
        if _unpacked_target:
            print(f"[agentic_recover_v4] wrapper has {total_funcs} functions; unpacked payload target detected: {_unpacked_target}", file=sys.stderr, flush=True)
            sample_path = _unpacked_target
            audit_write(sha, {
                "source": "agentic_recover_v4",
                "phase": "unpacked_target_detected",
                "unpacked_payload_path": _unpacked_target,
                "wrapper_total_funcs": total_funcs,
            })
            _psess = prepare_unpacked_recovery_session(sha, _unpacked_target)
            if _psess:
                session_id = _psess["session_id"]
                try:
                    all_funcs = enumerate_functions(
                        client, session_id, eff_max_funcs,
                        case_root=case_dir(sha), ida_funcs=ida_funcs,
                    )
                    total_funcs = int(client.ghidra_query(
                        session_id, "SELECT count(*) as c FROM funcs", max_rows=1
                    )["rows"][0]["c"])
                    audit_write(sha, {
                        "source": "agentic_recover_v4",
                        "phase": "unpacked_payload_session",
                        "payload_session_id": session_id,
                        "payload_gpr_path": _psess.get("gpr_path"),
                        "total_functions": total_funcs,
                    })
                    print(f"[agentic_recover_v4] unpacked payload session {session_id}: {total_funcs} functions", file=sys.stderr, flush=True)
                except Exception as exc:  # noqa: BLE001 - fail-open
                    audit_write(sha, {
                        "source": "agentic_recover_v4",
                        "phase": "unpacked_payload_session_error",
                        "payload_session_id": session_id,
                        "error": f"{type(exc).__name__}: {exc}",
                    })
                    print(f"[agentic_recover_v4] unpacked payload query failed: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        if total_funcs > args.max_funcs:
            audit_write(sha, {
                "source": "agentic_recover_v4",
                "phase": "triage",
                "note": f"function cap hit: {len(all_funcs)}/{total_funcs}",
            })

        metrics = load_metrics(client, session_id)
        sig_context = load_sig_context(client, session_id)
        sig_db = SignatureDB(threshold=_env_float("REVAI_AGENTIC_RECOVERY_SIG_THRESHOLD", "AGENTIC_RECOVERY_SIG_THRESHOLD", 0.80))
        to_analyze, signatures, contexts = triage_functions(
            all_funcs, metrics, sig_db, sig_context=sig_context
        )

        triage_report = {
            "total_functions": total_funcs,
            "analyzed_in_pipeline": len(all_funcs),
            "signature_matches": len(signatures),
            "llm_candidates": len(to_analyze),
        }
        (ev_dir / "00-triage.json").write_text(json.dumps(triage_report, indent=2))

        # ---- Deobfuscation flags ----
        deob = DeobfuscatorPass(sample_path)
        normalizer = Normalizer()
        cb = ContextBuilder(
            client, session_id, normalizer=normalizer,
            ida_client=ida_client, ida_session_id=ida_session_id,
        )
        for f in all_funcs:
            addr = _addr_key(f["address"])
            pseudo = None
            try:
                rows = client.ghidra_query(
                    session_id,
                    f"SELECT text FROM pseudocode WHERE func_addr = '{addr}' LIMIT 1",
                    max_rows=1,
                ).get("rows", [])
                if rows:
                    pseudo = rows[0].get("text")
            except Exception:
                pass
            if (not pseudo or len(str(pseudo).strip()) < 40) and ida_client and ida_session_id:
                pseudo = cb._ida_pseudocode(addr) or pseudo
            contexts[addr]["obfuscation"] = deob.analyze(f, pseudo)
            contexts[addr]["context_builder"] = cb

        # Probe availability first; when jpype/pyghidra is missing and CFF
        # candidates exist, fall back cleanly to angr CFGFast.
        deob_report = resolve_deobfuscation_report(deob, timeout=120)
        if deob_report.get("unavailable"):
            print(f"[agentic_recover_v4] deobfuscation leg unavailable: "
                  f"{(deob_report.get('status') or {}).get('reason')} -- recorded, not silent",
                  file=sys.stderr, flush=True)
        elif deob_report.get("fallback") == "angr_cfgfast":
            print("[agentic_recover_v4] deobfuscation leg fell back to angr CFGFast",
                  file=sys.stderr, flush=True)
        (ev_dir / "01-deobfuscation.json").write_text(json.dumps(deob_report, indent=2, default=str))

        # ---- Bottom-up call-graph-ordered LLM analysis ----
        call_edges = load_call_edges(client, session_id)
        cg = CallGraph(all_funcs, call_edges)
        tiers = cg.bottom_up_tiers()
        resolved = build_base_resolved(all_funcs, signatures)
        results: list[dict] = []
        total_llm_calls = 0
        total_prompt_tokens_estimate = 0
        # Coverage accounting: `llm_candidates` is how many functions the triage
        # selected, which is NOT how many were analysed. With the per-tier cap
        # (default 20) over N tiers the reachable ceiling is 20*N, so on
        # winservices 200 candidates produced 110 results and on win32k_dll 87.
        # Nothing failed -- most were never attempted, and the artifact said
        # nothing about it. Recorded per tier and summarised below.
        capped_by_tier: list[dict] = []

        for tier_idx, tier_addrs in enumerate(tiers):
            tier_funcs_all = [f for f in all_funcs
                              if _addr_key(f["address"]) in tier_addrs]
            tier_funcs = tier_funcs_all[: args.tier_cap]
            if len(tier_funcs_all) > len(tier_funcs):
                # The per-tier cap, not a failure. Recorded so the summary can
                # say how many candidates were never attempted instead of
                # leaving a reader to guess whether the shortfall was errors.
                capped_by_tier.append({
                    "tier": tier_idx,
                    "available": len(tier_funcs_all),
                    "attempted": len(tier_funcs),
                    "skipped_by_cap": len(tier_funcs_all) - len(tier_funcs),
                })
            lock = threading.Lock()
            completed_in_tier = 0

            # Phase 1 (deterministic, single-threaded): pull every function's
            # Ghidra context before any LLM call. ghidrasql is single-tenant
            # per .gpr and serializes queries, so fanning this out across the
            # worker pool just made 8 threads fight over one GPR lock -- 108
            # LockException aborts on winservices (2026-09-28), every worker
            # parked until the 900 s query timeout, and the stage produced no
            # context at all. Only the LLM call below benefits from threads.
            pending = [f for f in tier_funcs
                       if _addr_key(f["address"]) not in signatures]
            prebuilt: dict[str, dict] = {}
            if pending:
                t_ctx = time.time()
                print(f"[agentic_recover_v4] tier {tier_idx}: building Ghidra "
                      f"context for {len(pending)} function(s)", file=sys.stderr)
                ctx_errors = 0
                for i, f in enumerate(pending, 1):
                    addr = _addr_key(f["address"])
                    t_one = time.time()
                    try:
                        prebuilt[addr] = cb.build(
                            f, resolved,
                            obfuscation_flags=contexts[addr].get("obfuscation", {}))
                    except Exception as exc:  # fail-open: keep the function
                        ctx_errors += 1
                        prebuilt[addr] = {"__error__": f"{type(exc).__name__}: {exc}"}
                    # Progress every function: this phase is sequential and a
                    # silent 6+ minute stretch reads as a hung stage (2026-09-28).
                    print(f"[agentic_recover_v4] tier {tier_idx}: context "
                          f"{i}/{len(pending)} addr={addr} "
                          f"{time.time() - t_one:.1f}s", file=sys.stderr)
                print(f"[agentic_recover_v4] tier {tier_idx}: context built in "
                      f"{time.time() - t_ctx:.1f}s"
                      + (f" ({ctx_errors} failed, fail-open)" if ctx_errors
                         else ""), file=sys.stderr)

            # Phase 2 (LLM only, parallel).
            def _analyze_one(f: dict) -> dict:
                addr = _addr_key(f["address"])
                if addr in signatures:
                    rec = resolved[addr].copy()
                    rec["function_address"] = addr
                    return rec
                ctx = contexts[addr]
                rec = analyze_function(f, ctx, resolved, system_template,
                                       user_template, model, cb,
                                       prebuilt_ctx=prebuilt.get(addr))
                with lock:
                    nonlocal completed_in_tier
                    completed_in_tier += 1
                    resolved[addr] = rec
                    audit_write(sha, {
                        "source": "agentic_recover_v4",
                        "phase": "llm_analysis",
                        "function_address": addr,
                        "function_name": rec.get("function_name"),
                        "confidence": rec.get("confidence"),
                        "llm_audit": rec.get("llm_audit"),
                    })
                    if completed_in_tier % 10 == 0 or completed_in_tier == len(tier_funcs):
                        print(f"[agentic_recover_v4] tier {tier_idx}: {completed_in_tier}/{len(tier_funcs)} done", file=sys.stderr)
                return rec

            if len(tier_funcs) <= 1 or args.workers <= 1:
                for f in tier_funcs:
                    results.append(_analyze_one(f))
            else:
                with ThreadPoolExecutor(max_workers=args.workers) as pool:
                    future_to_addr = {pool.submit(_analyze_one, f): _addr_key(f["address"]) for f in tier_funcs}
                    for fut in as_completed(future_to_addr):
                        results.append(fut.result())

            total_llm_calls = sum(1 for r in results if r.get("source") == "llm_judge")
            total_prompt_tokens_estimate = sum(r.get("prompt_length", 0) // 4 for r in results if r.get("source") == "llm_judge")
            (ev_dir / f"02-tier-{tier_idx:03d}.json").write_text(
                json.dumps([r for r in results if _addr_key(r["function_address"]) in tier_addrs],
                           indent=2, default=str))

        (ev_dir / "03-function_results.json").write_text(json.dumps(results, indent=2, default=str))

        # ---- Semantic synthesis ----
        synth = Synthesizer(min_confidence=DEFAULT_CONFIDENCE_THRESHOLD)
        synthesis = synth.synthesize(results)
        (ev_dir / "04-synthesis.json").write_text(json.dumps(synthesis, indent=2, default=str))

        # ---- Write-back to Ghidra ----
        writeback_summary = {"skipped": True, "reason": "--no-writeback"}
        if not args.no_writeback:
            writer = GhidraWriteback(client, session_id, sha)
            writeback_summary = writer.apply(results, dry_run=args.dry_run)
            (ev_dir / "05-writeback.json").write_text(json.dumps(writeback_summary, indent=2, default=str))

        # ---- Export function_recovery.json ----
        attempted = sum(1 for r in results if r.get("source") == "llm_judge")
        candidates = int((triage_report or {}).get("llm_candidates") or 0)
        coverage = {
            "llm_candidates": candidates,
            "results": len(results),
            "llm_attempted": attempted,
            "tier_count": len(tiers),
            "tier_cap": args.tier_cap,
            "max_funcs": args.max_funcs,
            "reachable_ceiling": len(tiers) * args.tier_cap,
            "skipped_by_cap": sum(c["skipped_by_cap"] for c in capped_by_tier),
            "capped_tiers": capped_by_tier,
            "note": ("results < llm_candidates means candidates were NOT "
                     "attempted, not that they failed: the per-tier cap bounds "
                     "the run. Raise REVAI_AGENTIC_RECOVERY_TIER_CAP (more "
                     "functions per tier) or REVAI_AGENTIC_RECOVERY_MAX_FUNCS "
                     "(more candidates overall) to cover more."),
        }
        if candidates and attempted < candidates:
            print(f"[agentic_recover_v4] coverage: {attempted}/{candidates} "
                  f"candidates attempted "
                  f"(tier_cap={args.tier_cap} x {len(tiers)} tiers = "
                  f"{coverage['reachable_ceiling']} ceiling; "
                  f"{coverage['skipped_by_cap']} skipped by the cap)",
                  file=sys.stderr, flush=True)

        recovery = {
            "sha256": sha,
            "sample_path": sample_path,
            "model": model,
            "generated_at": time.time(),
            "triage": triage_report,
            "coverage": coverage,
            "deobfuscation": deob_report,
            "tier_count": len(tiers),
            "llm_calls": total_llm_calls,
            "estimated_prompt_tokens": total_prompt_tokens_estimate,
            "function_results": results,
            "synthesis": synthesis,
            "writeback": writeback_summary,
        }
        recovery = stamp_case_artifact(recovery, sha, "function_recovery.json")
        recovery_path = case_dir(sha) / "function_recovery.json"
        recovery_path.write_text(json.dumps(recovery, indent=2, default=str))
        (ev_dir / "06-function_recovery.json").write_text(json.dumps(recovery, indent=2, default=str))

        audit_write(sha, {
            "source": "agentic_recover_v4",
            "phase": "complete",
            "function_recovery_path": str(recovery_path),
            "llm_calls": total_llm_calls,
            "signature_matches": len(signatures),
        })

        print(f"[agentic_recover_v4] -> {recovery_path}")
        print(json.dumps(triage_report, indent=2))
    finally:
        if ida_client is not None:
            try:
                ida_client.close(ida_session_id)
            except Exception:
                pass
        client.close()


if __name__ == "__main__":
    main()
