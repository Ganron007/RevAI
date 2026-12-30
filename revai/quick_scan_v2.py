#!/usr/bin/env python3
"""
quick_scan_v2.py â€” Phase 2 LLM-as-judge triage (plan v2.0, uses v2_lib).

Prereq: intake_v2_full.py

Usage:
  python3 /opt/scripts/quick_scan_v2.py <sha256> [--skip-malcat]
  # --pro: prefer Pro for quick verdict (default judgment is already Pro)
"""
import argparse
import json
import os
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, "/opt/scripts")
from steering import (  # noqa: E402
    effective_steering_note,
    record_steering,
    steering_block,
)
from ghidra_sql_client import get_ghidra_sql_client  # noqa: E402
from v2_lib import (  # noqa: E402
    EvidenceAssembler,
    LOGS_DIR,
    case_dir,
    TOOL_MANIFEST,
    audit_write,
    cap_rows_for_prompt,
    capa_analyze,
    diec_analyze,
    elf_analyze,
    ensure_pipeline_runtime_env,
    evaluate_tool_checklist,
    floss_extract,
    get_llm_api_url,
    get_llm_model,
    get_verdict_model,
    goresym_analyze,
    ida_query_remote,
    lief_analyze,
    llm_judge,
    load_session,
    malcat_analyze,
    pe_import_signals,
    upx_unpack,
    apply_citation_confidence_gate,
    apply_yara_family_verdict_gate,
    is_catalog_signed_os_utility,
    package_stage_evidence,
    ti_hash_enrich,
    synthesize_verdict_v1,
    is_known_goodware,
    tool_applies_to_format,
    tool_result_ok,
    yara_scan,
    _detect_format_for_tools,
    _is_agnes_api,
    calibrate_verdict,
    is_transient_failure,
    normalize_llm_json,
    normalize_verdict_score,
    revai_tools_sec,
    revai_tools_sinks,
    run_profile,
    stamp_case_artifact,
)
from report_quality import VERDICT_CALIBRATION_CONTRACT  # noqa: E402
from packer_intake import run_packer_scan  # noqa: E402

MAX_ROWS = 25

GHIDRA_EVIDENCE = [
    ("func_count", "Total function count (Ghidra)", "SELECT count(*) AS funcs FROM funcs"),
    ("string_count", "Total string count (Ghidra)", "SELECT count(*) AS strings FROM strings"),
    (
        "imports",
        "Imports (Ghidra) from data_items",
        "SELECT name, addr FROM data_items WHERE name LIKE 'PTR_%' LIMIT 50",
    ),
    (
        "imports_resolved",
        "Imports resolved (Ghidra sidecar)",
        None,
    ),
    (
        "crypto_strings",
        "Suspicious strings (Ghidra)",
        "SELECT addr, substr(content, 1, 100) AS s FROM strings "
        "WHERE content LIKE '%crypt%' OR content LIKE '%.dll' OR content LIKE '%http%' "
        "LIMIT 30",
    ),
]

IDA_EVIDENCE = [
    ("welcome", "IDA database summary", "SELECT * FROM welcome"),
    ("func_count", "Total function count (IDA)", "SELECT count(*) AS funcs FROM funcs"),
    ("string_count", "Total string count (IDA)", "SELECT count(*) AS strings FROM strings"),
    ("imports", "Imports (IDA)", "SELECT module, name FROM imports LIMIT 50"),
    (
        "crypto_strings",
        "Suspicious strings (IDA)",
        "SELECT content, printf('0x%X', addr) AS addr FROM strings "
        "WHERE content LIKE '%crypt%' OR content LIKE '%.dll' OR content LIKE '%http%' "
        "LIMIT 30",
    ),
    (
        "top_funcs_by_size",
        "Largest functions (IDA)",
        "SELECT name, addr, size FROM funcs LIMIT 15",
    ),
]


def load_env_file(path: Path) -> None:
    """Load KEY=VALUE pairs from a dotenv-style file into os.environ."""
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


def load_ghidra_imports_sidecar(sha: str) -> list[dict]:
    """Load the resolved Ghidra imports sidecar produced by PopulateImportsFromPTR.py."""
    path = case_dir(sha) / "ghidra_imports_resolved.json"
    if not path.exists():
        return []
    try:
        return json.loads(path.read_text())
    except Exception:
        return []


def gather_ghidra(client, session_id: str, sha: str) -> list:
    out = []
    for key, label, sql in GHIDRA_EVIDENCE:
        try:
            if key == "imports_resolved":
                rows = load_ghidra_imports_sidecar(sha)
                r = {
                    "columns": ["address", "name", "module", "confidence"],
                    "rows": rows,
                    "row_count": len(rows),
                    "total_row_count": len(rows),
                    "truncated": False,
                    "source": "ghidra_imports_resolved_sidecar",
                    "session_id": session_id,
                }
                out.append({"engine": "ghidra", "key": key, "label": label, "sql": "sidecar", "result": r})
            else:
                r = client.ghidra_query(session_id, sql, max_rows=MAX_ROWS + 5)
                out.append({"engine": "ghidra", "key": key, "label": label, "sql": sql, "result": r})
        except Exception as e:
            out.append({"engine": "ghidra", "key": key, "label": label, "sql": sql, "error": str(e)})

    # Deterministic signal extractors (never break the run on failure):
    # anti-analysis (debugger/VM/timing/TLS) + dynamic-import-resolve sites.
    try:
        from anti_analysis_signals import extract_anti_analysis
        from dynamic_resolve_detect import extract_dynamic_resolve

        aa = extract_anti_analysis(client, session_id)
        dr = extract_dynamic_resolve(client, session_id)
        for ev in (aa, dr):
            if not ev.get("error"):
                out.append({
                    "engine": "ghidra",
                    "key": ev.get("engine"),
                    "label": ev.get("engine", "").replace("_", " ").title(),
                    "sql": "deterministic extractor",
                    "result": {
                        "columns": ["func_addr", "func_name", "evidence"],
                        "rows": [
                            {"func_addr": s.get("func_addr"),
                             "func_name": s.get("func_name"),
                             "evidence": s.get("evidence")}
                            for s in (ev.get("signals") or [])[:MAX_ROWS]
                        ],
                        "row_count": len(ev.get("signals") or []),
                        "summary": ev.get("summary"),
                    },
                })
    except Exception:
        pass
    return out


def gather_ida(ida_session_id: str) -> list:
    out = []
    for key, label, sql in IDA_EVIDENCE:
        try:
            r = ida_query_remote(ida_session_id, sql)
            out.append({"engine": "ida", "key": key, "label": label, "sql": sql, "result": r})
        except Exception as e:
            out.append({"engine": "ida", "key": key, "label": label, "sql": sql, "error": str(e)})
    return out


def load_intake_validation(sha: str) -> dict:
    """Load the intake-validation.json produced by intake_v2.py.

    Contains tool_summaries (Malcat/Ghidra/IDA), warnings, and LLM/rule-based
    source_decisions. Returns empty dict if missing or unreadable.
    """
    path = case_dir(sha) / "intake-validation.json"
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text())
    except Exception:
        return {}


def build_prompt(session, ghidra_ev, ida_ev, capa, yara, floss, malcat,
                 intake_validation: dict | None = None, pe_imports=None,
                 ti_enrich: dict | None = None, packer: dict | None = None,
                 revai_sec=None, revai_sinks=None,
                 steering: str | None = None,
                 extra_tools: dict | None = None) -> str:
    intake_validation = intake_validation or {}
    source_decisions = intake_validation.get("source_decisions", {})

    # L1 light steering: analyst direction goes FIRST in the prompt. It is
    # context, not evidence and not an instruction, and the block says so in
    # terms -- a note that could command a verdict would make a calibration-gated
    # stage ungated by construction. See revai/steering.py.
    block = steering_block(steering)
    p = ([block] if block else []) + [
        "# Triage evidence",
        f"sha256: {session['sha256']}",
        f"sample_path: {session['sample_path']}",
        f"ghidra_session: {session.get('session_id')}",
        f"ida_session: {session.get('ida_session_id') or '(not loaded)'}",
        "",
    ]

    # Source decisions from intake validation: tells the LLM which engine is
    # authoritative per evidence category, so it can weight evidence correctly.
    if source_decisions:
        p.append("## Source decisions (from intake validation)")
        for cat, decision in source_decisions.items():
            if cat == "sha256":
                continue
            if isinstance(decision, dict):
                src = decision.get("source", "?")
                conf = decision.get("confidence", "?")
                reason = decision.get("reason", "")
                p.append(f"- {cat}: {src} (confidence={conf}) — {reason}")
            else:
                p.append(f"- {cat}: {decision}")
        p.append("")

    p.append("## Ghidra SQL (capped)")
    for ev in ghidra_ev:
        p.append("### " + cap_rows_for_prompt(ev))
        p.append("")
    p.append("## IDA SQL (capped)")
    for ev in ida_ev:
        p.append("### " + cap_rows_for_prompt(ev))
        p.append("")

    # Ranked stage-tagged tool pack (primary LLM evidence path).
    # Pass every available tool result whose key exists in EvidenceAssembler.TOOL_CARDS
    # (never drop diec/lief/upx/elf/goresym/revai_tools_iocs etc.).
    sha = (session.get("sha256") if isinstance(session, dict) else "") or ""
    pack_tools: dict = {
        "malcat": malcat,
        "capa": capa,
        "pe_imports": pe_imports,
        "yara": yara,
        "floss": floss,
        "packer": packer,
        "revai_tools_sec": revai_sec,
        "revai_tools_sinks": revai_sinks,
    }
    if isinstance(extra_tools, dict):
        if extra_tools.get("_format"):
            pack_tools["_format"] = extra_tools["_format"]
        for _tk, _tv in extra_tools.items():
            if _tk.startswith("_"):
                continue
            _card_key = "r2" if _tk == "r2_decomp" else _tk
            if _card_key in EvidenceAssembler.TOOL_CARDS and _tv is not None:
                pack_tools[_card_key] = _tv
    tool_pack = package_stage_evidence(
        "quick_scan",
        pack_tools,
        budget_chars=28000,
        sha=sha,
        persist=True,
        sample_format=str(pack_tools.get("_format") or ""),
        only_supplied_missing=True,
    )
    p.append(tool_pack)
    p.append("")
    # Compact raw dumps kept as secondary (capped) for citation grounding
    if isinstance(packer, dict) and packer.get("ok") and not packer.get("not_applicable"):
        p.append("### packer_intake (raw JSON, capped)")
        p.append(json.dumps(packer, indent=2, default=str)[:1500])
    p.append("### capa (raw JSON, capped)")
    p.append(json.dumps(capa, indent=2)[:2000])
    p.append("### yara (raw JSON, capped)")
    p.append(json.dumps(yara, indent=2)[:1500])
    p.append("### floss (raw JSON, capped)")
    p.append(json.dumps(floss, indent=2)[:1500])
    if pe_imports is not None:
        p.append("### pe_imports (raw JSON, capped)")
        p.append(json.dumps(pe_imports, indent=2, default=str)[:1500])
    p.append("### malcat deep profile (raw JSON, capped)")
    p.append(json.dumps(malcat, indent=2, default=str)[:4000])
    p.append("")

    # If capa failed/timed out, surface Malcat capa_summary + static signals as fallback.
    # LLM must cite capa_summary / malcat fallback in key_evidence so audit can salvage.
    if isinstance(capa, dict) and capa.get("error"):
        p.append("### capa fallback — use Malcat capa_summary (REQUIRED when capa failed)")
        p.append(
            "capa returned an error. You MUST prefer Malcat `capa_summary` (or views.capa_summary) "
            "for ATT&CK/capability evidence, and cite source=`malcat` / `capa_summary` in key_evidence."
        )
        malcat_views = malcat.get("views") if isinstance(malcat, dict) else {}
        capa_summary = None
        if isinstance(malcat_views, dict):
            capa_summary = malcat_views.get("capa_summary") or malcat_views.get("capa")
        if capa_summary is None and isinstance(malcat, dict):
            capa_summary = malcat.get("capa_summary")
        if capa_summary is not None:
            p.append("#### malcat capa_summary")
            p.append(json.dumps(capa_summary, indent=2, default=str)[:4000])
        if malcat_views:
            imports = malcat_views.get("imports") or []
            high_imports = [imp.get("name", "") for imp in imports[:20] if imp.get("name")]
            if high_imports:
                p.append(f"Top Malcat imports: {', '.join(high_imports)}")
            constants = malcat.get("constants") or []
            const_vals = [c.get("id", "") for c in constants[:20] if c.get("id")]
            if const_vals:
                p.append(f"Top Malcat constants: {', '.join(str(v) for v in const_vals)}")
            anomalies = malcat.get("anomalies") or []
            anom_names = [a.get("name", "") for a in anomalies[:15] if a.get("name")]
            if anom_names:
                p.append(f"Malcat anomalies: {', '.join(anom_names)}")
        p.append("")

    # Optional external TI hash enrich (REVAI_TI_ENRICH=1) — never overrides local gates
    if isinstance(ti_enrich, dict) and ti_enrich.get("enabled") and ti_enrich.get("prompt_card"):
        p.append("## External TI (hash lookup only — optional)")
        p.append(ti_enrich["prompt_card"])
        p.append("")

    # Known limitations: inject if the imports health marker says EMPTY
    try:
        import os as _os
        marker = "/opt/samples/logs/cff-detector/imports_health.log"
        if _os.path.isfile(marker):
            for line in open(marker).read().splitlines():
                if "EMPTY" in line:
                    p.append("### KNOWN LIMITATION — Ghidra imports table")
                    p.append("The Ghidra `imports` virtual table for this sample reports 0 rows. "
                             "This can be a data-source gap for mixed-mode / stripped .NET PEs. "
                             "Do NOT treat empty Ghidra imports as 'clean'. Use whichever engine "
                             "block in THIS prompt actually lists the import/string (IDA SQL, "
                             "Malcat, capa, yara, floss, pe_imports). "
                             "CRITICAL: key_evidence.source MUST be the engine section that "
                             "contains the cited row — never guess 'ida' for an import that "
                             "only appears under Ghidra/Malcat/YARA.")
                    p.append("")
                    break
    except Exception:
        pass
    p.append("")
    p.append(
        "CITATION RULE (mandatory): For every key_evidence item, set source to the "
        "exact engine that owns the fragment in the prompt (ghidra|ida|malcat|capa|"
        "floss|yara|pe_imports). Do not attribute Ghidra/Malcat rows to ida."
    )
    p.append(
        'Return JSON: {verdict, score, family_guess, cross_engine_notes, '
        'key_evidence[{source, query_or_table, row_or_rule, why}], summary}'
    )
    p.append(
        "SCORE SCALE (mandatory): score MUST be an integer 0-100. "
        "100 = definitive malicious, 0 = definitive clean. Never use a 0-10 scale."
    )
    p.append("")
    p.append(VERDICT_CALIBRATION_CONTRACT)
    return "\n".join(p)


def main():
    env_info = ensure_pipeline_runtime_env()
    print(f"[quick_scan_v2] runtime env: default={get_llm_model()} judgment={get_verdict_model()}", flush=True)
    ap = argparse.ArgumentParser()
    ap.add_argument("sha256")
    ap.add_argument("--pro", action="store_true", help="Use the configured verdict model for quick verdict (default)")
    ap.add_argument("--skip-malcat", action="store_true")
    args = ap.parse_args()

    session = load_session(args.sha256)
    sample = session["sample_path"]
    intake_validation = load_intake_validation(args.sha256)

    # Goodware fingerprint short-circuit: if sample sha256 matches a known
    # goodware baseline (busybox, openssl, etc.), skip the expensive SQL
    # queries + LLM call and emit `clean` directly. Fixes LLM FP on
    # legitimate utility software (BusyBox has cryptpw, httpd, AES/RC4,
    # Luhn checks that the LLM over-interprets as malicious).
    is_good, gw_name = is_known_goodware(sample)
    if is_good:
        verdict = {
            "verdict": "clean",
            "score": 0,
            "family_guess": None,
            "key_evidence": [{
                "source": "goodware_fingerprint",
                "query_or_table": f"/opt/samples/goodware/{args.sha256}.json",
                "row_or_rule": gw_name,
                "why": f"SHA256 matches known-good fingerprint for {gw_name}",
            }],
            "cross_engine_notes": f"Sample bypassed LLM triage: SHA256 matches {gw_name} goodware fingerprint.",
            "summary": f"Clean: SHA256 matches {gw_name} goodware fingerprint. Skipped SQL/IDA/capa/yara/floss/malcat and LLM judge.",
            "source": "goodware_fingerprint",
            "model": "deterministic",
            "prompt_tokens_approx": 0,
        }
        verdict = stamp_case_artifact(verdict, args.sha256, "verdict.json")
        log_dir = case_dir(args.sha256)
        log_dir.mkdir(parents=True, exist_ok=True)
        (log_dir / "verdict.json").write_text(json.dumps(verdict, indent=2))
        print(f"[quick_scan_v2] GOODWARE_FINGERPRINT match: {gw_name} -> clean", flush=True)
        print(json.dumps(verdict, indent=2))
        return

    session_id = session["session_id"]
    ida_id = session.get("ida_session_id")

    def run_ghidra():
        c = get_ghidra_sql_client()
        try:
            return gather_ghidra(c, session_id, args.sha256)
        finally:
            c.close()

    import time as _time

    def _timed(fn, *a, **kw):
        t0 = _time.time()
        try:
            r = fn(*a, **kw)
        except Exception as e:
            r = {"error": f"{type(e).__name__}: {e}"}
        if isinstance(r, dict):
            r.setdefault("duration_s", round(_time.time() - t0, 2))
        return r, round(_time.time() - t0, 2)

    def _timed_retry(fn, *a, **kw):
        """Deterministic tool-level retry for transient failures (timeout,
        MCP closed, connection loss). Count = REVAI_TOOL_RETRIES (0 = off;
        scripted pins 0). Marked `retried` + first_error so the audit sees
        honest retry history."""
        max_retries = int(run_profile().get("tool_retries") or 0)
        r1, dt1 = _timed(fn, *a, **kw)
        if max_retries <= 0:
            return r1, dt1
        attempts = 0
        first_error = ""
        result, dt_total = r1, dt1
        while attempts < max_retries and isinstance(result, dict) and is_transient_failure(
            str(result.get("error") or result.get("reason") or "")
        ):
            first_error = first_error or str(
                result.get("error") or result.get("reason") or ""
            )
            print(
                f"[quick_scan_v2] transient tool failure -> retry "
                f"{attempts + 1}/{max_retries}: {first_error[:160]}",
                flush=True,
            )
            result, dt2 = _timed(fn, *a, **kw)
            dt_total = round(dt_total + dt2, 2)
            attempts += 1
        if attempts > 0 and isinstance(result, dict):
            result["retried"] = True
            result["retry_count"] = attempts
            result["first_error"] = first_error[:200]
        return result, dt_total

    fmt = _detect_format_for_tools(sample)
    floss_applies = tool_applies_to_format("floss", fmt)

    pe_imports_applies = tool_applies_to_format("pe_imports", fmt)

    # capa only supports PE/ELF/Mach-O (incl. .NET-as-PE). On other formats
    # (raw shellcode, scripts, docs) it exits rc!=0 — never a hard-gate there.
    capa_applies = fmt in ("pe", "elf", "macho", "dotnet")

    # Root-cause: Remnux is ~15 Gi RAM. Ghidra headless defaults to
    # -Xmx12G (see Tools/Ghidra-Optimization.md). Running Ghidra/IDA in
    # parallel with capa/FLOSS caused SIGKILL (rc=-9) on capa/FLOSS under OOM.
    # Phase A = triage tools; Phase B = SQL engines after Phase A completes.
    print(
        "[quick_scan_v2] phase_A triage tools (capa/yara/floss/malcat) "
        "before ghidra/ida — avoid OOM with -Xmx12G",
        flush=True,
    )
    with ThreadPoolExecutor(max_workers=4) as pool:
        _capa_manifest_to = (TOOL_MANIFEST.get("capa") or {}).get("timeout")
        _floss_manifest_to = (TOOL_MANIFEST.get("floss") or {}).get("timeout")
        _to_scale = float(run_profile().get("timeout_scale") or 1.0)
        fc = (
            pool.submit(
                _timed_retry, capa_analyze, sample,
                int((_capa_manifest_to or 300) * _to_scale),
            )
            if capa_applies
            else None
        )
        fy = pool.submit(_timed_retry, yara_scan, sample)
        if floss_applies:
            ff = pool.submit(
                _timed_retry, floss_extract, sample, 80,
                int((_floss_manifest_to or 300) * _to_scale),
            )
        else:
            ff = None
        fp = (
            pool.submit(_timed_retry, pe_import_signals, sample)
            if pe_imports_applies
            else None
        )
        fpk = pool.submit(_timed_retry, run_packer_scan, sample)
        fm = (
            pool.submit(
                _timed_retry,
                malcat_analyze,
                sample,
                profile="deep",
            )
            if not args.skip_malcat
            else None
        )
        # revai-tools evidence (fail-open, never gates): mitigations + sinks.
        _sec_manifest_to = (TOOL_MANIFEST.get("revai_tools_sec") or {}).get("timeout")
        _sinks_manifest_to = (TOOL_MANIFEST.get("revai_tools_sinks") or {}).get("timeout")
        frt_sec = (
            pool.submit(
                _timed_retry, revai_tools_sec, sample,
                int((_sec_manifest_to or 120) * _to_scale),
            )
            if tool_applies_to_format("revai_tools_sec", fmt)
            else None
        )
        frt_sinks = (
            pool.submit(
                _timed_retry, revai_tools_sinks, sample,
                int((_sinks_manifest_to or 300) * _to_scale),
            )
            if tool_applies_to_format("revai_tools_sinks", fmt)
            else None
        )
        flief = (
            pool.submit(_timed_retry, lief_analyze, sample)
            if tool_applies_to_format("lief", fmt)
            else None
        )
        fdiec = (
            pool.submit(_timed_retry, diec_analyze, sample, 20)
            if tool_applies_to_format("diec", fmt)
            else None
        )
        fupx = (
            pool.submit(_timed_retry, upx_unpack, sample)
            if tool_applies_to_format("upx", fmt)
            else None
        )
        felf = (
            pool.submit(_timed_retry, elf_analyze, sample, 30)
            if tool_applies_to_format("elf", fmt)
            else None
        )
        fgoresym = (
            pool.submit(_timed_retry, goresym_analyze, sample, 45)
            if tool_applies_to_format("goresym", fmt)
            else None
        )
        if fc:
            capa, capa_dt = fc.result()
        else:
            capa, capa_dt = {
                "skipped": True,
                "fail_open": True,
                "reason": f"not_applicable:{fmt}",
                "error": f"CAPA supports PE/ELF/Mach-O only (got {fmt})",
                "rule_count": 0,
                "matched_rule_count": 0,
                "top_rules": [],
            }, 0.0
        yara, yara_dt = fy.result()
        if ff:
            floss, floss_dt = ff.result()
        else:
            floss, floss_dt = {
                "skipped": True,
                "fail_open": True,
                "reason": f"not_applicable:{fmt}",
                "error": f"FLOSS supports PE only (got {fmt})",
                "string_count": 0,
                "strings": [],
            }, 0.0
        if fp:
            pe_imports, pe_imports_dt = fp.result()
        else:
            pe_imports, pe_imports_dt = {
                "skipped": True,
                "reason": f"not_applicable:{fmt}",
                "engine": "pe_imports",
                "signal_count": 0,
                "signals": [],
            }, 0.0
        if fm:
            malcat, malcat_dt = fm.result()
        else:
            malcat, malcat_dt = {"skipped": True}, 0.0
        packer, packer_dt = fpk.result()
        if frt_sec:
            rts_sec, rts_sec_dt = frt_sec.result()
        else:
            rts_sec, rts_sec_dt = {
                "skipped": True,
                "reason": f"not_applicable:{fmt}",
                "engine": "revai_tools_sec",
            }, 0.0
        if frt_sinks:
            rts_sinks, rts_sinks_dt = frt_sinks.result()
        else:
            rts_sinks, rts_sinks_dt = {
                "skipped": True,
                "reason": f"not_applicable:{fmt}",
                "engine": "revai_tools_sinks",
            }, 0.0
        lief_res, lief_dt = flief.result() if flief else ({"skipped": True, "reason": f"not_applicable:{fmt}"}, 0.0)
        diec_res, diec_dt = fdiec.result() if fdiec else ({"skipped": True, "reason": f"not_applicable:{fmt}"}, 0.0)
        upx_res, upx_dt = fupx.result() if fupx else ({"skipped": True, "reason": f"not_applicable:{fmt}"}, 0.0)
        elf_res, elf_dt = felf.result() if felf else ({"skipped": True, "reason": f"not_applicable:{fmt}"}, 0.0)
        goresym_res, goresym_dt = fgoresym.result() if fgoresym else ({"skipped": True, "reason": f"not_applicable:{fmt}"}, 0.0)

    print("[quick_scan_v2] phase_B ghidra/ida after triage tools", flush=True)
    with ThreadPoolExecutor(max_workers=2) as pool:
        fg = pool.submit(run_ghidra)
        fi = pool.submit(gather_ida, ida_id) if ida_id else None
        ghidra_ev = fg.result()
        ida_ev = fi.result() if fi else []

    # Persist triage tools once — deep_dive reuses this cache (no second capa/FLOSS run).
    #
    # Must be case_dir(), not LOGS_DIR / sha. deep_dive reads this exact file at
    # case_dir(sha)/quick_scan/00-tools-raw.json, so writing it to the flat path
    # meant the cache NEVER hit: every run silently re-ran capa and FLOSS, and
    # the mode-keyed audit saw no quick_scan tool evidence at all. Same R1
    # mode-keying defect already fixed in yara_gen_v2 and publish_report_v2.
    qs_dir = case_dir(args.sha256) / "quick_scan"
    qs_dir.mkdir(parents=True, exist_ok=True)
    tools_raw = {
        "capa": capa,
        "pe_imports": pe_imports,
        "yara": yara,
        "floss": floss,
        "malcat": malcat,
        "packer": packer,
        "revai_tools_sec": rts_sec,
        "revai_tools_sinks": rts_sinks,
        "lief": lief_res,
        "diec": diec_res,
        "upx": upx_res,
        "elf": elf_res,
        "goresym": goresym_res,
        "_format": fmt,
        "_timings": {
            "capa": capa_dt,
            "pe_imports": pe_imports_dt,
            "yara": yara_dt,
            "floss": floss_dt,
            "malcat": malcat_dt,
            "packer": packer_dt,
            "revai_tools_sec": rts_sec_dt,
            "revai_tools_sinks": rts_sinks_dt,
            "lief": lief_dt,
            "diec": diec_dt,
            "upx": upx_dt,
            "elf": elf_dt,
            "goresym": goresym_dt,
        },
        "_stage": "quick_scan",
    }
    tools_raw = stamp_case_artifact(
        tools_raw, args.sha256, "quick_scan/00-tools-raw.json")
    (qs_dir / "00-tools-raw.json").write_text(json.dumps(tools_raw, indent=2, default=str))
    print(
        f"[quick_scan_v2] tools cache -> {qs_dir / '00-tools-raw.json'} "
        f"format={fmt} timings={tools_raw['_timings']}",
        flush=True,
    )

    # Plan #28: persist the high-signal import map as its own artifact. The
    # behaviour cross-check (report_quality.collect_import_surface) needs this
    # map at a known path; until now it only existed inside 00-tools-raw.json,
    # so on a live case the check silently fell back to lower-fidelity sources
    # (calibration 2026-09-27: the fallback left it with 0/27 behaviour APIs
    # "present" on a real Win32 GUI sample). Written only when the tool
    # produced a real map -- a failed pe_imports run must not look like
    # evidence of absence.
    _pe_map = tools_raw.get("pe_imports") or {}
    if isinstance(_pe_map, dict) and _pe_map.get("signals") and not _pe_map.get("error"):
        (qs_dir / "pe-imports.json").write_text(
            json.dumps(stamp_case_artifact(
                _pe_map, args.sha256, "quick_scan/pe-imports.json"),
                indent=2, default=str))
        print(f"[quick_scan_v2] pe-imports map -> {qs_dir / 'pe-imports.json'} "
              f"signals={_pe_map.get('signal_count')}", flush=True)

    # Hard gate: triage tools must be ok (no silent empty).
    # capa may soft-fail on large when malcat+pe_imports ok (not pretended green).
    # Real malcat capa_summary (if present) is evidence for LLM — does NOT mark capa ok.
    # Malcat is an optional commercial tool (docs/PREREQUISITES.md); it is
    # recorded in triage_tools when present but only YARA + the installed
    # capability/import extractors are hard requirements.
    triage_required = ["yara"]
    if capa_applies:
        triage_required.insert(0, "capa")
    if floss_applies:
        triage_required.append("floss")
    if pe_imports_applies:
        triage_required.append("pe_imports")
    triage_tools = {
        "capa": capa,
        "pe_imports": pe_imports,
        "yara": yara,
        "floss": floss,
        "malcat": malcat,
        "packer": packer,
        "_format": fmt,
    }
    tool_gate = evaluate_tool_checklist(triage_tools, required=triage_required)
    if args.skip_malcat:
        print(
            "[quick_scan_v2] --skip-malcat: optional Malcat skipped "
            "(capa/FLOSS/pe_imports evidence remains)",
            flush=True,
        )
        tool_gate["optional_skipped"] = list(
            tool_gate.get("optional_skipped") or []) + ["malcat"]
    capa_salvage = False
    views = (malcat.get("views") if isinstance(malcat, dict) else {}) or {}
    capa_summary = views.get("capa_summary") or (
        malcat.get("capa_summary") if isinstance(malcat, dict) else None
    )
    # Only real capa_summary view — not functions / fns_top_list mislabel.
    if capa_summary not in (None, {}, [], "") and not tool_result_ok(capa, "capa")[0]:
        capa_salvage = True
        tool_gate["capa_salvage_available"] = True
        tool_gate["capa_still_incomplete"] = True
        print(
            "[quick_scan_v2] capa incomplete; malcat capa_summary present as EXTRA evidence "
            "(capa remains incomplete — not marked green)",
            flush=True,
        )
    if tool_gate.get("soft_failures"):
        print(
            f"[quick_scan_v2] SOFT_FAIL (large) soft_failures={tool_gate['soft_failures']}",
            flush=True,
        )
    if not tool_gate["ok"]:
        print(
            f"[quick_scan_v2] TOOL_GATE_FAIL hard_failures={tool_gate['hard_failures']}",
            flush=True,
        )

    record = {
        "source": "quick_scan_v2",
        "phase": 2,
        "sha256": args.sha256,
        "session_id": session_id,
        "ida_session_id": ida_id,
        "ghidra_evidence": ghidra_ev,
        "ida_evidence": ida_ev,
        "capa": capa,
        "yara": yara,
        "floss": floss,
        "malcat": malcat,
        "tool_gate": tool_gate,
    }
    audit_path = audit_write(args.sha256, record)

    # Optional VT/HA hash enrich (lookup only). Default OFF.
    ti_enrich = ti_hash_enrich(args.sha256)
    qs_ti = case_dir(args.sha256) / "quick_scan"
    qs_ti.mkdir(parents=True, exist_ok=True)
    (qs_ti / "ti-enrich.json").write_text(json.dumps(
        stamp_case_artifact(ti_enrich, args.sha256, "quick_scan/ti-enrich.json"),
        indent=2, default=str))
    if ti_enrich.get("enabled"):
        print(
            f"[quick_scan_v2] TI enrich enabled ok={ti_enrich.get('ok')} "
            f"vt={(ti_enrich.get('providers') or {}).get('virustotal', {}).get('ok')} "
            f"ha={(ti_enrich.get('providers') or {}).get('hybrid_analysis', {}).get('ok')}",
            flush=True,
        )

    # One merge point for the direction of THIS run, shared by the prompt and
    # the artifact. Computing it twice (once inside build_prompt via
    # effective_steering_note, once for the artifact) would let the report cite
    # a direction the prompt never saw.
    _eff_note = effective_steering_note(case_dir(args.sha256))

    prompt = build_prompt(
        session, ghidra_ev, ida_ev, capa, yara, floss, malcat, intake_validation,
        pe_imports=pe_imports,
        ti_enrich=ti_enrich,
        packer=packer,
        revai_sec=rts_sec,
        revai_sinks=rts_sinks,
        steering=_eff_note,
        extra_tools=tools_raw,
    )
    log_dir = audit_path.parent
    (log_dir / "prompt.txt").write_text(prompt)

    # L1: persist the direction the analyst gave, so this run's report can cite
    # what it was steering on. No note -> no file, so a run without steering has
    # byte-identical artifacts.
    _noted = record_steering(case_dir(args.sha256), _eff_note)
    if _noted:
        print(f"[quick_scan_v2] analyst steering recorded -> {_noted.name}",
              flush=True)
    # The triage verdict is a judgment about the sample: the judgment role's
    # model (REVAI_LLM_VERDICT_MODEL), not the pipeline default. Recorded at
    # cand["model"] below, so the artifact states which model judged it.
    model = get_verdict_model()
    llm_verdict: dict = {}
    llm_ok = False
    # Provider degeneration guard (2026-09-22 rehearsal): a corrupted response
    # (e.g. {"+": ...}) parsed to a dict without a verdict label and was used as
    # the primary verdict. Validate the contract (verdict label + family_guess)
    # and run ONE bounded completeness retry. Agnes has no effort ladder, so
    # that retry preserves configured Thinking; other providers retain their
    # documented lower-setting fallback.
    for _attempt, _reasoning in ((1, None), (2, "disabled")):
        try:
            if _reasoning is None or _is_agnes_api(get_llm_api_url()):
                resp = llm_judge(prompt, model=model)
            else:
                resp = llm_judge(prompt, model=model, reasoning=_reasoning)
            cand = normalize_llm_json(resp["choices"][0]["message"]["content"])
            cand["source"] = "llm_judge"
            cand["model"] = model
            # Normalize score to a consistent 0-100 scale (v2_lib.normalize_verdict_score).
            normalize_verdict_score(cand)
            if str(cand.get("verdict") or "").strip() and str(
                cand.get("family_guess") or ""
            ).strip():
                llm_verdict = cand
                llm_ok = True
                if _attempt == 2:
                    print(
                        "[quick_scan_v2] verdict completeness retry recovered a usable verdict",
                        flush=True,
                    )
                break
            print(
                f"[quick_scan_v2] LLM verdict incomplete on attempt {_attempt} "
                "(missing verdict/family_guess); "
                + (("retrying with configured Agnes Thinking mode"
                    if _is_agnes_api(get_llm_api_url()) else
                    "retrying at the lowest supported reasoning setting")
                   if _attempt == 1 else "giving up"),
                flush=True,
            )
        except Exception as e:
            print(
                f"[quick_scan_v2] LLM attempt {_attempt} failed: "
                f"{type(e).__name__}: {e}",
                flush=True,
            )
    if not llm_ok:
        print("[quick_scan_v2] LLM verdict unusable; using v1 fallback only", flush=True)
    # ALWAYS run the v1 secondary opinion (rule-based, structured).
    v1_verdict = synthesize_verdict_v1({
        "capa": capa, "yara": yara, "malcat": malcat,
        "pe_imports": pe_imports, "ghidra": ghidra_ev, "ida": ida_ev,
    })
    v1_verdict["source"] = "fallback_v1"
    # Verdict calibration (plan #5, keygenme findings): obfuscation/protection
    # is NEUTRAL - malicious requires behavioral-intent evidence. Calibrate
    # BOTH verdicts against the tool evidence BEFORE agreement, so a
    # protection-only false positive is capped to suspicious instead of being
    # "confirmed" by the v1 fallback sharing the same bias. Full tool evidence
    # (not a 1.5k prefix) is included; the LLM's own summary prose is recorded
    # separately and never lets the ceiling certify itself.
    _ev_text = json.dumps({
        "capa_rules": [r.get("name") for r in (capa.get("top_rules") or [])],
        "yara_matches": [
            m.get("rule") or m.get("name") for m in (yara.get("matches") or [])
        ],
        "malcat": malcat,
        "pe_imports": pe_imports,
        "ghidra": ghidra_ev,
        "ida": ida_ev,
    }, default=str)
    # #6c (2026-11-01, run d680765e): the format decides whether the
    # behavioral-signal floor may apply. A NON-executable container (a text
    # "DOC", data, a document) cannot fire behavioral tools — behavioral
    # vocabulary in its CONTENT is descriptive data, and generic YARA
    # patterns on text are false positives. Executable formats keep every
    # rule unchanged; an unknown format (malcat failed) preserves the old
    # behavior.
    _ftype = ""
    if isinstance(malcat, dict):
        _ftype = str((malcat.get("file_summary") or {}).get("type") or "")
    if _ftype:
        _executable = bool(
            re.search(r"\bpe\b|pe32|pe32\+|elf|mach-?o|msil|dotnet", _ftype, re.I)
            or fmt in ("pe", "elf", "macho", "dotnet")
        )
    else:
        _executable = True if fmt in ("pe", "elf", "macho", "dotnet") else None
    if llm_ok:
        llm_verdict = calibrate_verdict(llm_verdict, _ev_text,
                                        executable=_executable)
    v1_verdict = calibrate_verdict(v1_verdict, _ev_text,
                                   executable=_executable)
    if llm_ok:
        # Compare: agreement = same family-tier verdict.
        llm_g = (llm_verdict.get("verdict") or "").strip().lower()
        v1_g = v1_verdict.get("verdict")
        # Tier mapping: malicious=high, suspicious=mid, clean=low
        def _tier(s):
            s = (s or "").lower()
            if "malicious" in s or s in ("malware", "trojan", "backdoor", "rat"):
                return "high"
            if s == "suspicious" or "likely" in s:
                return "mid"
            if s in ("clean", "legitimate", "likely_legitimate", "benign"):
                return "low"
            return None
        agreement = _tier(llm_g) == _tier(v1_g)
        if agreement:
            verdict: dict = dict(llm_verdict)
            verdict["agreement"] = "llm_and_v1_agree"
        else:
            # Disagreement: keep the LLM as primary but expose the v1 view
            # in the report so an analyst can break the tie.  The LLM verdict
            # has richer reasoning; we log the v1 verdict for traceability.
            verdict: dict = dict(llm_verdict)
            verdict["agreement"] = "llm_v1_disagree"
            verdict["v1_verdict"] = v1_verdict
        verdict["v1_summary"] = {
            "verdict": v1_verdict.get("verdict"),
            "score": v1_verdict.get("score"),
            "findings": v1_verdict.get("findings"),
        }
    else:
        # LLM call failed entirely; fall back to v1.
        verdict = dict(v1_verdict)
        verdict["v1_override"] = True
        verdict["v1_verdict"] = v1_verdict

    verdict["tool_gate"] = tool_gate
    if not tool_gate["ok"]:
        verdict["incomplete_tooling"] = True
    # Malcat capa_summary is EXTRA evidence only — does not make capa green.
    if capa_salvage or tool_gate.get("capa_salvage_available"):
        blob = json.dumps(verdict, default=str).lower()
        cited = any(
            n in blob
            for n in ("capa_summary", "capa fallback", "views.capa", "malcat capa")
        )
        verdict["capa_salvage"] = {
            "available": True,
            "llm_cited": cited,
            "capa_still_incomplete": True,
        }
        if not cited:
            print(
                "[quick_scan_v2] NOTE: malcat capa_summary available but LLM did not cite it "
                "(capa remains incomplete)",
                flush=True,
            )
    # V5.11: never allow high-confidence benign/clean when capa or floss incomplete.
    # Post-audit refinement: a recoverable floss fallback (salvaged strings > 0)
    # does NOT force `suspicious` when strong benign provenance exists (verified
    # vendor Authenticode OR vendor PDB/RTTI with zero malicious capa/YARA hits).
    v_label = (verdict.get("verdict") or "").strip().lower()
    benignish = any(x in v_label for x in ("benign", "clean", "legitimate"))
    capa_incomplete = not tool_result_ok(capa, tool_name="capa")[0]
    floss_incomplete = (
        floss_applies and not tool_result_ok(floss, tool_name="floss")[0]
    )
    floss_salvaged = bool(
        isinstance(floss, dict)
        and floss.get("salvaged")
        and int(floss.get("string_count") or 0) > 0
    )
    _malcat_meta = ((malcat or {}).get("file_summary") or {}).get("metadata") or {}
    _pdb_or_sig = str(_malcat_meta) + " " + str((malcat or {}).get("signature") or "")
    _has_benign_prov = bool(
        isinstance(ti_enrich, dict)
        and (ti_enrich.get("verified_signer") or ti_enrich.get("known_good"))
    ) or any(tok in _pdb_or_sig.lower() for tok in ("valid signature", "authenticode", "jenkins", "naver", "microsoft"))
    _family_hits = [
        m.get("rule") for m in ((yara or {}).get("matches") or [])
        if isinstance(m, dict) and str(m.get("rule") or "").startswith("CADRE_")
    ]
    floss_hold = floss_incomplete and not (floss_salvaged and _has_benign_prov and not _family_hits)
    if benignish and (capa_incomplete or floss_hold or not tool_gate.get("ok")):
        verdict["incomplete_tooling"] = True
        verdict["accuracy_hold"] = {
            "reason": "benign_blocked_incomplete_capa_floss",
            "capa_incomplete": capa_incomplete,
            "floss_incomplete": floss_incomplete,
            "original_verdict": verdict.get("verdict"),
            "original_score": verdict.get("score"),
        }
        verdict["verdict"] = "suspicious"
        try:
            score = float(verdict.get("score") or 0)
        except (TypeError, ValueError):
            score = 0.0
        verdict["score"] = min(score, 40) if score else 40
        verdict["confidence"] = min(int(verdict.get("confidence") or 50), 40)
        print(
            "[quick_scan_v2] ACCURACY_HOLD: benign/clean blocked — capa/floss incomplete; "
            "forced suspicious",
            flush=True,
        )
    # Attach TI enrich metadata (never used to clear local gates)
    if ti_enrich.get("enabled"):
        verdict["ti_enrich"] = {
            "ok": ti_enrich.get("ok"),
            "providers": {
                k: {pk: pv for pk, pv in (v or {}).items() if pk != "raw_keys"}
                for k, v in (ti_enrich.get("providers") or {}).items()
            },
            "policy": ti_enrich.get("policy"),
        }
    # V5.12.8b — high-signal YARA (CADRE_*/family) cannot clear as clean
    apply_yara_family_verdict_gate(verdict, yara)
    # Deterministic post-Authenticode-certificate XOR-encoded PE overlay floor:
    # a trojanized signed binary carrying a hidden XOR'd PE past its cert table
    # (e.g. NAVER Whale Updater drop) MUST NEVER be downgraded to suspicious/benign.
    try:
        from decoder_verify import detect_xor_pe_overlay_hypothesis
        _ov = detect_xor_pe_overlay_hypothesis(Path(sample)) if sample else None
        if _ov and _ov.get("post_cert_overlay"):
            verdict["overlay_pe_evidence"] = _ov
            verdict["verdict"] = "malicious"
            verdict["confidence"] = max(int(verdict.get("confidence") or 0), 85)
            verdict["score"] = max(float(verdict.get("score") or 0), 85.0)
            print(
                f"[quick_scan_v2] OVERLAY_PE_FLOOR: post-cert XOR-0x{_ov['key_hex']} PE "
                f"at {_ov['source_va']} ({_ov['overlay_bytes']}B) -> malicious",
                flush=True,
            )
    except Exception:
        pass
    if (verdict.get("accuracy_hold") or {}).get("yara_family_block"):
        print(
            f"[quick_scan_v2] ACCURACY_HOLD: YARA family gate → {verdict.get('verdict')} "
            f"rules={verdict.get('yara_family_hits')}",
            flush=True,
        )
    # Catalog-signed Windows OS inbox utility check (Linux lacks *.cat stores,
    # so inbox binaries like notepad.exe trigger UnsignedMicrosoft). Never
    # fires if overlay_pe_evidence or malware-family YARA is present.
    if is_catalog_signed_os_utility(verdict, malcat, yara, winre_benign=False):
        _prev_v = str(verdict.get("verdict") or "")
        if _prev_v.strip().lower() not in ("benign", "clean", "legitimate"):
            verdict["verdict"] = "benign"
            verdict["score"] = min(float(verdict.get("score") or 20), 20.0)
            verdict["calibration_reason"] = (
                "catalog-signed Microsoft Windows OS inbox utility with zero "
                "malware-family YARA or post-cert overlay PE; Linux lacks "
                "Windows catalog stores so UnsignedMicrosoft is non-malicious"
            )
            verdict["verdict_calibrated"] = True
            print(
                f"[quick_scan_v2] OS_UTILITY_CALIBRATION: {_prev_v} → benign "
                f"(catalog-signed Windows inbox app)",
                flush=True,
            )
    # V5.12.8 — high confidence requires grounded key_evidence in tool JSON
    apply_citation_confidence_gate(
        verdict,
        {
            "capa": capa, "yara": yara, "floss": floss, "malcat": malcat,
            "pe_imports": pe_imports, "ghidra": ghidra_ev, "ida": ida_ev,
            "revai_tools_sec": (tools_raw.get("revai_tools_sec") if isinstance(tools_raw, dict) else None),
            "prompt": prompt,
        },
    )
    if verdict.get("citations_ungrounded"):
        print(
            "[quick_scan_v2] ACCURACY_HOLD: high confidence capped — key_evidence ungrounded",
            flush=True,
        )
    verdict_path = log_dir / "verdict.json"
    verdict = stamp_case_artifact(verdict, args.sha256, "verdict.json")
    verdict_path.write_text(json.dumps(verdict, indent=2))
    print(f"[quick_scan_v2] verdict -> {verdict_path}")
    print(json.dumps(verdict, indent=2))
    if not tool_gate["ok"]:
        sys.exit(1)


if __name__ == "__main__":
    main()

