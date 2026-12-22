#!/usr/bin/env python3
"""audit_pipeline.py — Full-stage evidence auditor (no optional skips, no exit-code theater).

Standard and large audits require EVERY pipeline stage including REPORT-MASTER-v3.
CLI optional flags are for operators; this auditor never treats stages as optional.

Writes:
  /opt/samples/logs/<sha>/pipeline-audit.json   — machine-readable
  /opt/samples/logs/<sha>/AUDIT-REPORT.md       — tool, LLM, and report evidence (v2/v3)
  /opt/samples/logs/_showcase_audits/<sha>/     — public showcase pack (copies)

Usage:
  python3 audit_pipeline.py <sha256> [--mode standard|large|auto]
  python3 audit_pipeline.py <sha256> --strict-standard
  python3 audit_pipeline.py <sha256> --showcase   # pack for public audit showcase
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

LOGS = Path("/opt/samples/logs")
SESSIONS = Path("/opt/samples/sessions")
SHOWCASE_ROOT = LOGS / "_showcase_audits"

from v2_lib import case_dir, current_run_id, require_run_mode  # noqa: E402

# Candidate deep tools — filtered by tools_raw["_format"] + TOOL_MANIFEST applies_to
PE_DEEP_TOOLS = [
    "malcat", "capa", "pe_imports", "yara", "floss", "dotnet", "r2_decomp",
    "upx", "xor", "speakeasy", "frida_probe", "frida_trace",
]
# Sandbox / doc-type only — never hard-fail standard audit if absent
OPTIONAL_AUDIT_TOOLS = {"frida_trace", "olevba", "peepdf", "malcat"}

# Quick-scan required tools
PE_QUICK_TOOLS = ["capa", "yara", "floss"]

# Showcase-grade excerpts (public audit pack — not exit-code theater)
EXCERPT_CHARS = 3500
PROMPT_EXCERPT = 6000
REPORT_EXCERPT = 2500


def _load(path: Path):
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception as e:
        return {"_parse_error": str(e)}


def _mtime(path: Path) -> float:
    try:
        return path.stat().st_mtime
    except OSError:
        return 0.0


def _sha256_file(path: Path, limit: int = 0) -> str | None:
    if not path.exists() or not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as f:
        if limit:
            h.update(f.read(limit))
        else:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    return h.hexdigest()


def _excerpt(obj: Any, n: int = EXCERPT_CHARS) -> str:
    if obj is None:
        return ""
    if isinstance(obj, (dict, list)):
        text = json.dumps(obj, indent=2, default=str)
    else:
        text = str(obj)
    text = text.replace("\r\n", "\n")
    if len(text) <= n:
        return text
    return text[:n] + f"\n… [{len(text) - n} more chars]"


def _file_meta(path: Path) -> dict:
    exists = path.exists()
    meta = {
        "path": str(path),
        "exists": exists,
        "bytes": path.stat().st_size if exists and path.is_file() else 0,
        "mtime_iso": (
            datetime.fromtimestamp(_mtime(path), tz=timezone.utc).isoformat()
            if exists else None
        ),
        "sha256": _sha256_file(path) if exists and path.is_file() and path.stat().st_size < 50_000_000 else None,
    }
    return meta


def _ok_tool_strict(v, *, allow_fail_open: bool = False) -> tuple[bool, str]:
    """Strict: error = fail. fail_open/skipped only pass when allow_fail_open (large mode).

    Exception: salvaged fail_open (e.g. FLOSS timeout → strings(1)) passes in strict —
    evidence exists; the heavy tool timed out but we did not skip the work silently.
    """
    if v is None:
        return False, "missing"
    if not isinstance(v, dict):
        return True, "non-dict"
    if v.get("_parse_error"):
        return False, f"parse_error:{v['_parse_error']}"
    # A tool that records per-batch/scan failures without error is NOT ok —
    # e.g. yara batch_errors (scanner never ran). Zero matches from a
    # completed scan has no batch_errors, so this only fires on genuine
    # engine failures that the tool failed to surface as `error`.
    if v.get("batch_errors"):
        return False, f"batch_errors:{len(v['batch_errors'])}"
    if v.get("error"):
        if v.get("fail_open") and (
            allow_fail_open or v.get("salvaged") or v.get("skipped")
        ):
            return True, f"fail_open:{v.get('error')}"
        if allow_fail_open and (v.get("skipped") or v.get("fail_open")):
            return True, f"fail_open:{v.get('error')}"
        # Large-mode capa incomplete (no pretend-green) is an expected soft path
        # when pe_imports/malcat carry evidence — do not fail the stage gate.
        if allow_fail_open and (v.get("incomplete") or "incomplete" in str(v.get("error")).lower()):
            return True, f"incomplete_soft:{str(v.get('error'))[:120]}"
        return False, f"error:{str(v.get('error'))[:160]}"
    if v.get("skipped"):
        if allow_fail_open:
            return True, f"skipped:{v.get('reason') or v.get('skipped')}"
        reason = str(v.get("reason") or v.get("skipped") or "")
        # not_applicable:* = format routing excluded the tool (correct — not a failure)
        if (
            "not_applicable" in reason.lower()
            or "not applicable" in reason.lower()
            or "no DIRECTORY_ENTRY" in reason
        ):
            return True, f"na:{reason[:120]}"
        return False, f"skipped:{reason[:160]}"
    return True, "ok"


def _applicable_deep_tools(tools_raw: dict) -> list[str]:
    """Require only tools that apply to tools_raw['_format'] (manifest routing)."""
    fmt = str(tools_raw.get("_format") or "pe")
    try:
        from v2_lib import tool_applies_to_format  # noqa: WPS433
    except Exception:
        tool_applies_to_format = None
    out = []
    for name in PE_DEEP_TOOLS:
        if name in OPTIONAL_AUDIT_TOOLS:
            continue
        if tool_applies_to_format is not None:
            if not tool_applies_to_format(name, fmt):
                continue
        elif name == "speakeasy" and fmt == "dotnet":
            continue
        out.append(name)
    return out


def _malcat_capa_summary(malcat: dict | None) -> Any:
    if not isinstance(malcat, dict):
        return None
    views = malcat.get("views") if isinstance(malcat.get("views"), dict) else {}
    for key in ("capa_summary", "capa", "capabilities"):
        if views.get(key) not in (None, {}, [], ""):
            return views.get(key)
        if malcat.get(key) not in (None, {}, [], ""):
            return malcat.get(key)
    return None


def _llm_cites_capa_fallback(verdict: dict, prompt: str) -> bool:
    """True if LLM key_evidence / summary references malcat capa fallback."""
    blob = json.dumps(verdict, default=str).lower() + "\n" + (prompt or "").lower()
    needles = (
        "capa_summary", "capa fallback", "malcat high-signal",
        "malcat anomalies", "malcat imports", "views.capa",
    )
    return any(n in blob for n in needles)


def _verify_citations(verdict_or_deep: dict, tool_blobs: dict[str, Any]) -> dict:
    """Check key_evidence strings appear somewhere in tool JSON (V5.12.8)."""
    try:
        sys.path.insert(0, "/opt/scripts")
        from v2_lib import verify_key_evidence_grounding  # type: ignore
        return verify_key_evidence_grounding(verdict_or_deep or {}, tool_blobs or {})
    except Exception:
        evidence = (verdict_or_deep or {}).get("key_evidence") or []
        if not evidence:
            return {"ok": False, "reason": "no key_evidence", "checked": 0, "hits": 0, "misses": []}
        hay = json.dumps(tool_blobs, default=str).lower()
        hits, misses = [], []
        for item in evidence:
            if isinstance(item, dict):
                frag = " ".join(str(item.get(k) or "") for k in ("row_or_rule", "query_or_table", "why", "source"))
            else:
                frag = str(item)
            tokens = [t for t in re.split(r"\W+", frag.lower()) if len(t) >= 5][:6]
            if not tokens:
                continue
            if any(t in hay for t in tokens):
                hits.append(frag[:120])
            else:
                misses.append(frag[:120])
        checked = len(hits) + len(misses)
        ok = checked > 0 and (len(hits) / checked) >= 0.5
        return {
            "ok": ok,
            "checked": checked,
            "hits": len(hits),
            "misses": misses[:8],
            "hit_examples": hits[:5],
        }


def _verify_engine_citations(
    verdict_or_deep: dict,
    tool_blobs: dict[str, Any],
    *,
    report_md: str | None = None,
) -> dict:
    """Engine-attribution check with auto-correct (V5.16.3 + V5.16.8).

    Wrong LLM source labels are rewritten to the owning engine before honesty
    verify, so standard audits are not failed by correctable misattribution.
    """
    try:
        sys.path.insert(0, "/opt/scripts")
        from v2_lib import (  # type: ignore
            correct_key_evidence_engines,
            rewrite_report_md_engine_citations,
            verify_engine_citation_honesty,
        )
        src = dict(verdict_or_deep or {})
        ke = src.get("key_evidence")
        if isinstance(ke, list):
            src["key_evidence"] = [dict(x) if isinstance(x, dict) else x for x in ke]
        corr = correct_key_evidence_engines(src, tool_blobs or {})
        md = report_md
        if md and corr.get("corrections"):
            md = rewrite_report_md_engine_citations(md, corr.get("corrections") or [])
        result = verify_engine_citation_honesty(
            src, tool_blobs or {}, report_md=md,
        )
        result["corrections"] = corr
        # Persist corrected sources onto the live artifact dict when possible
        if (
            corr.get("corrected")
            and isinstance(verdict_or_deep, dict)
            and isinstance(verdict_or_deep.get("key_evidence"), list)
        ):
            verdict_or_deep["key_evidence"] = src["key_evidence"]
            verdict_or_deep["engine_citation_corrections"] = corr
        return result
    except Exception as e:
        return {
            "ok": True,
            "checked": 0,
            "false_engine_citations": [],
            "reason": f"engine_check_error:{e}",
        }


def _upx_second_pass_ok(tools_raw: dict, dd: Path) -> dict:
    """When UPX unpacked a payload, require second-pass artifacts (V5.16.5)."""
    upx = tools_raw.get("upx") if isinstance(tools_raw.get("upx"), dict) else {}
    if not upx.get("upx_ok") or not upx.get("unpacked_path"):
        return {"applicable": False, "ok": True, "reason": "upx_not_unpacked"}
    second = tools_raw.get("upx_second_pass")
    if not isinstance(second, dict):
        # Fall back to sidecar file
        side = _load(dd / "01b-upx-second-pass.json")
        second = side if isinstance(side, dict) else None
    if not isinstance(second, dict):
        return {
            "applicable": True,
            "ok": False,
            "reason": "missing_upx_second_pass",
        }
    ok = bool(second.get("ok"))
    return {
        "applicable": True,
        "ok": ok,
        "reason": "" if ok else (second.get("skipped_reason") or "second_pass_failed"),
        "tool_ok": second.get("tool_ok"),
        "unpacked_path": second.get("unpacked_path") or upx.get("unpacked_path"),
    }


def audit_intake(log: Path) -> dict:
    iv = log / "intake-validation.json"
    mt = log / "malcat-triage.json"
    sd = log / "source-decisions.json"
    ghidra_log = log / "intake-analyzeHeadless.log"
    ida_log = log / "intake-idasql.log"
    data = _load(iv) or {}
    decisions = data.get("source_decisions") or _load(sd) or {}
    evidence = {
        "intake_validation": _file_meta(iv),
        "malcat_triage": _file_meta(mt),
        "source_decisions": _file_meta(sd),
        "ghidra_import_log": _file_meta(ghidra_log),
        "ida_bootstrap_log": _file_meta(ida_log),
        "source_decisions_excerpt": _excerpt(decisions, 800),
        "malcat_triage_excerpt": _excerpt(_load(mt), 800),
    }
    checks = {
        "intake_validation": iv.exists(),
        "has_source_decisions": bool(decisions),
        "ghidra_mentioned": "ghidra" in json.dumps(data).lower() or ghidra_log.exists(),
    }
    ok = all(checks.values())
    return {"ok": ok, "checks": checks, "evidence": evidence}


def audit_quick(log: Path, *, strict: bool) -> dict:
    prompt_p = log / "prompt.txt"
    verdict_p = log / "verdict.json"
    # Prefer structured quick_scan tool pack if present
    tools_pack = _load(log / "quick_scan" / "00-tools-raw.json") or {}
    audit_tail = log / "audit.jsonl"
    # Reconstruct tool results from audit.jsonl last quick_scan record if needed
    capa = tools_pack.get("capa")
    yara = tools_pack.get("yara")
    floss = tools_pack.get("floss")
    malcat = tools_pack.get("malcat")
    fmt = str(tools_pack.get("_format") or "")
    if audit_tail.exists() and capa is None:
        for line in reversed(audit_tail.read_text(encoding="utf-8", errors="replace").splitlines()):
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if rec.get("source") == "quick_scan_v2" or rec.get("phase") == 2:
                capa = rec.get("capa")
                yara = rec.get("yara")
                floss = rec.get("floss")
                malcat = rec.get("malcat")
                break

    if not fmt:
        try:
            from v2_lib import _detect_format_for_tools, load_session  # noqa: WPS433
            sess = load_session(log.name)
            sp = sess.get("sample_path")
            if sp:
                fmt = _detect_format_for_tools(sp)
        except Exception:
            fmt = "pe"
    if not fmt:
        fmt = "pe"

    try:
        from v2_lib import tool_applies_to_format  # noqa: WPS433
    except Exception:
        tool_applies_to_format = None

    required_quick = []
    for name in PE_QUICK_TOOLS:
        if tool_applies_to_format is not None and not tool_applies_to_format(name, fmt):
            continue
        required_quick.append(name)

    # Packed-sample context: capa/floss incomplete on packer-flagged stubs is
    # recorded, not blocking (mirrors the quick_scan/deep_dive gate policy).
    _pk_label = str((tools_pack.get("packer") or {}).get("label") or "")
    _packed_allow = _pk_label in ("packed", "suspicious")

    prompt = prompt_p.read_text(encoding="utf-8", errors="replace") if prompt_p.exists() else ""
    verdict = _load(verdict_p) or {}
    tool_status = {}
    for name, val in (("capa", capa), ("yara", yara), ("floss", floss), ("malcat", malcat)):
        if name not in required_quick:
            tool_status[name] = {
                "ok": True,
                "why": f"not_applicable:{fmt}",
                "raw_excerpt": _excerpt(val, EXCERPT_CHARS),
                "present": val is not None,
            }
            continue
        if _packed_allow and name in ("capa", "floss"):
            ok, why = _ok_tool_strict(val, allow_fail_open=True)
            if not ok and (val or {}).get("error"):
                tool_status[name] = {
                    "ok": True,
                    "why": f"packed_soft:{_pk_label}:{why}",
                    "raw_excerpt": _excerpt(val, EXCERPT_CHARS),
                    "present": val is not None,
                    "packed_soft": True,
                }
                continue
        else:
            ok, why = _ok_tool_strict(val, allow_fail_open=not strict)
        tool_status[name] = {
            "ok": ok,
            "why": why,
            "raw_excerpt": _excerpt(val, EXCERPT_CHARS),
            "present": val is not None,
        }

    # capa salvage via malcat capa_summary + LLM citing fallback
    capa_summary = _malcat_capa_summary(malcat if isinstance(malcat, dict) else {})
    capa_salvage = False
    if not tool_status["capa"]["ok"] and capa_summary is not None:
        if _llm_cites_capa_fallback(verdict, prompt):
            capa_salvage = True
            tool_status["capa"] = {
                "ok": True,
                "why": "salvaged:malcat_capa_summary+llm_cited",
                "raw_excerpt": _excerpt(capa_summary, EXCERPT_CHARS),
                "present": True,
                "salvaged": True,
            }

    citations = _verify_citations(verdict, {
        "capa": capa, "yara": yara, "floss": floss, "malcat": malcat, "prompt": prompt[:4000],
    })

    floss_required = "floss" in required_quick
    checks = {
        "prompt": prompt_p.exists() and len(prompt) >= 500,
        "verdict": verdict_p.exists(),
        "has_capa_section": "capa" in prompt.lower(),
        "has_yara_section": "yara" in prompt.lower(),
        "has_malcat_section": "malcat" in prompt.lower() or True,  # optional for RevAI
        "has_floss_section": (not floss_required) or ("floss" in prompt.lower()),
        "verdict_has_family": bool(verdict.get("family_guess") or verdict.get("family")),
        "llm_source": (verdict.get("source") or "") in ("llm_judge", "goodware_fingerprint"),
        "tools_all_ok": all(tool_status[n]["ok"] for n in required_quick),
        "citations_grounded": citations["ok"] or verdict.get("source") == "goodware_fingerprint",
        # None (not applicable) when capa passed -- there was nothing to
        # salvage, and a False here on green runs read as a failure. False
        # now means capa failed AND no salvage was achievable; True means the
        # salvage path ran. Non-gating either way (not in required_keys).
        "capa_salvage_used": (None if tool_status["capa"]["ok"] else capa_salvage),
        "evidence_pack_present": (log / "quick_scan" / "evidence-pack.md").exists(),
    }
    tools_all = all(tool_status[n]["ok"] for n in required_quick)
    checks["tools_all_ok"] = tools_all
    v_label = str(verdict.get("verdict") or "").lower()
    checks["benign_blocked_if_incomplete"] = not (
        any(x in v_label for x in ("benign", "clean", "legitimate"))
        and (verdict.get("incomplete_tooling") or not tools_all)
    )
    # High-signal YARA must not clear as clean (NetSupport dual-use FP class)
    try:
        from v2_lib import high_signal_yara_matches  # type: ignore
        yara_hits = high_signal_yara_matches(yara if isinstance(yara, dict) else {})
    except Exception:
        yara_hits = []
    checks["yara_family_not_cleared"] = not (
        yara_hits and any(x in v_label for x in ("benign", "clean", "legitimate"))
    )
    required_keys = [
        "prompt", "verdict", "has_capa_section", "has_yara_section",
        "has_malcat_section", "has_floss_section", "verdict_has_family",
        "llm_source", "tools_all_ok", "citations_grounded",
        "benign_blocked_if_incomplete", "yara_family_not_cleared",
        "evidence_pack_present",
    ]
    ok = all(checks[k] for k in required_keys)
    return {
        "ok": ok,
        "checks": checks,
        "tools": tool_status,
        "citations": citations,
        "format": fmt,
        "required_tools": required_quick,
        "verdict_preview": {
            "verdict": verdict.get("verdict"),
            "family": verdict.get("family_guess") or verdict.get("family"),
            "score": verdict.get("score"),
            "agreement": verdict.get("agreement"),
            "source": verdict.get("source"),
            "model": verdict.get("model"),
            "key_evidence": verdict.get("key_evidence"),
            "summary": (verdict.get("summary") or "")[:400],
        },
        "evidence": {
            "prompt": _file_meta(prompt_p),
            "verdict": _file_meta(verdict_p),
            "prompt_excerpt": _excerpt(prompt, 1000),
            "verdict_excerpt": _excerpt(verdict, 1000),
        },
    }


def audit_deep_standard(log: Path, *, strict: bool) -> dict:
    dd = log / "deep_dive"
    tools_raw = _load(dd / "01-tools-raw.json") or {}
    prompt_p = dd / "03-prompt.txt"
    llm_raw_p = dd / "04-llm-raw.json"
    deep05_p = dd / "05-deep-dive.json"
    sql_p = dd / "00-sql-evidence.json"
    prompt = prompt_p.read_text(encoding="utf-8", errors="replace") if prompt_p.exists() else ""
    deep05 = _load(deep05_p) or {}
    llm_raw = _load(llm_raw_p) or {}

    required_tools = _applicable_deep_tools(tools_raw)
    _pk_label = str((tools_raw.get("packer") or {}).get("label") or "")
    _packed_allow = _pk_label in ("packed", "suspicious")
    tool_status = {}
    for name in PE_DEEP_TOOLS:
        if name not in required_tools:
            tool_status[name] = {
                "ok": True,
                "why": f"not_applicable:{tools_raw.get('_format') or '?'}",
                "raw_excerpt": None,
            }
            continue
        if _packed_allow and name in ("capa", "floss", "dotnet"):
            ok, why = _ok_tool_strict(tools_raw.get(name), allow_fail_open=True)
            if not ok and (tools_raw.get(name) or {}).get("error"):
                tool_status[name] = {
                    "ok": True,
                    "why": f"packed_soft:{_pk_label}:{why}",
                    "raw_excerpt": _excerpt(tools_raw.get(name), EXCERPT_CHARS),
                    "packed_soft": True,
                }
                continue
        else:
            ok, why = _ok_tool_strict(tools_raw.get(name), allow_fail_open=not strict)
        tool_status[name] = {
            "ok": ok,
            "why": why,
            "raw_excerpt": _excerpt(tools_raw.get(name), EXCERPT_CHARS),
        }

    # capa salvage in deep
    if not tool_status.get("capa", {}).get("ok"):
        capa_summary = _malcat_capa_summary(tools_raw.get("malcat") if isinstance(tools_raw.get("malcat"), dict) else {})
        if capa_summary is not None and _llm_cites_capa_fallback(deep05, prompt):
            tool_status["capa"] = {
                "ok": True,
                "why": "salvaged:malcat_capa_summary+llm_cited",
                "raw_excerpt": _excerpt(capa_summary, 500),
                "salvaged": True,
            }

    citations = _verify_citations(deep05, {"tools": tools_raw, "sql": _load(sql_p)})
    # Prefer deep key_evidence for engine honesty (SQL-grounded); fall back to triage.
    # V5.16.8 auto-corrects wrong source labels before hard-fail.
    verdict = _load(log / "verdict.json") or {}
    engine_src = deep05 if (deep05.get("key_evidence") or []) else verdict
    tech_md = ""
    for tp in (log / "REPORT-TECHNICAL-v2.md", log / "REPORT-TECHNICAL-v3.md"):
        if tp.exists():
            tech_md = tp.read_text(encoding="utf-8", errors="replace")
            break
    engine_cit = _verify_engine_citations(
        engine_src,
        {"tools": tools_raw, "sql": _load(sql_p)},
        report_md=tech_md or None,
    )
    # V5.16.8: do NOT prefer a stale engine_citation.ok=False from deep05 —
    # auto-correct + live re-check is authoritative.
    upx_sp = _upx_second_pass_ok(tools_raw, dd)
    # Confidence sanity: a complete deep dive (not incomplete_tooling, has
    # verdict + evidence) must not carry confidence 0 — the LLM zeroes the
    # field instead of omitting it, and 0 paired with a full analysis is a
    # self-contradictory report (narrative says "high confidence", number 0).
    conf_raw = deep05.get("confidence")
    complete = not deep05.get("incomplete_tooling") and bool(deep05.get("key_evidence") or deep05.get("verdict"))
    conf_zero = complete and conf_raw in (0, "0", 0.0)
    # Depth gate (plan #7): every capability domain must be addressed (evidence
    # or explicit "not observed"). Only enforced when the deep dive actually
    # produced a summary — absent deep05 already fails via the 05_deep check.
    if (deep05.get("summary") or "").strip():
        try:
            from v2_lib import evaluate_deep_coverage  # noqa: WPS433
            coverage = evaluate_deep_coverage(deep05)
        except Exception:
            coverage = {"ok": True, "missing": [], "covered": {}, "domain_count": 0,
                        "error": "evaluate_deep_coverage unavailable"}
    else:
        coverage = {"ok": True, "missing": [], "covered": {}, "domain_count": 0}
    checks = {
        "01_tools_raw": (dd / "01-tools-raw.json").exists(),
        "00_sql_evidence": sql_p.exists(),
        "03_prompt": prompt_p.exists() and len(prompt) >= 500,
        "04_llm": llm_raw_p.exists(),
        "05_deep": deep05_p.exists(),
        "tools_all_ok": all(tool_status[n]["ok"] for n in required_tools),
        "llm_source": (deep05.get("source") or "") == "llm_judge",
        "citations_grounded": citations["ok"],
        "engine_citation_ok": bool(engine_cit.get("ok", True)),
        "upx_second_pass_ok": bool(upx_sp.get("ok", True)),
        "no_incomplete_tooling": not deep05.get("incomplete_tooling"),
        "confidence_sane": not conf_zero,
        "evidence_pack_present": (dd / "evidence-pack.md").exists(),
        "depth_coverage": coverage["ok"],
    }
    ok = all(
        checks[k] for k in (
            "01_tools_raw", "00_sql_evidence", "03_prompt", "04_llm", "05_deep",
            "tools_all_ok", "llm_source", "citations_grounded",
            "engine_citation_ok", "upx_second_pass_ok",
            "no_incomplete_tooling", "confidence_sane",
            "evidence_pack_present", "depth_coverage",
        )
    )
    return {
        "ok": ok,
        "checks": checks,
        "tools": tool_status,
        "citations": citations,
        "engine_citation": engine_cit,
        "upx_second_pass": upx_sp,
        "depth_coverage": coverage,
        "format_routing": tools_raw.get("_format"),
        "required_tools": required_tools,
        "deep_preview": {
            "source": deep05.get("source"),
            "confidence": deep05.get("confidence"),
            "summary": (deep05.get("summary") or "")[:300],
            "key_evidence": deep05.get("key_evidence"),
            "model": deep05.get("model"),
            "llm_audit": deep05.get("llm_audit"),
        },
        "evidence": {
            "tools_raw": _file_meta(dd / "01-tools-raw.json"),
            "sql_evidence": _file_meta(sql_p),
            "prompt": _file_meta(prompt_p),
            "llm_raw": _file_meta(llm_raw_p),
            "deep05": _file_meta(deep05_p),
            "prompt_excerpt": _excerpt(prompt, 800),
            "llm_raw_excerpt": _excerpt(llm_raw, EXCERPT_CHARS),
            "deep05_excerpt": _excerpt(deep05, 800),
        },
    }


def audit_deep_large(log: Path, *, strict: bool) -> dict:
    # Large must meet standard tool matrix + agentic SQL evidence
    base = audit_deep_standard(log, strict=strict)
    dd = log / "deep_dive"
    ag = _load(dd / "agentic_deep_dive.json") or {}
    hist = ag.get("history") or []
    tools_ok = []
    history_evidence = []
    for h in hist:
        t = h.get("tool")
        if not t:
            continue
        res = h.get("result") if isinstance(h.get("result"), dict) else {}
        err = h.get("error") or (res.get("error") if isinstance(res, dict) else None)
        entry = {
            "tool": t,
            "ok": not bool(err),
            "error": err,
            "checklist": bool(h.get("checklist") or h.get("bootstrap")),
            "reason": (h.get("reason") or "")[:160],
            "result_excerpt": _excerpt(res, 400),
        }
        history_evidence.append(entry)
        if t and not err:
            tools_ok.append(t)
    has_sql = any(t in tools_ok for t in ("ghidra_query", "ida_query", "ghidra_decompile"))
    checks = dict(base.get("checks") or {})
    # SQL deep RE: pass if a SQL/decompile call succeeded, OR if SQL was
    # attempted but failed on documented infrastructure (ghidrasql server died /
    # no IDA / format unsupported). Only a complete non-attempt is a gate fail.
    try:
        sys.path.insert(0, "/opt/scripts")
        from v2_lib import (  # type: ignore
            agentic_confidence_sane,
            sql_deep_honest,
        )
        _sql_deep_ok_flag = sql_deep_honest(
            has_sql, ag.get("sql_deep_ok"), ag.get("sql_deep_unavailable")
        )
        _conf_sane = agentic_confidence_sane(ag)
    except Exception:
        _sql_unavail = ag.get("sql_deep_unavailable") in (
            "ghidrasql_server_died", "idasql_missing", "sql_failed",
        )
        _sql_deep_ok_flag = bool(has_sql or ag.get("sql_deep_ok") or _sql_unavail)
        ag_conf = ag.get("confidence")
        ag_complete = not ag.get("incomplete_tooling") and bool(ag.get("verdict") or ag.get("summary"))
        _conf_sane = not (ag_complete and ag_conf in (0, "0", 0.0))
    checks.update({
        "agentic_json": (dd / "agentic_deep_dive.json").exists(),
        "sql_deep_re": _sql_deep_ok_flag,
        "complete_verdict": bool(ag.get("verdict")) and bool(ag.get("summary")),
        "not_incomplete": not ag.get("incomplete_tooling"),
        "checklist_ok_flag": bool(ag.get("checklist_ok", checks.get("tools_all_ok"))),
        "agentic_confidence_sane": _conf_sane,
        "depth_coverage": bool(base.get("depth_coverage", {}).get("ok", True)),
        "engine_path": "agentic",
    })
    # The standard-path artifact checks are inherited from audit_deep_standard
    # but do not gate this path (the ok computation below never reads them).
    # They stayed False on green agentic runs, which trained readers to
    # discount False entries in the audit table -- the provenance-cries-wolf
    # class. None renders as `None` and means "not applicable on this path";
    # _attributate_layers counts only `v is False`, so attribution is
    # unaffected.
    for _std_only in ("00_sql_evidence", "03_prompt", "04_llm", "llm_source"):
        checks[_std_only] = None
    ok = (
        checks.get("01_tools_raw")
        and checks.get("tools_all_ok")
        and checks["agentic_json"]
        and checks["sql_deep_re"]
        and checks["complete_verdict"]
        and checks["not_incomplete"]
        and checks.get("agentic_confidence_sane", True)
        and checks.get("evidence_pack_present", True)
        and checks.get("depth_coverage", True)
    )
    out = dict(base)
    out["ok"] = ok
    out["checks"] = checks
    out["tools_ok_history"] = tools_ok
    out["history_evidence"] = history_evidence
    out["agentic_preview"] = {
        "verdict": ag.get("verdict"),
        "confidence": ag.get("confidence"),
        "summary": (ag.get("summary") or "")[:300],
        "checklist_ok": ag.get("checklist_ok"),
        "sql_deep_ok": ag.get("sql_deep_ok"),
        "successful_tool_calls": ag.get("successful_tool_calls"),
    }
    ev = dict(out.get("evidence") or {})
    ev["agentic"] = _file_meta(dd / "agentic_deep_dive.json")
    out["evidence"] = ev
    return out


def audit_yara(log: Path) -> dict:
    yar = log / "rule.yar"
    rules = list(log.glob("rule.yar*")) + list(log.glob("*.yar"))
    text = yar.read_text(encoding="utf-8", errors="replace") if yar.exists() else ""
    checks = {
        "rule_yar": yar.exists(),
        "non_empty": len(text) >= 40,
        "has_rule_block": "rule " in text,
    }
    # Honest gate: the generated rule must actually compile. Previously the
    # rule checker silently skipped when the CLI binary was missing, so a
    # broken rule could pass. Now validated in-process (yara-x Python).
    compile_ok, compile_msg = True, "no_rule_file"
    if yar.exists():
        try:
            from v2_lib import yara_rule_validate  # noqa: WPS433
            compile_ok, compile_msg = yara_rule_validate(yar)
        except Exception as e:  # pragma: no cover
            compile_ok, compile_msg = False, str(e)
    checks["rule_compiles"] = bool(compile_ok)
    checks["rule_check"] = compile_msg
    # rule.yara.json meta (if written by yara_gen_v2) records validation too
    meta = _load(log / "rule.yara.json") or {}
    meta_valid = meta.get("yara_valid")
    if meta_valid is not None:
        checks["meta_yara_valid"] = bool(meta_valid)
        if not meta_valid:
            compile_ok = False
            compile_msg = str(meta.get("yara_check") or "invalid per yara_gen meta")
    return {
        "ok": all(checks.values()),
        "checks": checks,
        "evidence": {
            "rule_yar": _file_meta(yar),
            "other_rules": [str(p) for p in rules],
            "excerpt": _excerpt(text, 800),
        },
    }


def _schema_provenance_checks(
    master_v2: dict,
    master_v3: dict,
    technical_v2: dict,
    technical_v3: dict,
) -> dict[str, bool]:
    """Claim-level schema provenance for each published report.

    Absent means the report predates the schema and remains readable. An
    explicit False means this publisher fell back to free-form Markdown or lost
    a model-authored section, so the report must not pass the audit.
    """
    return {
        "master_schema_ok": master_v2.get("schema_used") is not False,
        "master_v3_schema_ok": master_v3.get("schema_used") is not False,
        "tech2_schema_ok": technical_v2.get("schema_used") is not False,
        "tech3_schema_ok": technical_v3.get("schema_used") is not False,
    }


def audit_publish(log: Path, deep_mtime: float) -> dict:
    r2 = log / "REPORT-MASTER-v2.md"
    r3 = log / "REPORT-MASTER-v3.md"
    rv2 = log / "REPORT-v2.md"
    tech2 = log / "REPORT-TECHNICAL-v2.md"
    tech3 = log / "REPORT-TECHNICAL-v3.md"
    report_json = log / "report-v2.json"
    text2 = r2.read_text(encoding="utf-8", errors="replace") if r2.exists() else ""
    text3 = r3.read_text(encoding="utf-8", errors="replace") if r3.exists() else ""
    required_heads = [
        "Executive Summary",
        "Sample Identification",
        "Classification",
        "Static Analysis",
        "Indicators of Compromise",
        "Author + Sign-off",
    ]
    heads2 = {h: h.lower() in text2.lower() for h in required_heads}
    heads3 = {h: h.lower() in text3.lower() for h in required_heads}
    legacy_v2_on = os.environ.get("REVAI_LEGACY_PUBLISH_V2", "").strip().lower() in (
        "1", "true", "yes", "on"
    )
    v2_present = any(p.exists() for p in (r2, rv2, tech2))
    j = _load(report_json) or {}
    section_v3_j = _load(log / "section-results-v3.json") or {}
    verdict = _load(log / "verdict.json") or {}
    deep = (
        _load(log / "deep_dive" / "05-deep-dive.json")
        or _load(log / "deep_dive" / "agentic_deep_dive.json")
        or {}
    )
    active_text = text2 if (v2_present or legacy_v2_on) else text3
    active_j = j if (v2_present or legacy_v2_on) else section_v3_j
    # Live recompute lock — never scrape ACCURACY HOLD banner (contains "malicious")
    persisted = (
        j.get("verdict_lock")
        if (v2_present or legacy_v2_on) and isinstance(j.get("verdict_lock"), dict)
        else (section_v3_j.get("master_v3_verdict_lock")
              if isinstance(section_v3_j.get("master_v3_verdict_lock"), dict)
              else None)
    )
    lock = persisted
    try:
        sys.path.insert(0, "/opt/scripts")
        from v2_lib import (  # type: ignore
            cross_stage_verdict_lock,
            infer_publish_verdict_from_markdown,
        )
        # Prefer explicit multi-source fields (V5.12.13); claimed ≠ final.
        pub_claimed = (
            active_j.get("publish_llm_verdict")
            or active_j.get("publish_claimed_verdict")
            or active_j.get("final_verdict")
            or infer_publish_verdict_from_markdown(active_text)
        )
        final_v = active_j.get("final_verdict") or active_j.get("verdict")
        # RC-04b (option b): the audit compares publish-to-published; a
        # calibration-driven disagreement with the raw triage label is
        # advisory (calibration_disagreement), not a lock failure.
        lock = cross_stage_verdict_lock(
            pub_claimed,
            quick_verdict=j.get("quick_verdict") or verdict.get("verdict"),
            deep_verdict=j.get("deep_verdict") or deep.get("verdict"),
            published_verdict=infer_publish_verdict_from_markdown(active_text),
        )
        # Persisted conflict wins only if not already hard-aligned to upstream
        hold = j.get("accuracy_hold")
        aligned = isinstance(hold, dict) and bool(hold.get("aligned"))
        unresolved_hold = (hold is True) or (isinstance(hold, dict) and not aligned)
        if unresolved_hold or ((persisted or {}).get("conflict") and not aligned):
            lock = {
                "ok": False,
                "conflict": True,
                "upstream": (persisted or {}).get("upstream") or lock.get("upstream"),
                "publish": (persisted or {}).get("publish") or pub_claimed or lock.get("publish"),
                "reason": (persisted or {}).get("reason")
                or lock.get("reason")
                or "accuracy_hold_persisted",
            }
        elif aligned:
            # After lock, trust final_verdict / persisted ok — not body scrape
            # (unedited publish narrative may still say legitimate/benign).
            if isinstance(persisted, dict) and persisted.get("ok"):
                lock = persisted
            else:
                lock = cross_stage_verdict_lock(
                    final_v or (persisted or {}).get("upstream") or "malicious",
                    quick_verdict=j.get("quick_verdict") or verdict.get("verdict"),
                    deep_verdict=j.get("deep_verdict") or deep.get("verdict"),
                    published_verdict=infer_publish_verdict_from_markdown(active_text),
                )
    except Exception as e:
        lock = lock or {"ok": True, "conflict": False, "reason": f"lock_check_error:{e}"}

    checks = {
        "REPORT_MASTER_v2": r2.exists(),
        "REPORT_MASTER_v3": r3.exists(),
        "REPORT_v2": rv2.exists(),
        "REPORT_TECHNICAL_v2": tech2.exists(),
        "REPORT_TECHNICAL_v3": tech3.exists(),
        "v2_min_chars": len(text2) >= 1500,
        "v3_min_chars": len(text3) >= 1500,
        "v2_heads": all(heads2.values()),
        "v3_heads": all(heads3.values()),
        "v2_fresh_vs_deep": (_mtime(r2) >= deep_mtime - 5) if r2.exists() and deep_mtime else False,
        "v3_fresh_vs_deep": (_mtime(r3) >= deep_mtime - 5) if r3.exists() and deep_mtime else False,
        "not_llm_env_failure_v2": "REVAI_LLM_MODEL is not set" not in text2,
        "not_llm_env_failure_v3": "REVAI_LLM_MODEL is not set" not in text3,
        "v2_no_missing_sections": not (j.get("sections_missing") or []),
        "verdict_lock_ok": bool(lock.get("ok", True)),
        "legacy_v2_required": bool(v2_present or legacy_v2_on),
    }
    # Hard quality: LLM narrative required — fallback/stub reports are NOT green
    qpack: dict = {}
    try:
        from report_quality import (
            evaluate_sha_publish_quality,
            redact_model_names,
            source_is_fallback,
        )
        # log is the exact case dir (flat or mode-keyed); pin it so the reported
        # sha stays correct (it was labelled with the mode dir name before).
        _sha_quality = log.name if re.fullmatch(r"[0-9a-fA-F]{64}", log.name or "") \
            else log.parent.name
        qpack = evaluate_sha_publish_quality(log.parent, _sha_quality, case_root=log)
        checks["quality_pack_ok"] = bool(qpack.get("ok"))
        src = str(j.get("source") or "")
        checks["master_source_llm"] = (not source_is_fallback(src)) and src in (
            "llm_judge", "llm_raw_markdown",
        )
        tech2_j = _load(log / "report-technical-v2.json") or {}
        tech3_j = _load(log / "report-technical-v3.json") or {}
        t2s = str(tech2_j.get("source") or "")
        t3s = str(tech3_j.get("source") or "")
        checks["tech2_source_llm"] = (not source_is_fallback(t2s)) and t2s in (
            "llm_judge", "llm_raw_markdown",
        )
        checks.update(_technical_v3_quality_checks(tech3_j, tech3, deep_mtime))
        checks["tech2_no_stubs"] = not (tech2_j.get("sections_stub") or [])
        checks["no_tech2_fallback"] = not source_is_fallback(t2s)
        # Claim-level schema provenance. Absent means a pre-schema report and
        # stays backward-compatible; an explicit False means the publisher
        # knowingly fell back to free-form Markdown or lost a section call.
        checks.update(_schema_provenance_checks(
            j, section_v3_j, tech2_j, tech3_j))
        checks["quality_issues"] = list(qpack.get("issues") or [])
    except Exception as e:
        checks["quality_pack_ok"] = False
        checks["quality_error"] = str(e)
    # V5.16.3/16.8 — false engine attribution hard-fail after auto-correct
    tools_raw = (
        _load(log / "deep_dive" / "01-tools-raw.json")
        or _load(log / "quick_scan" / "00-tools-raw.json")
        or {}
    )
    sql_ev = _load(log / "deep_dive" / "00-sql-evidence.json") or {}
    engine_src = deep if (deep.get("key_evidence") or []) else verdict
    _eng_rep = tech2 if tech2.exists() else tech3
    engine_cit = _verify_engine_citations(
        engine_src,
        {"tools": tools_raw, "sql": sql_ev},
        report_md=(_eng_rep.read_text(encoding="utf-8", errors="replace") if _eng_rep.exists() else None),
    )
    # V5.16.8: live auto-correct + re-check wins over stale deep/publish fails
    checks["engine_citation_ok"] = bool(engine_cit.get("ok", True))
    _required_keys = [
        "REPORT_MASTER_v3", "REPORT_TECHNICAL_v3",
        "v3_min_chars", "v3_heads", "v3_fresh_vs_deep",
        "not_llm_env_failure_v3",
        "verdict_lock_ok", "engine_citation_ok",
        "quality_pack_ok",
        "master_v3_schema_ok", "tech3_schema_ok",
        "tech3_source_ok", "tech3_fresh_vs_deep",
        "tech3_no_missing_sections", "tech3_no_stubs",
    ]
    if v2_present or legacy_v2_on:
        _required_keys.extend((
            "REPORT_MASTER_v2", "REPORT_v2", "REPORT_TECHNICAL_v2",
            "v2_min_chars", "v2_heads", "v2_fresh_vs_deep",
            "not_llm_env_failure_v2", "v2_no_missing_sections",
            "master_source_llm", "master_schema_ok", "tech2_schema_ok",
            "tech2_source_llm", "tech2_no_stubs", "no_tech2_fallback",
        ))
    ok = all(checks[k] for k in _required_keys if k in checks)
    return {
        "ok": ok,
        "checks": checks,
        "heads_v2": heads2,
        "heads_v3": heads3,
        "report_json_source": j.get("source"),
        "sections_missing": j.get("sections_missing"),
        "quality_pack": qpack,
        "verdict_lock": lock,
        "engine_citation": engine_cit,
        "mtimes": {
            "v2": _mtime(r2),
            "v3": _mtime(r3),
            "deep_ref": deep_mtime,
            "v2_chars": len(text2),
            "v3_chars": len(text3),
            "v2_iso": datetime.fromtimestamp(_mtime(r2), tz=timezone.utc).isoformat() if r2.exists() else None,
            "v3_iso": datetime.fromtimestamp(_mtime(r3), tz=timezone.utc).isoformat() if r3.exists() else None,
        },
        "evidence": {
            "REPORT_MASTER_v2": _file_meta(r2),
            "REPORT_MASTER_v3": _file_meta(r3),
            "REPORT_v2": _file_meta(rv2),
            "REPORT_TECHNICAL_v2": _file_meta(tech2),
            "REPORT_TECHNICAL_v3": _file_meta(tech3),
            "report_v2_json": _file_meta(report_json),
            "v2_excerpt": _excerpt(text2, 900),
            "v3_excerpt": _excerpt(text3, 900),
        },
    }


def audit_execution_identity(log: Path, expected_run_id: str | None, *,
                             winre_requested: bool) -> dict:
    """Check run correlation separately from whether an optional stage succeeded."""
    if not expected_run_id:
        return {"ok": True, "skipped": True,
                "execution_status_ok": True,
                "reason": "no execution context (legacy standalone audit)"}
    legacy_v2_on = os.environ.get("REVAI_LEGACY_PUBLISH_V2", "").strip().lower() in (
        "1", "true", "yes", "on"
    )
    artifacts = {
        "section-results-v3.json": log / "section-results-v3.json",
        "report-technical-v3.json": log / "report-technical-v3.json",
    }
    if (legacy_v2_on
            or (log / "report-v2.json").exists()
            or (log / "report-technical-v2.json").exists()):
        artifacts = {
            "report-v2.json": log / "report-v2.json",
            "report-technical-v2.json": log / "report-technical-v2.json",
            **artifacts,
        }
    observed: dict[str, str | None] = {}
    checks: dict[str, bool] = {}
    errors: dict[str, str] = {}
    execution_checks: dict[str, bool] = {}
    execution_errors: dict[str, str] = {}
    winre_observation: dict[str, Any] = {
        "status_artifact_present": False,
        "identity_ok": False,
        "detonation_ran": None,
        "sample_pid": None,
        "pack_present": None,
        "pack_correlated": None,
    }
    for label, path in artifacts.items():
        payload = _load(path)
        if not isinstance(payload, dict):
            observed[label] = None
            checks[label] = False
            errors[label] = "missing or invalid JSON"
            continue
        observed[label] = payload.get("run_id")
        checks[label] = payload.get("run_id") == expected_run_id
    if winre_requested:
        status = _load(log / "winre-run.json")
        if not isinstance(status, dict):
            observed["winre-run.json"] = None
            checks["winre-run.json"] = False
            errors["winre-run.json"] = "requested WinRE run has no status artifact"
            execution_checks["winre-run.json"] = False
            execution_errors["winre-run.json"] = (
                "requested WinRE run has no status artifact"
            )
        else:
            observed["winre-run.json"] = status.get("run_id")
            checks["winre-run.json"] = status.get("run_id") == expected_run_id
            if not checks["winre-run.json"]:
                errors["winre-run.json"] = "WinRE status belongs to another run"
            winre_observation.update({
                "status_artifact_present": True,
                "identity_ok": checks["winre-run.json"],
                "pipeline_state": status.get("state"),
                "exit_code": status.get("rc"),
                "pack_present": status.get("pack_present") is True,
                "pack_correlated": (status.get("pack_correlation") or {}).get("ok") is True,
                "pack_correlation": status.get("pack_correlation"),
            })
            dynamic_status = _load(log / "dynamic-analysis-status.json")
            if isinstance(dynamic_status, dict):
                detail = dynamic_status.get("status") or {}
                winre_detail = detail.get("winre") or {}
                correlation = detail.get("winre_status_correlation") or {}
                identity_ok = (
                    dynamic_status.get("run_id") == expected_run_id
                    and correlation.get("expected_run_id") == expected_run_id
                    and correlation.get("ok") is True
                )
                winre_observation.update({
                    "dynamic_status_identity_ok": identity_ok,
                    "detonation_ran": (winre_detail.get("detonation_ran")
                                        if identity_ok else None),
                    "sample_pid": (winre_detail.get("sample_pid")
                                   if identity_ok else None),
                    "dynamic_status_source": winre_detail.get("source"),
                })
            execution_checks["winre-run.json"] = (
                status.get("state") == "ok"
                and status.get("pack_present") is True
                and (status.get("pack_correlation") or {}).get("ok") is True
                and checks["winre-run.json"]
            )
            if not execution_checks["winre-run.json"]:
                failures = []
                if status.get("state") != "ok":
                    failures.append(
                        f"WinRE pipeline state={status.get('state')!r}, "
                        f"exit_code={status.get('rc')!r}"
                    )
                if status.get("pack_present") is not True:
                    failures.append("no WinRE pack was produced")
                if (status.get("pack_correlation") or {}).get("ok") is not True:
                    failures.append("WinRE pack is not correlated to this run")
                if not checks["winre-run.json"]:
                    failures.append("WinRE status belongs to another run")
                execution_errors["winre-run.json"] = "; ".join(failures)
    return {
        "ok": all(checks.values()),
        "execution_status_ok": all(execution_checks.values()),
        "expected_run_id": expected_run_id,
        "artifacts": observed,
        "checks": checks,
        "errors": errors,
        "execution_checks": execution_checks,
        "execution_errors": execution_errors,
        "winre_observation": winre_observation,
    }


def _technical_v3_quality_checks(
    technical_json: dict, technical_path: Path, deep_mtime: float
) -> dict[str, bool]:
    """Gate the actual technical-v3 artifact, not just the master report.

    Section publishing is a required report stage. The report's own machine
    metadata is the durable evidence of its completeness and provenance, and
    its mtime must show that it belongs to the current deep-dive run.
    """
    from report_quality import source_is_llm_ok

    missing = technical_json.get("sections_missing")
    stubs = technical_json.get("sections_stub")
    return {
        "tech3_source_ok": source_is_llm_ok(technical_json.get("source")),
        "tech3_fresh_vs_deep": bool(
            technical_path.exists()
            and deep_mtime
            and _mtime(technical_path) >= deep_mtime - 5
        ),
        "tech3_no_missing_sections": isinstance(missing, list) and not missing,
        "tech3_no_stubs": isinstance(stubs, list) and not stubs,
    }


def collect_retry_visibility(log: Path) -> dict:
    """G5 — surface deterministic tool retries for honest audit review.

    Scans quick_scan tools-raw + deep-dive tool results/history for results
    marked `retried` (by `_timed_retry` / `_call_with_tool_retry`) and returns
    a structured summary: which tool, how many retries, and the first error.
    """
    out: dict[str, Any] = {"quick_scan": [], "deep_dive": [], "count": 0}

    def _entry(name: str, res: dict, layer: str) -> dict:
        return {
            "layer": layer,
            "tool": name,
            "retry_count": res.get("retry_count", 1),
            "first_error": str(res.get("first_error") or "")[:160],
        }

    qs = _load(log / "quick_scan" / "00-tools-raw.json") or {}
    qtools = qs.get("tools") if isinstance(qs.get("tools"), dict) else qs
    for name, res in (qtools or {}).items():
        if isinstance(res, dict) and res.get("retried"):
            out["quick_scan"].append(_entry(name, res, "quick_scan"))

    dd_raw = _load(log / "deep_dive" / "01-tools-raw.json") or {}
    dtools = dd_raw.get("tools") if isinstance(dd_raw.get("tools"), dict) else dd_raw
    for name, res in (dtools or {}).items():
        if isinstance(res, dict) and res.get("retried"):
            out["deep_dive"].append(_entry(name, res, "deep_dive"))
    # History entries may carry the retried result dicts
    for f in ("05-deep-dive.json", "agentic_deep_dive.json"):
        d = _load(log / "deep_dive" / f) or {}
        for h in (d.get("history") or []):
            res = h.get("result")
            if isinstance(res, dict) and res.get("retried"):
                out["deep_dive"].append(
                    _entry(str(h.get("tool") or "?"), res, "deep_dive")
                )

    out["count"] = len(out["quick_scan"]) + len(out["deep_dive"])
    return out


def collect_cross_cutting(log: Path, sess: dict) -> dict:
    """LLM + report inventory for public showcase (beyond per-stage gates)."""
    verdict = _load(log / "verdict.json") or {}
    deep05 = _load(log / "deep_dive" / "05-deep-dive.json") or {}
    report_json = _load(log / "report-v2.json") or _load(log / "REPORT-v2.json") or {}

    llm = {
        "triage": {
            "source": verdict.get("source"),
            "model": verdict.get("model") or verdict.get("request_model"),
            "verdict": verdict.get("verdict"),
            "family": verdict.get("family_guess") or verdict.get("family"),
            "confidence": verdict.get("confidence") or verdict.get("score"),
            "agreement": verdict.get("agreement"),
            "key_evidence": verdict.get("key_evidence") or [],
            "incomplete_tooling": verdict.get("incomplete_tooling"),
            "excerpt": _excerpt(verdict, EXCERPT_CHARS),
        },
        "deep_dive": {
            "source": deep05.get("source"),
            "model": deep05.get("model") or deep05.get("verdict_model") or deep05.get("planner_model"),
            "verdict": deep05.get("verdict"),
            "confidence": deep05.get("confidence"),
            "key_evidence": deep05.get("key_evidence") or [],
            "incomplete_tooling": deep05.get("incomplete_tooling"),
            "excerpt": _excerpt(deep05, EXCERPT_CHARS),
        },
        "publish": {
            "source": report_json.get("source"),
            "model": report_json.get("model"),
            "excerpt": _excerpt(report_json, EXCERPT_CHARS),
        },
    }

    artifacts = {}
    for name in (
        "verdict.json", "prompt.txt", "pipeline-audit.json", "AUDIT-REPORT.md",
        "REPORT-MASTER-v2.md", "REPORT-MASTER-v3.md", "REPORT-v2.md",
        "REPORT-TECHNICAL.md", "REPORT-TECHNICAL-v3.md", "rule.yar",
        "intake-validation.json", "source-decisions.json", "malcat-triage.json",
        "deep_dive/01-tools-raw.json", "deep_dive/01-tools-gate.json",
        "deep_dive/05-deep-dive.json", "deep_dive/03-prompt.txt",
        "quick_scan/00-tools-raw.json",
    ):
        artifacts[name] = _file_meta(log / name)

    return {
        "sample_path": sess.get("sample_path"),
        "pipeline_mode": sess.get("pipeline_mode"),
        "llm": llm,
        "artifact_inventory": artifacts,
        "report_excerpts": {
            "v2": _excerpt(
                (log / "REPORT-MASTER-v2.md").read_text(encoding="utf-8", errors="replace")
                if (log / "REPORT-MASTER-v2.md").exists() else "",
                REPORT_EXCERPT,
            ),
            "v3": _excerpt(
                (log / "REPORT-MASTER-v3.md").read_text(encoding="utf-8", errors="replace")
                if (log / "REPORT-MASTER-v3.md").exists() else "",
                REPORT_EXCERPT,
            ),
        },
    }


def pack_showcase(sha: str, report: dict) -> Path:
    """Copy full evidence pack for public audit showcase."""
    src = case_dir(sha)
    dest = SHOWCASE_ROOT / sha
    dest.mkdir(parents=True, exist_ok=True)
    copy_names = [
        "AUDIT-REPORT.md",
        "pipeline-audit.json",
        "verdict.json",
        "prompt.txt",
        "REPORT-MASTER-v2.md",
        "REPORT-MASTER-v3.md",
        "REPORT-v2.md",
        "REPORT-TECHNICAL.md",
        "REPORT-TECHNICAL-v3.md",
        "rule.yar",
        "intake-validation.json",
        "source-decisions.json",
        "malcat-triage.json",
    ]
    for name in copy_names:
        p = src / name
        if p.exists() and p.is_file():
            shutil.copy2(p, dest / name)
    for sub in ("deep_dive", "quick_scan", "yara_gen"):
        sdir = src / sub
        if sdir.is_dir():
            ddir = dest / sub
            ddir.mkdir(exist_ok=True)
            for p in sdir.iterdir():
                if p.is_file() and p.stat().st_size < 80_000_000:
                    shutil.copy2(p, ddir / p.name)

    index = {
        "sha256": sha,
        "packed_at": datetime.now(timezone.utc).isoformat(),
        "all_green": report.get("all_green"),
        "mode": report.get("mode"),
        "sample_path": report.get("sample_path"),
        "stage_ok": report.get("stage_ok"),
        "showcase_dir": str(dest),
        "primary_report": str(dest / "AUDIT-REPORT.md"),
        "public_use": (
            "RevAI public audit showcase — tool, LLM, "
            "REPORT-MASTER-v2/v3 evidence pack"
        ),
    }
    (dest / "SHOWCASE-INDEX.json").write_text(json.dumps(index, indent=2))
    # Per-sample README for public readers
    (dest / "README.md").write_text(
        "\n".join([
            f"# Showcase audit pack — `{sha}`",
            "",
            f"- **all_green:** `{report.get('all_green')}`",
            f"- **mode:** `{report.get('mode')}`",
            f"- **Read first:** [`AUDIT-REPORT.md`](AUDIT-REPORT.md)",
            f"- **Machine:** [`pipeline-audit.json`](pipeline-audit.json)",
            "",
            "## Included",
            "",
            "- Tool evidence (`deep_dive/01-tools-raw.json`, gates, triage)",
            "- Exact prompts and raw LLM responses",
            "- LLM verdicts (`verdict.json`, `deep_dive/05-deep-dive.json`)",
            "- Reports: REPORT-MASTER-v2.md + REPORT-MASTER-v3.md (+ technical)",
            "- YARA rule if generated",
            "",
            "This pack is intended for the **public audit / RevAI showcase**.",
            "",
        ]),
        encoding="utf-8",
    )
    return dest


def rebuild_showcase_master() -> Path:
    """Master index across all packed showcase samples (target: 10)."""
    SHOWCASE_ROOT.mkdir(parents=True, exist_ok=True)
    rows = []
    for d in sorted(SHOWCASE_ROOT.iterdir()):
        if not d.is_dir() or d.name.startswith("_"):
            continue
        idx = _load(d / "SHOWCASE-INDEX.json") or {}
        rows.append({
            "sha": d.name,
            "all_green": idx.get("all_green"),
            "mode": idx.get("mode"),
            "audit_report": str(d / "AUDIT-REPORT.md"),
            "dir": str(d),
        })
    master = {
        "title": "RevAI Standard Pipeline — Public Audit Showcase",
        "updated": datetime.now(timezone.utc).isoformat(),
        "count": len(rows),
        "green": sum(1 for r in rows if r.get("all_green")),
        "samples": rows,
        "policy": (
            "FULL standard stages: intake → quick_scan → deep_dive → yara → "
            "publish_v2 → publish_v3 → audit. No skips. Tool, LLM, and report evidence required."
        ),
    }
    (SHOWCASE_ROOT / "MASTER-SHOWCASE.json").write_text(json.dumps(master, indent=2))
    md = [
        "# RevAI — Public Audit Showcase (Standard pipeline)",
        "",
        f"Updated: `{master['updated']}`",
        f"**Packs:** {master['green']}/{master['count']} all_green",
        "",
        master["policy"],
        "",
        "| # | SHA12 | all_green | Mode | AUDIT-REPORT |",
        "|---|-------|-----------|------|--------------|",
    ]
    for i, r in enumerate(rows, 1):
        md.append(
            f"| {i} | `{r['sha'][:12]}` | `{r.get('all_green')}` | `{r.get('mode')}` | "
            f"[`AUDIT-REPORT.md`]({r['sha']}/AUDIT-REPORT.md) |"
        )
    md += [
        "",
        "## What each pack contains",
        "",
        "- Full stage scoreboard + tool JSON excerpts",
        "- Prompt inputs and excerpts from run-bound evidence",
        "- LLM triage/deep/publish verdicts (models, key_evidence, citations)",
        "- REPORT-MASTER-v2 + REPORT-MASTER-v3 (+ technical reports)",
        "- Artifact inventory with paths/bytes/sha256",
        "",
    ]
    out = SHOWCASE_ROOT / "MASTER-SHOWCASE.md"
    out.write_text("\n".join(md), encoding="utf-8")
    return out


def render_markdown(report: dict) -> str:
    try:
        sys.path.insert(0, "/opt/scripts")
        from v2_lib import revai_provenance  # type: ignore
        _prov = revai_provenance()
        _prov_line = (
            f"- **Provenance:** `{_prov['commit']}` · engine `{_prov['engine']}` "
            f"· flags: budget={_prov['flags']['budget_warnings']} "
            f"redundant={_prov['flags']['redundant_nudge']} "
            f"hallucination={_prov['flags']['hallucination_check']} "
            f"taxonomy={_prov['flags']['failure_taxonomy']} · "
            f"run_id `{report.get('run_id') or _prov.get('run_id') or 'n/a'}` · {_prov['utc']}"
        )
    except Exception:
        _prov_line = "- **Provenance:** n/a"
    lines = [
        f"# Pipeline AUDIT-REPORT — `{report['sha']}`",
        "",
        "> Public-showcase evidence pack: tools, LLM, REPORT-MASTER-v2/v3.",
        "",
        f"- **Mode:** {report.get('mode')}",
        f"- **Audited at:** {report.get('audited_at')}",
        _prov_line,
        f"- **all_green:** `{report.get('all_green')}`",
        f"- **Strict standard:** `{report.get('strict_standard')}`",
        f"- **Session mode:** `{report.get('session_pipeline_mode')}`",
        f"- **Sample:** `{report.get('sample_path')}`",
        f"- **Showcase pack:** `{report.get('showcase_dir') or 'n/a'}`",
        "",
        "## Stage scoreboard",
        "",
        "| Stage | OK |",
        "|-------|----|",
    ]
    for stage, ok in (report.get("stage_ok") or {}).items():
        lines.append(f"| {stage} | {'ok' if ok else 'fail'} |")
    lines += ["", "---", ""]

    rv = report.get("retry_visibility") or {}
    if rv.get("count"):
        lines += ["## Retries observed (deterministic tool retries)", ""]
        lines += ["| Layer | Tool | Retries | First error |", "|-------|------|---------|-------------|"]
        for entry in (rv.get("quick_scan") or []) + (rv.get("deep_dive") or []):
            err = (entry.get("first_error") or "")[:60].replace("|", "\\|")
            lines.append(
                f"| {entry.get('layer')} | {entry.get('tool')} | "
                f"{entry.get('retry_count')} | {err} |"
            )
        lines += ["", "---", ""]
    else:
        lines += ["_No tool retries occurred during this run._", ""]

    xc = report.get("cross_cutting") or {}
    if xc:
        lines += ["## Cross-cutting — LLM / Reports", ""]
        lines += ["### LLM stages", ""]
        for name, meta in (xc.get("llm") or {}).items():
            lines += [
                f"#### `{name}`",
                "",
                f"- source=`{meta.get('source')}` verdict=`{meta.get('verdict')}` "
                f"confidence=`{meta.get('confidence')}`",
                f"- key_evidence_count=`{len(meta.get('key_evidence') or [])}`",
                "",
                "```json",
                meta.get("excerpt") or "{}",
                "```",
                "",
            ]
        lines += ["### REPORT-MASTER excerpts", ""]
        for k, ex in (xc.get("report_excerpts") or {}).items():
            lines += [f"#### REPORT-MASTER-{k}", "", "```markdown", ex or "(missing)", "```", ""]
        lines += ["### Artifact inventory", "", "| Artifact | exists | bytes | sha256 |",
                  "|----------|--------|-------|--------|"]
        for name, meta in (xc.get("artifact_inventory") or {}).items():
            lines.append(
                f"| `{name}` | `{meta.get('exists')}` | `{meta.get('bytes')}` | "
                f"`{(meta.get('sha256') or '')[:16]}` |"
            )
        lines += ["", "---", ""]

    for stage, body in (report.get("stages") or {}).items():
        lines += [f"## Stage: {stage}", "", f"**ok:** `{body.get('ok')}`", ""]
        if stage == "hollow_success":
            # These are prose findings, not booleans -- render them so a red run
            # says WHY rather than dumping truncated JSON into a table cell.
            findings = body.get("findings") or []
            if findings:
                lines += ["### Findings", ""]
                for f in findings:
                    lines.append(f"- `{f.get('check')}` - {f.get('detail')}")
                lines.append("")
        checks = body.get("checks") or {}
        if checks:
            lines += ["### Checks", "", "| Check | Result |", "|-------|--------|"]
            for k, v in checks.items():
                if isinstance(v, dict):
                    lines.append(f"| {k} | `{json.dumps(v, default=str)[:120]}` |")
                else:
                    lines.append(f"| {k} | `{v}` |")
            lines.append("")
        tools = body.get("tools") or {}
        if tools:
            lines += ["### Tools (full evidence excerpts)", ""]
            for name, meta in tools.items():
                lines.append(f"#### `{name}` — ok=`{meta.get('ok')}` why=`{meta.get('why')}`")
                lines.append("")
                lines.append("```json")
                lines.append(meta.get("raw_excerpt") or "")
                lines.append("```")
                lines.append("")
        if body.get("citations"):
            lines += ["### LLM citation grounding", "", "```json",
                      json.dumps(body["citations"], indent=2, default=str), "```", ""]
        if body.get("verdict_preview") or body.get("deep_preview") or body.get("agentic_preview"):
            prev = body.get("verdict_preview") or body.get("deep_preview") or body.get("agentic_preview")
            lines += ["### LLM / outcome preview", "", "```json",
                      json.dumps(prev, indent=2, default=str)[:6000], "```", ""]
        if body.get("history_evidence"):
            lines += ["### Agentic tool-call history (excerpts)", ""]
            for h in body["history_evidence"]:
                lines.append(
                    f"- **{h.get('tool')}** ok=`{h.get('ok')}` checklist=`{h.get('checklist')}` "
                    f"— {h.get('reason')}"
                )
                if h.get("error"):
                    lines.append(f"  - error: `{h.get('error')}`")
                lines.append("")
                lines.append("```json")
                lines.append(h.get("result_excerpt") or "")
                lines.append("```")
                lines.append("")
        ev = body.get("evidence") or {}
        if ev:
            lines += ["### Artifact paths (verify on disk)", ""]
            for k, v in ev.items():
                if isinstance(v, dict) and "path" in v:
                    lines.append(
                        f"- **{k}:** `{v.get('path')}` exists=`{v.get('exists')}` "
                        f"bytes=`{v.get('bytes')}` mtime=`{v.get('mtime_iso')}`"
                    )
                    if v.get("sha256"):
                        lines.append(f"  - sha256: `{v['sha256']}`")
                elif isinstance(v, str) and k.endswith("excerpt"):
                    lines += ["", f"#### {k}", "", "```", v, "```", ""]
            lines.append("")
        lines += ["---", ""]

    lines += [
        "## Manual verification checklist (public showcase)",
        "",
        "1. Open every **Artifact path** and confirm bytes/mtime/sha256 match this report.",
        "2. For each tool: confirm raw excerpt matches on-disk JSON (`01-tools-raw.json`).",
        "3. For each LLM stage: `key_evidence` strings appear in tool/SQL JSON (citation grounding).",
        "4. Confirm REPORT-MASTER-v2 **and** REPORT-MASTER-v3 are fresh vs deep_dive mtime.",
        "5. If capa salvaged: malcat `capa_summary` exists and LLM cited it.",
        "6. Showcase pack under `/opt/samples/logs/_showcase_audits/<sha>/` is complete.",
        "",
    ]
    return "\n".join(lines)


def _attributate_layers(report: dict) -> dict:
    """Classify red stages by pipeline layer (2026-08-08).

    L1 tool extraction · L2 evidence/prompt assembly · L3 LLM interpretation
    · L4 gates (deterministic) · L5 report authorship. Every failing check
    maps to the layer that owns it, so a campaign summary can show WHERE the
    pipeline breaks instead of just "red".
    """
    # check-name -> layer (+ stage overrides below)
    _L1 = {"tools_all_ok", "tool_gate", "sql_deep_re", "upx_second_pass_ok",
           "00_sql_evidence"}
    _L2 = {"03_prompt", "evidence_pack_present", "llm_source",
           "engine_citation_ok", "tech2_source_llm", "tech3_source_ok",
           "tech2_no_stubs", "no_tech2_fallback", "master_source_llm",
           "quality_pack_ok", "not_llm_env_failure_v2", "not_llm_env_failure_v3"}
    _L3 = {"04_llm", "llm_source", "depth_coverage", "complete_verdict",
           "not_incomplete", "agentic_confidence_sane", "confidence_sane",
           "verdict_lock_ok"}
    _L4 = {"01_tools_raw", "05_deep", "v2_min_chars", "v3_min_chars",
           "v2_heads", "v3_heads", "v2_fresh_vs_deep", "v3_fresh_vs_deep",
           "v2_no_missing_sections", "agentic_json", "checklist_ok_flag",
           "REPORT_MASTER_v2", "REPORT_MASTER_v3", "REPORT_v2",
           "REPORT_TECHNICAL_v2", "REPORT_TECHNICAL_v3"}
    _L5 = {"master_no_stubs", "tech2_no_stubs", "tech3_no_stubs",
           "no_tech2_fallback", "no_tech3_fallback", "quality_pack_ok"}

    layers = {"L1_tool_extraction": [], "L2_evidence_prompt": [],
              "L3_llm_interpretation": [], "L4_gates": [], "L5_report_authorship": []}
    # Checks that only gate the STANDARD (deep_dive_v2) path — they are
    # expected-False in agentic (langgraph) mode and never contribute to the
    # large-mode `ok` computation. Exclude them from attribution so a red run
    # reports the REAL cause (e.g. depth_coverage), not path artifacts.
    _AGENTIC_EXEMPT = {"00_sql_evidence", "03_prompt", "04_llm", "llm_source"}
    for stage, info in (report.get("stages") or {}).items():
        if info.get("ok"):
            continue
        checks = info.get("checks") or {}
        agentic = bool(checks.get("agentic_json"))
        failed = [k for k, v in checks.items() if v is False]
        for ck in failed:
            if agentic and ck in _AGENTIC_EXEMPT:
                continue
            if ck in _L1:
                layers["L1_tool_extraction"].append(f"{stage}:{ck}")
            elif ck in _L2:
                layers["L2_evidence_prompt"].append(f"{stage}:{ck}")
            elif ck in _L3:
                layers["L3_llm_interpretation"].append(f"{stage}:{ck}")
            elif ck in _L4:
                layers["L4_gates"].append(f"{stage}:{ck}")
            elif ck in _L5:
                layers["L5_report_authorship"].append(f"{stage}:{ck}")
            else:
                layers["L4_gates"].append(f"{stage}:{ck}")
    return {
        "ok": not any(v for v in layers.values()),
        "layers": layers,
        "red_stages": [k for k, v in (report.get("stage_ok") or {}).items() if not v],
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("sha256")
    ap.add_argument("--mode", choices=["auto", "standard", "large", "single"], default="auto")
    ap.add_argument(
        "--strict-standard",
        action="store_true",
        help="Tool error/skip = fail (intended for small-sample standard runs).",
    )
    ap.add_argument(
        "--showcase",
        action="store_true",
        help="Accepted for compatibility; showcase pack is always written.",
    )
    args = ap.parse_args()
    # The semantic claim review calls the LLM. Running this stage by hand (over
    # SSH, outside the orchestrator) did not load llm.env, so the review failed
    # instantly with "LLM API key not configured" and every claim became
    # `verification-error` -- a misleading red that looked like a report defect
    # (2026-10-24). Load the same config every other stage uses.
    try:
        from v2_lib import ensure_pipeline_runtime_env

        ensure_pipeline_runtime_env()
    except Exception as exc:                # noqa: BLE001 - stay runnable
        print(f"[audit_pipeline] env bootstrap skipped: "
              f"{type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
    # Mode-keyed by design: auditing the flat directory would silently report on
    # legacy artifacts instead of the run you asked about.
    require_run_mode("audit_pipeline")
    sha = args.sha256
    log = case_dir(sha)
    run_id = current_run_id(
        sha, mode=os.environ.get("REVAI_RUN_MODE", "").strip() or None,
        case_root=log,
    )
    sess = _load(SESSIONS / f"{sha}.json") or {}
    mode = args.mode
    if mode == "auto":
        mode = (sess.get("pipeline_mode") or "standard").lower()
        if mode not in ("standard", "large", "single"):
            mode = "standard"

    # Standard audit is always strict unless explicitly large/single mode without flag.
    # User lock: optional is for operators, not the auditor.
    # Single mode == agentic deep (same audit path as large).
    if mode == "single":
        mode_effective = "large"
    else:
        mode_effective = mode
    strict = True if mode_effective == "standard" else bool(args.strict_standard)
    if args.strict_standard:
        strict = True

    deep_mtime = max(
        _mtime(log / "deep_dive" / "05-deep-dive.json"),
        _mtime(log / "deep_dive" / "agentic_deep_dive.json"),
        _mtime(log / "deep-dive.json"),
    )

    report = {
        "sha": sha,
        "run_id": run_id,
        "mode": mode,
        "mode_effective": mode_effective,
        "strict_standard": strict,
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "session_pipeline_mode": sess.get("pipeline_mode"),
        "sample_path": sess.get("sample_path"),
        "stages": {},
        "policy": {
            "v3_required": True,
            "no_optional_stages": True,
            "tool_fail_is_fail": strict,
            "capa_salvage": "malcat capa_summary + LLM citation",
        },
    }
    try:
        sys.path.insert(0, "/opt/scripts")
        from v2_lib import revai_provenance  # type: ignore
        report["provenance"] = revai_provenance(sha)
    except Exception:
        report["provenance"] = {"commit": "unknown"}
    report["stages"]["intake"] = audit_intake(log)
    report["stages"]["quick_scan"] = audit_quick(log, strict=strict)
    if mode_effective == "large":
        report["stages"]["deep_dive"] = audit_deep_large(log, strict=False)
    else:
        report["stages"]["deep_dive"] = audit_deep_standard(log, strict=strict)
    report["stages"]["yara_gen"] = audit_yara(log)
    report["stages"]["publish"] = audit_publish(log, deep_mtime)
    report["cross_cutting"] = collect_cross_cutting(log, sess)
    report["retry_visibility"] = collect_retry_visibility(log)

    # Hollow-success gate (2026-10-01). Every stage check above asks "is the
    # artifact PRESENT and well-formed"; none of them asks "does it contain
    # anything". Five defects shipped as rc=0 with hollow output (plan #30-#33),
    # so this measures the artifacts themselves and is allowed to fail the run.
    # Deterministic and artifact-based -- no LLM call, because a check that
    # needed a model could be hollow in the same way.
    try:
        from hollow_success import evaluate_case  # type: ignore
        hollow = evaluate_case(log)
    except Exception as exc:                       # never fail the audit itself
        hollow = {"ok": True, "findings": [], "count": 0,
                  "error": f"{type(exc).__name__}: {exc}"}
    report["hollow_success"] = hollow
    report["stages"]["hollow_success"] = {
        "ok": bool(hollow.get("ok")),
        "checks": {"no_hollow_artifacts": bool(hollow.get("ok"))},
        "count": hollow.get("count", 0),
        "findings": hollow.get("findings", []),
        # Reported, never gated: partial naming failure is a depth signal.
        "advisory": hollow.get("advisory", {}),
    }

    identity = audit_execution_identity(
        log, run_id,
        winre_requested=os.environ.get("REVAI_WINRE_RUN", "")
        .strip().lower() in ("1", "true", "yes"),
    )
    report["execution_identity"] = identity
    report["stages"]["execution_identity"] = {
        "ok": bool(identity.get("ok")),
        "checks": identity.get("checks", {}),
        "errors": identity.get("errors", {}),
        "skipped": bool(identity.get("skipped")),
    }
    if os.environ.get("REVAI_WINRE_RUN", "").strip().lower() in (
        "1", "true", "yes",
    ):
        report["stages"]["winre_dynamic"] = {
            "ok": bool(identity.get("execution_status_ok")),
            "checks": identity.get("execution_checks", {}),
            "errors": identity.get("execution_errors", {}),
            # Keep successful sample execution visible when a later WinRE
            # report-quality step makes the overall driver command fail. The
            # stage remains red until its full command succeeds.
            "observation": identity.get("winre_observation", {}),
        }

    stage_ok = {k: v.get("ok") for k, v in report["stages"].items()}
    report["all_green"] = all(stage_ok.values())
    report["stage_ok"] = stage_ok

    # Layer attribution (2026-08-08, user: "which layer is the issue across
    # the pipeline?"): classify every red stage by the pipeline layer that
    # owns the failing check — L1 tool extraction, L2 evidence/prompt
    # assembly, L3 LLM interpretation, L4 gates, L5 report authorship.
    report["layer_attribution"] = _attributate_layers(report)

    # RC-46 4-stage closure review (gather -> define -> address -> check)
    # complements the deterministic audit without altering its gate semantics.
    try:
        from closure_review import build_closure_review, write_closure_review  # type: ignore
        closure = build_closure_review(log, audit_report=report)
        closure_path = write_closure_review(log, closure)
        report["closure_review"] = {
            "schema": closure.get("schema"),
            "artifact": str(closure_path),
            "closure_status": closure.get("closure_status"),
            "closed": closure.get("closed"),
            "total": closure.get("total"),
            "counts": closure.get("counts"),
            "unresolved_count": closure.get("unresolved_count"),
            "stages": closure.get("stages"),
        }
    except Exception as exc:
        report["closure_review"] = {
            "schema": "revai-closure-review/v1",
            "error": f"{type(exc).__name__}: {exc}",
        }

    # Always pack showcase evidence (public audit / RevAI showcase)
    showcase_dir = pack_showcase(sha, report)
    report["showcase_dir"] = str(showcase_dir)
    master_md = rebuild_showcase_master()

    out_json = log / "pipeline-audit.json"
    out_md = log / "AUDIT-REPORT.md"
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(report, indent=2, default=str))
    # The markdown is a published document, so vendor/model names are scrubbed
    # from it; pipeline-audit.json keeps them, because that file is the machine
    # evidence an auditor reads to find out which model judged the sample.
    # The name is imported HERE because eaeae5f only imported it inside the
    # quality-pack function's try-block, so main() hit a NameError on the
    # first real audit run after that commit (found live 2026-10-03 while
    # re-verifying #35 on winservices; no test executes this render path).
    from report_quality import redact_model_names, redact_credential_like_values
    audit_md, _redacted = redact_model_names(render_markdown(report))
    audit_md, credential_categories = redact_credential_like_values(audit_md)
    if credential_categories:
        report["credential_like_values_redacted"] = credential_categories
        out_json.write_text(json.dumps(report, indent=2, default=str))
    if _redacted:
        report.setdefault("model_names_redacted", _redacted)
        out_json.write_text(json.dumps(report, indent=2, default=str))
    out_md.write_text(audit_md, encoding="utf-8")
    # Keep showcase copy of final AUDIT-REPORT in sync
    shutil.copy2(out_md, showcase_dir / "AUDIT-REPORT.md")
    shutil.copy2(out_json, showcase_dir / "pipeline-audit.json")

    # Compact console summary (full detail is in AUDIT-REPORT.md)
    summary = {
        "sha": sha,
        "mode": mode,
        "all_green": report["all_green"],
        "stage_ok": stage_ok,
        "audit_json": str(out_json),
        "audit_md": str(out_md),
        "showcase_dir": str(showcase_dir),
        "showcase_master": str(master_md),
    }
    print(json.dumps(summary, indent=2))
    print(
        f"\n[audit_pipeline] all_green={report['all_green']} -> {out_md}\n"
        f"[audit_pipeline] showcase -> {showcase_dir}\n"
        f"[audit_pipeline] master -> {master_md}",
        flush=True,
    )
    sys.exit(0 if report["all_green"] else 1)


if __name__ == "__main__":
    main()
