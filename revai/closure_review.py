"""revai/closure_review.py — RC-46 4-stage closure review layer.

Complements `audit_pipeline.py` by organizing deterministic audit findings into
the 4-stage closure review pattern:

  1. gather  — collect findings from audit stages, hollow-success, quality pack,
               and execution-identity checks.
  2. define  — normalize each finding into a structured receipt with severity,
               source, summary, recovery hint, and an allowed disposition
               (accept | revise | reject | defer).
  3. address — apply any operator/analyst dispositions persisted in
               `closure-dispositions.json` (never silently clearing an
               unaddressed blocking finding).
  4. check   — verify completion: count dispositioned vs. unresolved items and
               compute `closure_status` ("clean" | "closed" | "open").

Stdlib only. Never mutates `pipeline-audit.json` or `audit.json`, never sets a
verdict, and never weakens an audit gate.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "revai-closure-review/v1"
CLOSURE_ARTIFACT = "closure-review.json"
DISPOSITIONS_FILE = "closure-dispositions.json"
DISPOSITIONS = ("accept", "revise", "reject", "defer")

# Matches audit_pipeline.py:982-989 — excluded from publish failure summaries
# only when legacy_v2_required is explicitly False (v3-only default runs).
_LEGACY_V2_PUBLISH_CHECKS = frozenset({
    "legacy_v2_required",
    "REPORT_MASTER_v2",
    "REPORT_v2",
    "REPORT_TECHNICAL_v2",
    "v2_min_chars",
    "v2_heads",
    "v2_fresh_vs_deep",
    "not_llm_env_failure_v2",
    "v2_no_missing_sections",
    "master_source_llm",
    "master_schema_ok",
    "tech2_schema_ok",
    "tech2_source_llm",
    "tech2_no_stubs",
    "no_tech2_fallback",
})


def _load_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _finding_id(source: str, summary: str) -> str:
    digest = hashlib.sha256(f"{source}|{summary}".encode("utf-8", errors="replace")).hexdigest()
    return f"cr-{digest[:12]}"


def gather_findings(case_dir: Path, audit_report: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Stage 1 (gather): collect deterministic findings from audit artifacts."""
    report = audit_report if isinstance(audit_report, dict) else _load_json(Path(case_dir) / "pipeline-audit.json")
    raw: list[dict[str, Any]] = []
    if not report:
        return raw

    stages = report.get("stages") or {}
    if isinstance(stages, dict):
        for stage_name, stage_data in stages.items():
            if not isinstance(stage_data, dict):
                continue
            if stage_data.get("ok") is False:
                checks = stage_data.get("checks") or {}
                if isinstance(checks, dict):
                    skip_legacy_v2 = (
                        stage_name == "publish"
                        and checks.get("legacy_v2_required") is False
                    )
                    failed_checks = [
                        k for k, v in checks.items()
                        if v is False and not (skip_legacy_v2 and k in _LEGACY_V2_PUBLISH_CHECKS)
                    ]
                else:
                    failed_checks = []
                errors = stage_data.get("errors") or {}
                summary = (
                    f"stage {stage_name} failed checks: {', '.join(failed_checks[:6])}"
                    if failed_checks
                    else f"stage {stage_name} reported ok=False"
                )
                if isinstance(errors, dict) and errors:
                    first_err = next(iter(errors.values()))
                    summary = f"{summary} ({str(first_err)[:120]})"
                raw.append({
                    "stage": str(stage_name),
                    "source": f"stages.{stage_name}",
                    "severity": "blocking",
                    "summary": summary,
                    "recovery_hint": f"Inspect stages.{stage_name} in pipeline-audit.json and re-run {stage_name}.",
                })

        pub = stages.get("publish") or {}
        qpack = pub.get("quality_pack") if isinstance(pub, dict) else None
        if isinstance(qpack, dict):
            for issue in (qpack.get("issues") or []):
                text = str(issue).strip()
                if not text:
                    continue
                raw.append({
                    "stage": "publish",
                    "source": "quality_pack.issues",
                    "severity": "blocking",
                    "summary": text[:240],
                    "recovery_hint": "Fix the underlying report/citation issue and re-run section_publisher.py.",
                })

    hollow = report.get("hollow_success") or {}
    if isinstance(hollow, dict):
        for item in (hollow.get("findings") or []):
            text = item.get("detail") or item.get("reason") or json.dumps(item, default=str) if isinstance(item, dict) else str(item)
            raw.append({
                "stage": "hollow_success",
                "source": "hollow_success.findings",
                "severity": "blocking",
                "summary": str(text)[:240],
                "recovery_hint": "Re-run the stage that emitted the hollow or empty artifact.",
            })

    identity = report.get("execution_identity") or {}
    if isinstance(identity, dict):
        errs = identity.get("errors") or {}
        if isinstance(errs, dict):
            for art, msg in errs.items():
                raw.append({
                    "stage": "execution_identity",
                    "source": f"execution_identity.errors.{art}",
                    "severity": "blocking",
                    "summary": f"{art}: {str(msg)[:180]}",
                    "recovery_hint": "Re-run the stale or mismatched artifact under the current run_id.",
                })

    # Deduplicate by (source, summary) while preserving deterministic order.
    seen: set[tuple[str, str]] = set()
    deduped: list[dict[str, Any]] = []
    for item in raw:
        key = (item["source"], item["summary"])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(item)
    return deduped


def define_findings(raw_findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Stage 2 (define): turn raw findings into structured receipts."""
    receipts: list[dict[str, Any]] = []
    for item in raw_findings:
        source = str(item.get("source") or "audit")
        summary = str(item.get("summary") or "").strip()
        severity = str(item.get("severity") or "advisory")
        if severity not in ("blocking", "advisory", "info"):
            severity = "advisory"
        default_disp = "revise" if severity == "blocking" else "accept"
        receipts.append({
            "id": _finding_id(source, summary),
            "stage": str(item.get("stage") or "unknown"),
            "source": source,
            "severity": severity,
            "summary": summary,
            "recovery_hint": str(item.get("recovery_hint") or ""),
            "disposition": default_disp,
            "disposition_source": "auto",
            "rationale": (
                "Blocking audit finding requires remediation before closure."
                if severity == "blocking"
                else "Advisory/info finding recorded for analyst awareness."
            ),
        })
    return receipts


def address_findings(
    receipts: list[dict[str, Any]],
    dispositions: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Stage 3 (address): apply explicit operator dispositions onto receipts."""
    overrides = dispositions if isinstance(dispositions, dict) else {}
    addressed: list[dict[str, Any]] = []
    for rec in receipts:
        item = dict(rec)
        ov = overrides.get(item["id"])
        if isinstance(ov, dict):
            disp = str(ov.get("disposition") or "").strip().lower()
            if disp in DISPOSITIONS:
                item["disposition"] = disp
                item["disposition_source"] = str(ov.get("by") or "analyst")
                if ov.get("rationale"):
                    item["rationale"] = str(ov["rationale"])[:400]
                if ov.get("at"):
                    item["disposition_at"] = str(ov["at"])
        addressed.append(item)
    return addressed


def check_completion(receipts: list[dict[str, Any]]) -> dict[str, Any]:
    """Stage 4 (check): verify disposition coverage and closure status."""
    counts = {d: 0 for d in DISPOSITIONS}
    invalid = 0
    blocking_open = 0
    for rec in receipts:
        disp = rec.get("disposition")
        if disp in counts:
            counts[disp] += 1
        else:
            invalid += 1
        if rec.get("severity") == "blocking" and disp == "revise":
            blocking_open += 1

    total = len(receipts)
    unresolved = counts["revise"] + invalid
    if total == 0:
        status = "clean"
        closed = True
    elif unresolved == 0 and blocking_open == 0:
        status = "closed"
        closed = True
    else:
        status = "open"
        closed = False

    return {
        "total": total,
        "counts": counts,
        "invalid_dispositions": invalid,
        "blocking_open": blocking_open,
        "unresolved_count": unresolved,
        "all_dispositioned": invalid == 0,
        "closed": closed,
        "closure_status": status,
    }


def build_closure_review(
    case_dir: Path,
    audit_report: dict[str, Any] | None = None,
    dispositions: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Execute all 4 RC-46 stages and return the full closure review object."""
    case_path = Path(case_dir)
    if dispositions is None:
        dispositions = _load_json(case_path / DISPOSITIONS_FILE)

    gathered = gather_findings(case_path, audit_report=audit_report)
    defined = define_findings(gathered)
    addressed = address_findings(defined, dispositions=dispositions)
    summary = check_completion(addressed)

    return {
        "schema": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "allowed_dispositions": list(DISPOSITIONS),
        "stages": {
            "gather": {"ok": True, "findings_collected": len(gathered)},
            "define": {"ok": True, "receipts_defined": len(defined)},
            "address": {
                "ok": True,
                "analyst_overrides": sum(
                    1 for r in addressed if r.get("disposition_source") != "auto"
                ),
            },
            "check": {
                "ok": bool(summary["closed"]),
                "closure_status": summary["closure_status"],
                "unresolved_count": summary["unresolved_count"],
                "blocking_open": summary["blocking_open"],
            },
        },
        **summary,
        "findings": addressed,
    }


def write_closure_review(case_dir: Path, review: dict[str, Any]) -> Path:
    """Persist `closure-review.json` inside `case_dir`."""
    out = Path(case_dir) / CLOSURE_ARTIFACT
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(review, indent=2, default=str) + "\n", encoding="utf-8")
    return out
