"""Shared pre-publish verdict reconciliation (agentic + scripted spines).

The deep-dive artifact is evidence consumed by both publishers. Mutating it
after publication makes the reports stale and fails the freshness audit, so
every publish entry point runs this idempotent step first.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any


def _case_dir(sha: str) -> Path:
    try:
        from revai.v2_lib import case_dir  # type: ignore
    except Exception:
        from v2_lib import case_dir  # type: ignore
    return case_dir(sha)


def _verdict_label(v: str) -> str:
    v = (v or "").strip().lower()
    if not v:
        return ""
    for tok in (
        "malware", "malicious", "suspicious", "clean", "benign", "legitimate",
        "unknown", "undetermined", "troj", "rat", "stealer", "dropper",
        "loader", "ransomware", "packed", "crypter", "backdoor", "worm",
        "miner", "banker", "spyware", "adware", "phishing", "spam", "pua",
        "keylogger", "infostealer", "reconnaissance", "apt",
    ):
        if tok in v:
            return tok
    return v.split()[0] if v.split() else ""


def verdicts(sha: str) -> dict[str, str]:
    qv = dv = ""
    try:
        p = _case_dir(sha) / "verdict.json"
        if p.exists():
            qv = str(json.loads(p.read_text()).get("verdict") or "").lower()
    except Exception:
        pass
    try:
        p = _case_dir(sha) / "deep_dive" / "05-deep-dive.json"
        if p.exists():
            dv = str(json.loads(p.read_text()).get("verdict") or "").lower()
    except Exception:
        pass
    ql, dl = _verdict_label(qv), _verdict_label(dv)
    return {
        "quick": qv,
        "deep": dv,
        "quick_label": ql,
        "deep_label": dl,
        "conflict": bool(ql and dl and ql != dl),
    }


def reconcile_deep_verdict(sha: str, *, hitl_enabled: bool = False) -> dict[str, Any]:
    """Persist the deterministic verdict reconciliation before report stages."""
    if hitl_enabled:
        return {"ok": True, "changed": False, "reason": "hitl_verdict_enabled",
                "hitl_stop": True}

    v = verdicts(sha)
    if not v.get("conflict"):
        return {"ok": True, "changed": False, "reason": "verdicts_aligned"}

    strict = {"malicious": 3, "suspicious": 2, "benign": 1}
    quick_label = v.get("quick_label") or ""
    deep_label = v.get("deep_label") or ""
    if strict.get(quick_label, 0) > strict.get(deep_label, 0):
        deep_path = _case_dir(sha) / "deep_dive" / "05-deep-dive.json"
        if not deep_path.is_file():
            return {"ok": False, "changed": False,
                    "reason": "deep_artifact_missing", "path": str(deep_path)}
        temporary: Path | None = None
        try:
            deep = json.loads(deep_path.read_text(encoding="utf-8"))
            if not isinstance(deep, dict):
                raise ValueError("deep artifact must contain a JSON object")
            deep["verdict"] = v["quick"]
            deep["verdict_reconciled"] = {
                "from": v["deep"],
                "to": v["quick"],
                "quick_label": quick_label,
                "reason": (
                    "Deterministic quick-triage evidence (capa/YARA/Malcat/imports) "
                    f"outranks the conflicting deep-dive label ({deep_label})."
                ),
            }
            prior_summary = str(deep.get("summary") or "")
            marker = f"[VERDICT RECONCILED: deep={deep_label} -> {quick_label}"
            if marker not in prior_summary:
                deep["summary"] = f"{prior_summary} {marker} from quick triage]".strip()
            temporary = deep_path.with_name(f".{deep_path.name}.{os.getpid()}.tmp")
            temporary.write_text(json.dumps(deep, indent=2, default=str), encoding="utf-8")
            os.replace(temporary, deep_path)
            return {
                "ok": True, "changed": True,
                "from": v["deep"], "to": v["quick"],
                "path": str(deep_path),
            }
        except Exception as exc:
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                except Exception:
                    pass
            return {"ok": False, "changed": False,
                    "reason": f"deep_artifact_reconciliation_failed:{type(exc).__name__}:{exc}",
                    "path": str(deep_path)}

    quick_path = _case_dir(sha) / "verdict.json"
    if not quick_path.is_file():
        return {"ok": False, "changed": False,
                "reason": "verdict_artifact_missing", "path": str(quick_path)}
    temporary = None
    try:
        quick_doc = json.loads(quick_path.read_text(encoding="utf-8"))
        if not isinstance(quick_doc, dict):
            raise ValueError("verdict.json must contain a JSON object")
        original_label = quick_doc.get("verdict")
        quick_doc["verdict"] = v["deep"]
        quick_doc["verdict_reconciled"] = {
            "from": original_label,
            "to": v["deep"],
            "deep_label": deep_label,
            "reason": (
                "Deep-dive behavioral evidence raised the triage label; the "
                "locked upstream verdict-of-record is persisted in verdict.json."
            ),
        }
        temporary = quick_path.with_name(f".{quick_path.name}.{os.getpid()}.tmp")
        temporary.write_text(json.dumps(quick_doc, indent=2, default=str), encoding="utf-8")
        os.replace(temporary, quick_path)
        return {
            "ok": True, "changed": True,
            "from": v["quick"], "to": v["deep"],
            "path": str(quick_path),
        }
    except Exception as exc:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except Exception:
                pass
        return {"ok": False, "changed": False,
                "reason": f"verdict_artifact_reconciliation_failed:{type(exc).__name__}:{exc}",
                "path": str(quick_path)}
