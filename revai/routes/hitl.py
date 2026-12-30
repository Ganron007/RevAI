"""revai/routes/hitl.py — hitl Flask Blueprint (v2.0.0)."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from flask import Blueprint, Flask, Response, jsonify, redirect, render_template, request, send_from_directory

if __package__ and __package__.startswith("revai"):
    from revai.routes import _ctx
    from revai.routes._ctx import *  # noqa: F401,F403
    from revai.routes._ctx import (
        _FILE_READ_MAX,
        _SHA_RE,
        _case_dir_ro,
        _llm_key_source,
        _mode_from_request,
        _read_llm_key,
        _session_pipeline_mode,
        _validate_sha_url_vars,
    )
    
else:
    from routes import _ctx
    from routes._ctx import *  # noqa: F401,F403
    from routes._ctx import (
        _FILE_READ_MAX,
        _SHA_RE,
        _case_dir_ro,
        _llm_key_source,
        _mode_from_request,
        _read_llm_key,
        _session_pipeline_mode,
        _validate_sha_url_vars,
    )
    

bp = Blueprint("hitl", __name__)

HITL_2_CONFIDENCE_THRESHOLD = 50


CRITICAL_IMPACT_TAGS = {
    "airplane_safety", "medical_device", "industrial_control", "nuclear",
    "ransomware_active", "lateral_movement", "credential_dump",
}


def _collect_pending_annotations(annotations: list[dict]) -> list[dict]:
    """Return annotations that need human review (low confidence or critical).

    Returns REFERENCES to the original dicts (not copies) so the
    approve/reject endpoints can mutate them in-place before writing
    the file back.
    """
    pending = []
    for ann in annotations:
        if not isinstance(ann, dict):
            continue
        conf = int(ann.get("confidence") or 100)
        status = ann.get("hitl_status", "pending")
        tags = set(ann.get("tags") or [])
        hitl_required = conf < HITL_2_CONFIDENCE_THRESHOLD or bool(tags & CRITICAL_IMPACT_TAGS)
        if hitl_required and status == "pending":
            pending.append(ann)
    return pending


@bp.route("/api/hitl/<sha>/pending", methods=["GET"])
def api_hitl_pending(sha):
    """Return pending (low-confidence or critical) annotations from deep-dive.json.

    Annotations that already passed auto-apply (confidence >= 90) are
    excluded — they're already in Ghidra/IDA. This endpoint is for
    HITL review: the analyst sees what NEEDS review, not what's done.
    """
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    mode = _mode_from_request()
    dd_path = None
    _candidates = [mode] if mode else ["ui", "agentic", "scripted", None]
    for _m in _candidates:
        try:
            _base = _case_dir_ro(case_dir, sha, _m)
        except ValueError:
            continue
        for _rel in (_base / "deep-dive.json", _base / "deep_dive" / "05-deep-dive.json"):
            if _rel.exists():
                dd_path = _rel
                break
        if dd_path is not None:
            break
    if dd_path is None:
        base = LOGS_DIR / sha
        archived = sorted(
            p.name for p in base.iterdir()
            if p.is_dir() and any(p.name.startswith(f"{m}.") for m in ("agentic", "ui", "scripted"))
        ) if base.is_dir() else []
        if archived:
            return jsonify({
                "sha": sha,
                "archived": True,
                "archived_modes": archived,
                "overall_confidence": 0,
                "hitl_threshold": HITL_2_CONFIDENCE_THRESHOLD,
                "annotation_count": 0,
                "pending_count": 0,
                "pending": [],
            })
        if (SESSIONS_DIR / f"{sha}.json").is_file() or base.is_dir():
            return jsonify({
                "sha": sha,
                "ready": False,
                "note": "deep-dive.json not yet produced",
                "overall_confidence": 0,
                "hitl_threshold": HITL_2_CONFIDENCE_THRESHOLD,
                "annotation_count": 0,
                "pending_count": 0,
                "pending": [],
            })
        return jsonify({"error": "deep-dive.json not found", "pending": []}), 404
    try:
        dd = json.loads(dd_path.read_text())
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    annotations = dd.get("function_annotations") or []
    pending = _collect_pending_annotations(annotations)
    return jsonify({
        "sha": sha,
        "deep_dive": str(dd_path),
        "overall_confidence": dd.get("confidence", 0),
        "hitl_threshold": HITL_2_CONFIDENCE_THRESHOLD,
        "annotation_count": len(annotations),
        "pending_count": len(pending),
        "pending": pending,
    })


@bp.route("/api/hitl/<sha>/approve", methods=["POST"])
def api_hitl_approve(sha):
    """Approve a pending annotation: mark hitl_status=approved and apply to Ghidra+IDA.

    Optional JSON body: {"address": int, "new_name": str, "comment": str, "reviewer": str}
    If omitted, approves all pending annotations.
    """
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    mode = _mode_from_request()
    body = request.get_json(silent=True) or {}
    reviewer = body.get("reviewer", "manual")
    target_addr = body.get("address")
    dd_path = case_dir(sha, mode) / "deep-dive.json"
    if not dd_path.exists():
        dd_path = case_dir(sha, mode) / "deep_dive" / "05-deep-dive.json"
    if not dd_path.exists():
        return jsonify({"error": "deep-dive.json not found"}), 404
    dd = json.loads(dd_path.read_text())
    annotations = dd.get("function_annotations") or []
    pending = _collect_pending_annotations(annotations)
    to_approve = pending
    if target_addr is not None:
        to_approve = [a for a in pending if a.get("address") == target_addr]
    if not to_approve:
        return jsonify({"error": "no matching pending annotations", "approved": []}), 400
    # Mark as approved
    import time
    for a in to_approve:
        a["hitl_status"] = "approved"
        a["hitl_reviewer"] = reviewer
        a["hitl_ts"] = time.time()
    dd_path.write_text(json.dumps(dd, indent=2, default=str))
    # Apply to Ghidra + IDA (reuse the existing apply endpoints)
    renames = [{"address": int(a["address"]),
                "new_name": str(a["new_name"])}
               for a in to_approve if "address" in a and "new_name" in a]
    bookmarks = [{"address": int(a["address"]),
                  "category": "HITL-approved",
                  "type": "Analysis",
                  "comment": f"HITL approved by {reviewer}: {a.get('new_name', '?')}"}
                 for a in to_approve if "address" in a]
    ghidra_result = {"skipped": True, "reason": "no renames to apply"}
    ida_result = {"skipped": True, "reason": "no renames to apply"}
    if renames:
        try:
            from ghidra_sql_client import get_ghidra_sql_client
            gh = get_ghidra_sql_client()
            gh_apply = gh.apply_pending(sha, {"renames": renames, "bookmarks": bookmarks},
                                        snapshot=True, dry_run=False)
            ghidra_result = {"applied": True, "engine": "ghidra", "ok": gh_apply.get("ok")}
        except Exception as e:
            ghidra_result = {"applied": False, "engine": "ghidra", "error": str(e)}
        try:
            from ida_sql_client import get_ida_sql_client
            ida = get_ida_sql_client()
            ida_apply = ida.apply_pending(sha, {"renames": renames, "bookmarks": bookmarks},
                                          snapshot=True, dry_run=False)
            ida_result = {"applied": True, "engine": "ida", "ok": ida_apply.get("ok")}
        except Exception as e:
            ida_result = {"applied": False, "engine": "ida", "error": str(e)}
    return jsonify({
        "approved_count": len(to_approve),
        "ghidra": ghidra_result,
        "ida": ida_result,
    })


@bp.route("/api/hitl/<sha>/reject", methods=["POST"])
def api_hitl_reject(sha):
    """Reject a pending annotation: mark hitl_status=rejected (do NOT apply).

    Optional JSON body: {"address": int, "reason": str, "reviewer": str}
    If address is omitted, rejects all pending annotations.
    """
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    mode = _mode_from_request()
    body = request.get_json(silent=True) or {}
    reviewer = body.get("reviewer", "manual")
    reason = body.get("reason", "rejected by reviewer")
    target_addr = body.get("address")
    dd_path = case_dir(sha, mode) / "deep-dive.json"
    if not dd_path.exists():
        dd_path = case_dir(sha, mode) / "deep_dive" / "05-deep-dive.json"
    if not dd_path.exists():
        return jsonify({"error": "deep-dive.json not found"}), 404
    dd = json.loads(dd_path.read_text())
    annotations = dd.get("function_annotations") or []
    pending = _collect_pending_annotations(annotations)
    to_reject = pending
    if target_addr is not None:
        to_reject = [a for a in pending if a.get("address") == target_addr]
    if not to_reject:
        return jsonify({"error": "no matching pending annotations", "rejected": []}), 400
    import time
    for a in to_reject:
        a["hitl_status"] = "rejected"
        a["hitl_reviewer"] = reviewer
        a["hitl_ts"] = time.time()
        a["hitl_reject_reason"] = reason
    dd_path.write_text(json.dumps(dd, indent=2, default=str))
    return jsonify({"rejected_count": len(to_reject)})


@bp.route("/api/hitl/<sha>/critical", methods=["GET"])
def api_hitl_critical(sha):
    """Return critical findings (HITL #3) from deep-dive.json.

    A finding is critical if:
    - It has a critical-impact tag (ransomware_active, lateral_movement, etc.)
    - OR its name/comment contains a critical keyword
    - OR the LLM summary mentions critical malware capabilities
    """
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    mode = _mode_from_request()
    dd_path = case_dir(sha, mode) / "deep-dive.json"
    if not dd_path.exists():
        dd_path = case_dir(sha, mode) / "deep_dive" / "05-deep-dive.json"
    if not dd_path.exists():
        return jsonify({"error": "deep-dive.json not found", "critical": []}), 404
    try:
        dd = json.loads(dd_path.read_text())
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    sys.path.insert(0, str(SCRIPTS_DIR))
    sys.path.insert(0, "/opt/revai")
    # hitl-3-critical.py has hyphens; import via importlib from the RevAI home.
    import importlib.util
    _hitl_path = "/opt/revai/hitl/hitl-3-critical.py"
    spec = importlib.util.spec_from_file_location("hitl_3_critical", _hitl_path)
    if spec is None or spec.loader is None:
        return jsonify({"error": "failed to load hitl-3-critical.py"}), 500
    hitl3 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hitl3)
    annotations = dd.get("function_annotations") or []
    flagged = hitl3.collect_critical_annotations(annotations)
    summary = dd.get("summary", "")
    summary_kws = hitl3.find_critical_keywords(summary)
    return jsonify({
        "sha": sha,
        "deep_dive": str(dd_path),
        "summary_critical_keywords": summary_kws,
        "annotation_count": len(annotations),
        "critical_count": len(flagged),
        "critical": flagged,
    })

