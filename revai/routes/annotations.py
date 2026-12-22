"""revai/routes/annotations.py — annotations Flask Blueprint (v2.0.0)."""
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
        _llm_key_source,
        _mode_from_request,
        _read_llm_key,
        _session_pipeline_mode,
        _validate_sha_url_vars,
    )
    

bp = Blueprint("annotations", __name__)

@bp.route("/api/annotate/<sha>")
def api_annotate_pending(sha):
    """Return the LLM-proposed function annotations from deep-dive.json.

    The analyst reviews these and calls /api/annotate/<sha>/apply to
    commit them (with snapshot for rollback).
    """
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    mode = _mode_from_request()
    dd_path = case_dir(sha, mode) / "deep-dive.json"
    if not dd_path.exists():
        dd_path = case_dir(sha, mode) / "deep_dive" / "05-deep-dive.json"
    if not dd_path.exists():
        return jsonify({"error": "deep-dive.json not found — run deep_dive first"}), 404
    try:
        dd = json.loads(dd_path.read_text())
    except json.JSONDecodeError:
        return jsonify({"error": "deep-dive.json is corrupted"}), 500

    annotations = dd.get("function_annotations") or []
    confidence = dd.get("confidence", 0)
    ghidra_result = dd.get("ghidra_annotations", {})

    # Also check if any snapshots exist for this sample
    snap_dir = case_dir(sha, mode) / "ghidra-snapshots"
    snapshots = []
    if snap_dir.exists():
        for d in sorted(snap_dir.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
            if d.is_dir():
                snapshots.append({
                    "snapshot_id": d.name.split("__")[-1] if "__" in d.name else d.name,
                    "path": str(d),
                    "size_bytes": sum(f.stat().st_size for f in d.rglob("*") if f.is_file()),
                })

    return jsonify({
        "sha": sha,
        "confidence": confidence,
        "auto_applied": ghidra_result.get("applied", False) if isinstance(ghidra_result, dict) else False,
        "skip_reason": ghidra_result.get("reason", "") if isinstance(ghidra_result, dict) else "",
        "annotations": annotations,
        "annotation_count": len(annotations),
        "snapshots": snapshots[:10],
    })


@bp.route("/api/annotate/<sha>/apply", methods=["POST"])
def api_annotate_apply(sha):
    """Apply LLM-suggested function renames + bookmarks to Ghidra.

    Reads the function_annotations from deep-dive.json (or from the
    request body if provided) and applies them via ghidra_sql_client.
    Always takes a snapshot first so the analyst can rollback.

    Optional JSON body:
      {"annotations": [{address, new_name, comment?}, ...]}
      If omitted, uses the annotations from deep-dive.json.
    """
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    mode = _mode_from_request()
    body = request.get_json(silent=True) or {}
    custom_annotations = body.get("annotations")

    if custom_annotations:
        annotations = custom_annotations
    else:
        dd_path = case_dir(sha, mode) / "deep-dive.json"
        if not dd_path.exists():
            dd_path = case_dir(sha, mode) / "deep_dive" / "05-deep-dive.json"
        if not dd_path.exists():
            return jsonify({"error": "deep-dive.json not found — run deep_dive first"}), 404
        dd = json.loads(dd_path.read_text())
        annotations = dd.get("function_annotations") or []

    if not annotations:
        return jsonify({"error": "no annotations to apply"}), 400

    try:
        sys.path.insert(0, str(SCRIPTS_DIR))
        from ghidra_sql_client import get_ghidra_sql_client
        client = get_ghidra_sql_client()
        renames = [
            {"address": int(a["address"]), "new_name": str(a["new_name"])}
            for a in annotations
            if "address" in a and "new_name" in a
        ]
        bookmarks = [
            {"address": int(a["address"]),
             "category": "LLM (manual apply)",
             "type": "Analysis",
             "comment": str(a.get("comment") or f"renamed to {a['new_name']}")}
            for a in annotations
            if "address" in a
        ]
        result = client.apply_pending(
            sha,
            {"renames": renames, "bookmarks": bookmarks},
            snapshot=True,
            dry_run=False,
        )
        return jsonify({
            "ok": result["ok"],
            "renames_applied": len([r for r in result.get("applied", []) if r.get("ok")]),
            "renames_failed": len(result.get("failed", [])),
            "snapshot": result.get("snapshot", {}).get("snapshot_id"),
            "failed_details": result.get("failed", [])[:5],
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@bp.route("/api/annotate/<sha>/rollback", methods=["POST"])
def api_annotate_rollback(sha):
    """Rollback the most recent Ghidra annotation (restore from snapshot).

    Optional JSON body: {"snapshot_id": "2026-07-03T16-23-54__annotate"}
    If omitted, uses the most recent snapshot.
    """
    body = request.get_json(silent=True) or {}
    snapshot_id = body.get("snapshot_id")

    try:
        sys.path.insert(0, str(SCRIPTS_DIR))
        from ghidra_sql_client import get_ghidra_sql_client
        client = get_ghidra_sql_client()
        result = client.rollback(sha, snapshot_id=snapshot_id)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@bp.route("/api/ida-annotate/<sha>")
def api_ida_annotate_pending(sha):
    """Return the LLM-proposed function annotations for IDA review.

    The IDA pathway runs locally on Remnux via idasql (no SSH).
    """
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    mode = _mode_from_request()
    dd_path = case_dir(sha, mode) / "deep-dive.json"
    if not dd_path.exists():
        dd_path = case_dir(sha, mode) / "deep_dive" / "05-deep-dive.json"
    if not dd_path.exists():
        return jsonify({"error": "deep-dive.json not found - run deep_dive first"}), 404
    try:
        dd = json.loads(dd_path.read_text())
    except json.JSONDecodeError:
        return jsonify({"error": "deep-dive.json is corrupted"}), 500

    annotations = dd.get("function_annotations") or []
    ida_result = dd.get("ida_annotations", {})

    # List IDA snapshots
    snap_dir = case_dir(sha, mode) / "ida-snapshots"
    snapshots = []
    if snap_dir.exists():
        for d in sorted(snap_dir.iterdir(),
                         key=lambda p: p.stat().st_mtime, reverse=True):
            if d.is_dir():
                snapshots.append({
                    "snapshot_id": d.name,
                    "path": str(d),
                    "size_bytes": sum(
                        f.stat().st_size for f in d.rglob("*")
                        if f.is_file()),
                })

    return jsonify({
        "sha": sha,
        "annotations": annotations,
        "annotation_count": len(annotations),
        "ida_annotations_status": ida_result,
        "snapshots": snapshots[:10],
    })


@bp.route("/api/ida-annotate/<sha>/apply", methods=["POST"])
def api_ida_annotate_apply(sha):
    """Apply LLM-suggested renames + bookmarks to IDA locally.

    Reads function_annotations from deep-dive.json (or from the
    request body if provided) and applies them via ida_sql_client.
    Always takes a snapshot first so the analyst can rollback.
    """
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    mode = _mode_from_request()
    body = request.get_json(silent=True) or {}
    custom_annotations = body.get("annotations")

    if custom_annotations:
        annotations = custom_annotations
    else:
        dd_path = case_dir(sha, mode) / "deep-dive.json"
        if not dd_path.exists():
            dd_path = case_dir(sha, mode) / "deep_dive" / "05-deep-dive.json"
        if not dd_path.exists():
            return jsonify({"error": "deep-dive.json not found"}), 404
        dd = json.loads(dd_path.read_text())
        annotations = dd.get("function_annotations") or []

    if not annotations:
        return jsonify({"error": "no annotations to apply"}), 400

    try:
        sys.path.insert(0, str(SCRIPTS_DIR))
        from ida_sql_client import get_ida_sql_client
        client = get_ida_sql_client()
        renames = [
            {"address": int(a["address"]),
             "new_name": str(a["new_name"])}
            for a in annotations
            if "address" in a and "new_name" in a
        ]
        bookmarks = [
            {"address": int(a["address"]),
             "comment": str(a.get("comment") or f"renamed to {a.get('new_name', '?')}")}
            for a in annotations
            if "address" in a
        ]
        result = client.apply_pending(
            sha,
            {"renames": renames, "bookmarks": bookmarks},
            snapshot=True,
            dry_run=False,
        )
        return jsonify({
            "ok": result["ok"],
            "engine": "ida",
            "renames_applied": len([
                r for r in result.get("applied", []) if r.get("ok")
            ]),
            "renames_failed": len(result.get("failed", [])),
            "snapshot": result.get("snapshot", {}).get("snapshot_id"),
            "failed_details": result.get("failed", [])[:5],
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@bp.route("/api/ida-annotate/<sha>/rollback", methods=["POST"])
def api_ida_annotate_rollback(sha):
    """Restore IDA from a snapshot (local idasql).

    Optional JSON body: {"snapshot_id": "2026-07-04T00-31-32__ida-annotate"}
    If omitted, uses the most recent snapshot.
    """
    body = request.get_json(silent=True) or {}
    snapshot_id = body.get("snapshot_id")

    try:
        sys.path.insert(0, str(SCRIPTS_DIR))
        from ida_sql_client import get_ida_sql_client
        client = get_ida_sql_client()
        result = client.rollback(sha, snapshot_id=snapshot_id)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


