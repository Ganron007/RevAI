"""revai/routes/stages.py — stages Flask Blueprint (v2.0.0)."""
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
    

bp = Blueprint("stages", __name__)

def _populated_modes(sha: str) -> tuple[list[str], str | None]:
    """Return `(modes, newest_default)` for non-empty mode dirs (zero mkdir)."""
    base = LOGS_DIR / sha
    modes: list[str] = []
    populated: list[tuple[float, str]] = []
    if base.is_dir():
        for d in sorted(base.iterdir()):
            if not d.is_dir() or d.name in (
                "deep_dive", "quick_scan", "publish", "correlate",
                "agentic_recovery", "ghidra-snapshots", "ida-snapshots",
            ):
                continue
            try:
                children = [c for c in d.iterdir() if not c.name.startswith(".")]
            except OSError:
                continue
            if not children:
                continue
            modes.append(d.name)
            try:
                newest = max(c.stat().st_mtime for c in children)
            except OSError:
                newest = 0.0
            populated.append((newest, d.name))
    default_mode = max(populated)[1] if populated else (modes[0] if modes else None)
    return modes, default_mode


@bp.route("/api/modes/<sha>")
def api_modes(sha):
    """List populated run modes (subdirectories with artifacts) for a sample."""
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    modes, default_mode = _populated_modes(sha)
    return jsonify({"sha": sha, "modes": modes, "default": default_mode})


@bp.route("/api/status/<sha>")
def api_status(sha):
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    mode = _mode_from_request()
    if not mode:
        _, mode = _populated_modes(sha)
    if not mode:
        if not (SESSIONS_DIR / f"{sha}.json").is_file() and not (LOGS_DIR / sha).is_dir():
            return jsonify({"error": "sample not found"}), 404
        return jsonify({
            "sha": sha,
            "mode": None,
            "stages": {s: {"status": "pending", "source": "none"} for s in STAGE_ORDER},
        })
    return jsonify(infer_pipeline_state(sha, mode))


@bp.route("/api/deps/<sha>")
def api_deps(sha):
    """Return stage dependency readiness for a sample."""
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    mode = _mode_from_request()
    state = load_pipeline_state(sha, mode)
    done = {
        s: ((state.get("stages") or {}).get(s) or {}).get("status") in ("done", "done-inferred")
        for s in STAGE_ORDER
    }
    out = {}
    for s in STAGE_ORDER:
        missing = [d for d in STAGE_DEPS[s] if not done.get(d)]
        out[s] = {"ready": not missing, "missing": missing, "done": done.get(s, False)}
    return jsonify(out)


@bp.route("/api/task/<task_id>")
def api_task(task_id):
    with tasks_lock:
        t = tasks.get(task_id)
    if t:
        out = dict(t)
        # SPA expects log_tail; keep log for legacy compatibility
        log = list(out.get("log") or [])
        out["log_tail"] = log[-120:]
        return jsonify(out)
    return jsonify({"error": "task not found"}), 404


@bp.route("/api/run/<sha>/<stage>", methods=["POST"])
def api_run(sha, stage):
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    if stage not in STAGE_INFO:
        return jsonify({"error": f"unknown stage: {stage}"}), 400
    samples = list_samples()
    s = next((x for x in samples if x.get("sha256") == sha), None)
    if not s:
        return jsonify({"error": f"sample not found: {sha}"}), 404
    sample_path = s.get("sample_path", "")
    task_id = run_stage(sha, stage, sample_path)
    return jsonify({"task_id": task_id, "sha": sha, "stage": stage,
                    "command": build_stage_command(stage, sha, sample_path)})


@bp.route("/api/run_all/<sha>", methods=["POST"])
def api_run_all(sha):
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    samples = list_samples()
    s = next((x for x in samples if x.get("sha256") == sha), None)
    if not s:
        return jsonify({"error": f"sample not found: {sha}"}), 404
    task_id = run_all_stages(sha, s.get("sample_path", ""))
    return jsonify({"task_id": task_id, "sha": sha})


@bp.route("/api/reset/<sha>", methods=["POST"])
def api_reset(sha):
    """Delete all stage outputs and logs for a sample, but keep the staged
    corpus file and session.json so the user can re-run from scratch.
    """
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    samples = list_samples()
    s = next((x for x in samples if x.get("sha256") == sha), None)
    if not s:
        return jsonify({"error": f"sample not found: {sha}"}), 404

    deleted: list[str] = []
    errors: list[str] = []

    # Remove the per-sample logs directory (stage outputs, reports, stage.logs).
    logs_root = LOGS_DIR.resolve()
    log_dir = (case_dir(sha, _mode_from_request() or "ui")).resolve()
    try:
        log_dir.relative_to(logs_root)
    except ValueError:
        return jsonify({"error": "refusing reset outside logs root"}), 400
    if log_dir.exists() and log_dir != logs_root:
        try:
            shutil.rmtree(log_dir)
            deleted.append(str(log_dir))
        except Exception as e:
            errors.append(f"could not remove {log_dir}: {e}")

    # Remove the pipeline status file so the UI shows all stages as pending.
    status_path = get_status_path(sha)
    if status_path.exists():
        try:
            status_path.unlink()
            deleted.append(str(status_path))
        except Exception as e:
            errors.append(f"could not remove {status_path}: {e}")

    # Clear any in-memory task state for this sample.
    with tasks_lock:
        for tid in list(tasks):
            if tasks[tid].get("sha") == sha:
                tasks.pop(tid, None)

    return jsonify({
        "ok": True,
        "sha": sha,
        "deleted": deleted,
        "errors": errors,
        "kept_session": str(SESSIONS_DIR / f"{sha}.json"),
        "kept_corpus": s.get("sample_path", ""),
    })

