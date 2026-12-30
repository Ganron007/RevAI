"""revai/routes/evidence.py — evidence Flask Blueprint (v2.0.0)."""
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
    

bp = Blueprint("evidence", __name__)

def _evidence_tree(sha: str, mode: str | None = None) -> list[dict]:
    """Full evidence file tree for a sample (logs + session.json)."""
    base = _case_dir_ro(case_dir, sha, mode)
    tree = []
    sess = SESSIONS_DIR / f"{sha}.json"
    if sess.exists():
        tree.append({
            "path": "session.json",
            "size": sess.stat().st_size,
            "stage": "session",
            "ext": "json",
            "mtime": sess.stat().st_mtime,
        })
    if not base.exists():
        return tree
    for item in sorted(base.rglob("*")):
        if item.is_file() and not item.name.startswith("."):
            rel = item.relative_to(base)
            rel_s = str(rel).replace("\\", "/")
            ext = item.suffix.lstrip(".") or "txt"
            parts = rel.parts
            if len(parts) > 1:
                stage = parts[0]
            else:
                stage = ROOT_FILE_STAGE_MAP.get(item.name, "root")
            tree.append({
                "path": rel_s,
                "size": item.stat().st_size,
                "stage": stage,
                "ext": ext,
                "mtime": item.stat().st_mtime,
            })
    return tree


_REPORT_ROOT_EXACT = {
    "AUDIT-REPORT.md": "audit",
    "EVIDENCE-BUNDLE.md": "bundle",
    "verdict.json": "verdict",
}


_REPORT_ROOT_PREFIXES = (
    ("REPORT-MASTER-", "master"),
    ("REPORT-TECHNICAL-", "technical"),
    ("REPORT-v", "report"),
    ("REPORT-", "report"),
)


_REPORT_INTERNAL_HINTS = (
    "prompt", "llm-raw", "llm_raw",
    "scorecard", "00-tools", "01-llm", "04-prompt", "05-llm",
)


def curated_reports(sha: str, mode: str | None = None, internals: bool = False) -> list[dict]:
    """Return analyst-facing publishables; prefer root copies over stage duplicates."""
    tree = _evidence_tree(sha, mode)
    by_name: dict[str, dict] = {}
    for f in tree:
        path = f["path"]
        name = path.rsplit("/", 1)[-1]
        # Stage publishers may use 02-REPORT-MASTER-v3.md — canonicalize
        m = re.match(r"^\d+-(REPORT-.+)$", name, re.I)
        canon = m.group(1) if m else name
        # Prefer root (no slash) over nested publish/correlate copies
        is_root = "/" not in path
        kind = None
        if canon in _REPORT_ROOT_EXACT or name in _REPORT_ROOT_EXACT:
            kind = _REPORT_ROOT_EXACT.get(canon) or _REPORT_ROOT_EXACT.get(name)
        else:
            for pref, k in _REPORT_ROOT_PREFIXES:
                if (canon.startswith(pref) or name.startswith(pref)) and name.endswith((".md", ".json", ".html")):
                    kind = k
                    break
        if not kind:
            continue
        key = canon
        prev = by_name.get(key)
        if prev is None or (is_root and "/" in prev["path"]):
            by_name[key] = {**f, "curated": True, "kind": kind, "canon_name": canon}

    out = sorted(by_name.values(), key=lambda x: (x.get("kind") or "", x["path"]))
    if internals:
        extras = []
        for f in tree:
            path = f["path"].lower()
            if any(h in path for h in _REPORT_INTERNAL_HINTS) or path.startswith("publish/") or path.startswith("correlate/"):
                if f["path"] not in {x["path"] for x in out}:
                    extras.append({**f, "curated": False, "kind": "internal"})
        out.extend(sorted(extras, key=lambda x: x["path"]))
    return out


@bp.route("/api/evidence/<sha>")
def api_evidence(sha):
    """Return the evidence file tree for a sample (logs + session.json)."""
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    mode = _mode_from_request()
    return jsonify(_evidence_tree(sha, mode))


@bp.route("/api/artifacts/<sha>/reports")
def api_artifacts_reports(sha):
    """Curated report catalog for the RevAI Console (Reports mode)."""
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    mode = _mode_from_request()
    internals = request.args.get("internals", "").lower() in ("1", "true", "yes")
    files = curated_reports(sha, mode=mode, internals=internals)
    return jsonify({"sha": sha, "mode": "reports", "internals": internals, "files": files})


@bp.route("/api/file/<sha>")
def api_file(sha):
    """Serve raw file content as text/plain."""
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    mode = _mode_from_request()
    rel_path = request.args.get("path", "")
    if not rel_path:
        return jsonify({"error": "path parameter required"}), 400
    p = resolve_file_path(sha, rel_path, mode)
    if not p:
        return jsonify({"error": f"file not found: {rel_path}"}), 404
    size = p.stat().st_size
    if size > _FILE_READ_MAX:
        return jsonify({"error": f"file too large ({size} bytes); use download"}), 413
    return Response(p.read_text(errors="replace"), mimetype="text/plain")


@bp.route("/api/download/<sha>")
def api_download(sha):
    """Download a file with its original filename as attachment."""
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    mode = _mode_from_request()
    rel_path = request.args.get("path", "")
    if not rel_path:
        return jsonify({"error": "path parameter required"}), 400
    p = resolve_file_path(sha, rel_path, mode)
    if not p:
        return jsonify({"error": f"file not found: {rel_path}"}), 404
    raw_name = request.args.get("name") or Path(rel_path).name
    safe = re.sub(r"[^\w.\-]+", "_", raw_name)[:180] or "download.bin"
    return Response(
        p.read_bytes(),
        mimetype="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{safe}"'},
    )


@bp.route("/api/render/<sha>")
def api_render(sha):
    """Return rendered HTML for markdown or JSON files."""
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    mode = _mode_from_request()
    rel_path = request.args.get("path", "")
    rtype = request.args.get("type", "")
    if not rel_path:
        return jsonify({"error": "path parameter required"}), 400
    p = resolve_file_path(sha, rel_path, mode)
    if not p:
        return jsonify({"error": f"file not found: {rel_path}"}), 404
    text = p.read_text(errors="replace")
    if rtype == "json":
        try:
            obj = json.loads(text)
            pretty = json.dumps(obj, indent=2, ensure_ascii=False)
        except Exception as e:
            return jsonify({"error": f"JSON parse error: {e}"}), 400
        return Response(pretty, mimetype="application/json")
    if rtype == "markdown":
        return Response(text, mimetype="text/markdown")
    return Response(text, mimetype="text/plain")

