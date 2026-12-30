"""revai/routes/samples.py — samples Flask Blueprint (v2.0.0)."""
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
    from revai.core.process_util import run_process_group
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
    from core.process_util import run_process_group
    from routes._ctx import (
        _FILE_READ_MAX,
        _SHA_RE,
        _llm_key_source,
        _mode_from_request,
        _read_llm_key,
        _session_pipeline_mode,
        _validate_sha_url_vars,
    )
    

bp = Blueprint("samples", __name__)

def _sample_display_name(sample_path: str, project_name: str, sha: str) -> str:
    base = Path(sample_path or "").name
    if base:
        return base
    if project_name:
        return project_name
    return sha[:12] + "…"


def _sample_group_name(sample_path: str, project_name: str) -> str:
    """Corpus family folder or project_name — navigation group key."""
    try:
        p = Path(sample_path or "")
        # /opt/samples/corpus/<family>/<sha>/<file>
        parts = p.parts
        if "corpus" in parts:
            i = parts.index("corpus")
            if i + 1 < len(parts):
                fam = parts[i + 1]
                if fam and fam.lower() not in ("corpus",):
                    return fam
    except Exception:
        pass
    return project_name or "ungrouped"


def _date_bucket(staged_at: str) -> str:
    if not staged_at:
        return "Older"
    try:
        # support Z / offset
        ts = staged_at.replace("Z", "+00:00")
        dt = datetime.fromisoformat(ts)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        days = (now.date() - dt.astimezone(timezone.utc).date()).days
        if days <= 0:
            return "Today"
        if days == 1:
            return "Yesterday"
        if days < 7:
            return "This week"
        if days < 30:
            return "This month"
        return "Older"
    except Exception:
        return "Older"


def _verdict_fields(sha: str) -> dict:
    """Lazy join verdict.json for case-card badges (best-effort).

    Mode-aware: prefer the most recently written verdict.json across
    ui/agentic/scripted mode dirs, falling back to the legacy flat dir.
    """
    out = {
        "verdict": "",
        "family_guess": "",
        "score": None,
    }
    candidates = [
        case_dir(sha, m, create=False) / "verdict.json" for m in ("ui", "agentic", "scripted")
    ]
    candidates.append(LOGS_DIR / sha / "verdict.json")
    existing = [p for p in candidates if p.is_file()]
    if not existing:
        return out
    vp = max(existing, key=lambda p: p.stat().st_mtime)
    try:
        v = json.loads(vp.read_text(encoding="utf-8", errors="replace"))
        out["verdict"] = (v.get("verdict") or "")[:40]
        out["family_guess"] = (v.get("family_guess") or "")[:60]
        sc = v.get("score", v.get("numeric_score"))
        out["score"] = sc
    except Exception:
        pass
    return out


def _sample_runtime_fields(sha: str) -> dict:
    """Read-only run_status + real pending HITL annotation count (zero mkdir)."""
    run_status = "staged"
    hitl_pending = 0
    populated: list[tuple[float, Path]] = []
    base = LOGS_DIR / sha
    if base.is_dir():
        for m in ("ui", "agentic", "scripted"):
            d = base / m
            if not d.is_dir():
                continue
            try:
                children = [c for c in d.iterdir() if not c.name.startswith(".")]
            except OSError:
                continue
            if children:
                newest = max((c.stat().st_mtime for c in children), default=0.0)
                populated.append((newest, d))
    if populated:
        mode_dir = max(populated, key=lambda x: x[0])[1]
        pa = mode_dir / "pipeline-audit.json"
        ot = mode_dir / "orchestrator_trace.json"
        if pa.is_file():
            try:
                audit_d = json.loads(pa.read_text(encoding="utf-8", errors="replace"))
                run_status = "complete" if audit_d.get("all_green") else "failed"
            except Exception:
                run_status = "failed"
        elif ot.is_file():
            try:
                tr = json.loads(ot.read_text(encoding="utf-8", errors="replace"))
                run_status = "complete" if tr.get("truly_green") else "failed"
            except Exception:
                run_status = "complete"
        for dd_rel in (mode_dir / "deep-dive.json", mode_dir / "deep_dive" / "05-deep-dive.json"):
            if dd_rel.is_file():
                try:
                    dd = json.loads(dd_rel.read_text(encoding="utf-8", errors="replace"))
                    anns = dd.get("function_annotations") or []
                    hitl_pending = sum(
                        1 for a in anns
                        if isinstance(a, dict)
                        and a.get("hitl_status") == "pending"
                    )
                except Exception:
                    pass
                break
    return {"run_status": run_status, "hitl_pending": hitl_pending}


def list_samples() -> list:
    out = []
    if not SESSIONS_DIR.exists():
        return out
    for sf in sorted(SESSIONS_DIR.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
        try:
            data = json.loads(sf.read_text())
            sha = data.get("sha256", sf.stem)
            ft = data.get("file_type", {})
            sample_path = data.get("sample_path", "")
            project_name = data.get("project_name", "")
            staged_at = data.get("staged_at", "")
            vf = _verdict_fields(sha)
            rf = _sample_runtime_fields(sha)
            out.append({
                "sha256": sha,
                "sha_short": sha[:12],
                "session_id": data.get("session_id", ""),
                "project_name": project_name,
                "display_name": _sample_display_name(sample_path, project_name, sha),
                "group": _sample_group_name(sample_path, project_name),
                "date_bucket": _date_bucket(staged_at),
                "file_type": ft.get("format", "?"),
                "os": ft.get("os", "?"),
                "arch": ft.get("arch", "?"),
                "bits": ft.get("bits", 0),
                "gpr_path": data.get("gpr_path", ""),
                "staged_at": staged_at,
                "sample_path": sample_path,
                "pipeline_mode": data.get("pipeline_mode") or "",
                "pipeline_mode_reasons": data.get("pipeline_mode_reasons") or [],
                "verdict": vf["verdict"],
                "family_guess": vf["family_guess"],
                "score": vf["score"],
                "run_status": rf["run_status"],
                "hitl_pending": rf["hitl_pending"],
            })
        except Exception as e:
            out.append({"sha256": sf.stem, "sha_short": sf.stem[:12], "display_name": sf.stem[:12],
                        "group": "error", "date_bucket": "Older", "error": str(e)})
    return out


JSON_QUERY_PRESETS = [
    {"id": "verdict_surface", "label": "Verdict surface", "path": "verdict.json",
     "expr": "verdict,score,family_guess,agreement,source,model"},
    {"id": "capa_rules", "label": "capa top rules", "path": "quick_scan/00-tools-raw.json",
     "expr": "capa.engine,capa.rule_count,capa.top_rules"},
    {"id": "yara_matches", "label": "YARA matches", "path": "quick_scan/00-tools-raw.json",
     "expr": "yara.matches"},
    {"id": "malcat_sections", "label": "Malcat sections", "path": "quick_scan/00-tools-raw.json",
     "expr": "malcat.file_summary"},
    {"id": "malcat_high_strings", "label": "Malcat strings (all)", "path": "quick_scan/00-tools-raw.json",
     "expr": "malcat.views.strings"},
    {"id": "pe_imports", "label": "PE imports/signals", "path": "quick_scan/00-tools-raw.json",
     "expr": "pe_imports"},
    {"id": "upx", "label": "UPX unpack", "path": "deep_dive/01-tools-raw.json",
     "expr": "upx"},
    {"id": "r2_entry", "label": "r2 disassembly map keys", "path": "deep_dive/01-tools-raw.json",
     "expr": "r2_decomp"},
    {"id": "speakeasy", "label": "Speakeasy summary", "path": "deep_dive/01-tools-raw.json",
     "expr": "speakeasy"},
    {"id": "lief", "label": "LIEF binary structure", "path": "deep_dive/01-tools-raw.json",
     "expr": "lief"},
    {"id": "diec", "label": "Packer/compiler/language (DIE)", "path": "deep_dive/01-tools-raw.json",
     "expr": "diec"},
    {"id": "findcrypt", "label": "Crypto constants (FindCrypt)", "path": "deep_dive/01-tools-raw.json",
     "expr": "findcrypt"},
    {"id": "goresym", "label": "Go symbol recovery", "path": "deep_dive/01-tools-raw.json",
     "expr": "goresym"},
    {"id": "rift", "label": "Rust metadata", "path": "deep_dive/01-tools-raw.json",
     "expr": "rift"},
    {"id": "ilspy", "label": ".NET C# decompile", "path": "deep_dive/01-tools-raw.json",
     "expr": "ilspy"},
    {"id": "pdfid", "label": "PDF structure", "path": "deep_dive/01-tools-raw.json",
     "expr": "pdfid"},
    {"id": "shellcode", "label": "Shellcode extraction", "path": "deep_dive/01-tools-raw.json",
     "expr": "shellcode"},
    {"id": "elf", "label": "ELF structure", "path": "deep_dive/01-tools-raw.json",
     "expr": "elf"},
    {"id": "deep_key_evidence", "label": "Deep key_evidence", "path": "deep_dive/05-deep-dive.json",
     "expr": "key_evidence,summary,behaviors,iocs"},
    {"id": "sql_labels", "label": "SQL evidence labels", "path": "deep_dive/00-sql-evidence.json",
     "expr": ""},
]


def _json_path_get(data, expr: str):
    """Safe dotted-path extractor. Comma = multi-key object. Empty = whole doc."""
    expr = (expr or "").strip()
    if not expr:
        return data
    if "," in expr:
        out = {}
        for part in expr.split(","):
            part = part.strip()
            if not part:
                continue
            out[part.split(".")[-1] if "." not in part else part] = _json_path_get(data, part)
        return out
    cur = data
    for key in expr.split("."):
        if isinstance(cur, dict) and key in cur:
            cur = cur[key]
        else:
            return None
    return cur


def list_json_artifacts(sha: str, mode: str | None = None) -> list:
    """JSON files under logs/<sha>/<mode> suitable for Raw Audit."""
    base = case_dir(sha, mode or "ui", create=False)
    out = []
    if not base.exists():
        return out
    for item in sorted(base.rglob("*.json")):
        if not item.is_file() or item.name.startswith("."):
            continue
        rel = str(item.relative_to(base)).replace("\\", "/")
        out.append({
            "path": rel,
            "size": item.stat().st_size,
            "mtime": item.stat().st_mtime,
        })
    return out


def list_browser_dirs() -> list:
    # Browser shows only incoming / drop directories for staging.
    # Staged samples already live in /opt/samples/corpus but are managed via
    # /opt/samples/sessions/*.json; exposing corpus here creates a conflict
    # because users try to stage already-copied files instead of using the dropbox.
    candidates = [
        Path("/opt/samples/incoming/user-drop"),
        Path("/opt/samples/incoming/manual-drop"),
        Path("/opt/samples/incoming/cadre-push"),
        Path("/opt/samples/incoming/vr-hunt-pull"),
        Path("/opt/samples/sources/mta"),
        Path("/home/remnux/Desktop"),
        Path("/tmp"),
    ]
    out = []
    for d in candidates:
        if d.exists() and d.is_dir():
            try:
                files = sorted(d.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))[:80]
                out.append({
                    "path": str(d),
                    "n_files": sum(1 for _ in d.iterdir()),
                    "files": [
                        {"name": f.name, "is_dir": f.is_dir(),
                         "size": f.stat().st_size if f.is_file() else 0}
                        for f in files
                    ],
                })
            except Exception:
                pass
    return out


def get_upload_instructions() -> dict:
    return {
        "dropbox": "/opt/samples/incoming/user-drop",
        "commands": {
            "windows_powershell": "scp -i $env:USERPROFILE\\.ssh\\<your-ssh-key> C:\\path\\to\\sample.exe remnux@<remnux-ip>:/opt/samples/incoming/user-drop/",
            "windows_cmd": "scp -i %USERPROFILE%\\.ssh\\<your-ssh-key> C:\\path\\to\\sample.exe remnux@<remnux-ip>:/opt/samples/incoming/user-drop/",
            "linux_mac": "scp -i ~/.ssh/<your-ssh-key> /path/to/sample.exe remnux@<remnux-ip>:/opt/samples/incoming/user-drop/",
        },
        "note": "Upload malware via SCP to the dropbox, then click Stage in this UI. No browser upload is supported for safety.",
    }


def stage_sample(src_path: str, family: str = "unknown") -> dict:
    """Stage a file: copy to /opt/samples/corpus/<family>/<sha>/ + run intake.

    Delegates to intake_v2.py so the session.json gets a real
    gpr_path and ida_db_path (not stubs). Runs synchronously
    because the UI expects to see a fully-staged sample.

    timeout=1800s (30 min): analyzeHeadless + idasql -w can take
    a long time on large samples. The timeout prevents the HTTP
    request from hanging forever if intake hangs. Progress is
    written to /opt/samples/logs/<sha>/intake-progress.json so
    the UI can poll it via /api/intake-progress/<sha>.
    """
    if not stage_path_allowed(src_path):
        allowed = ", ".join(str(r) for r in STAGE_ALLOWED_ROOTS)
        return {"ok": False, "error": f"src_path outside allowed staging roots ({allowed})"}
    src = Path(src_path)
    if not src.exists() or not src.is_file():
        return {"ok": False, "error": f"file not found: {src_path}"}
    family_clean = "".join(c for c in family if c.isalnum() or c in "._-") or "unknown"
    # Compute SHA first so we know the progress file path
    h = hashlib.sha256()
    with open(src, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    sha = h.hexdigest()
    # Initialize progress file via single source of truth run_mode_for()
    _mode = run_mode_for(sha)
    prog_dir = case_dir(sha, mode=_mode)
    prog_dir.mkdir(parents=True, exist_ok=True)
    prog_path = prog_dir / "intake-progress.json"
    prog_path.write_text(json.dumps({
        "sha": sha, "stage": "starting", "pct": 0,
        "started_at": datetime.now(timezone.utc).isoformat(),
        "msg": "launching intake_v2.py",
    }))
    # Delegate to intake_v2.py so Ghidra + IDA bootstrap actually runs.
    intake_env = {**os.environ, "REVAI_RUN_MODE": run_mode_for(sha)}
    try:
        proc = run_process_group(
            ["python3", str(SCRIPTS_DIR / "intake_v2.py"),
             str(src), "--project-name", family_clean],
            timeout=1800, capture_output=True, text=True,
            cwd="/opt/scripts", env=intake_env,
        )
    except subprocess.TimeoutExpired:
        prog_path.write_text(json.dumps({
            "sha": sha, "stage": "timeout", "pct": 100,
            "started_at": datetime.now(timezone.utc).isoformat(),
            "msg": "intake_v2.py exceeded 1800s timeout",
        }))
        return {"ok": False, "error": "intake_v2.py exceeded 1800s timeout"}
    prog_path.write_text(json.dumps({
        "sha": sha, "stage": "done" if proc.returncode == 0 else "failed",
        "pct": 100, "returncode": proc.returncode,
        "stdout_tail": proc.stdout[-500:],
        "stderr_tail": proc.stderr[-500:],
    }))
    if proc.returncode != 0:
        return {"ok": False, "error": f"intake_v2.py failed rc={proc.returncode}",
                "stderr": proc.stderr[-500:], "stdout": proc.stdout[-500:]}
    sess_path = SESSIONS_DIR / f"{sha}.json"
    if not sess_path.exists():
        return {"ok": False, "error": f"intake_v2.py succeeded but session.json missing: {sess_path}"}
    sess = json.loads(sess_path.read_text())
    return {"ok": True, "sha256": sha, "family": family_clean,
            "project_name": family_clean, "sample_path": sess.get("sample_path", ""),
            "file_type": sess.get("file_type", {}),
            "session_id": sess.get("session_id", ""),
            "gpr_path": sess.get("gpr_path", ""),
            "ida_db_path": sess.get("ida_db_path", "")}


@bp.route("/api/intake-progress/<sha>")
def api_intake_progress(sha):
    """Return the latest intake progress for a sample (UI polling endpoint)."""
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    p = case_dir(sha, _mode_from_request() or "ui", create=False) / "intake-progress.json"
    if not p.exists():
        return jsonify({"stage": "none", "pct": 0, "msg": "no intake started"})
    try:
        return jsonify(json.loads(p.read_text()))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@bp.route("/api/samples")
def api_samples():
    return jsonify(list_samples())


@bp.route("/api/json-presets")
def api_json_presets():
    """Preset queries for Raw Audit pane (V5.17)."""
    return jsonify(JSON_QUERY_PRESETS)


@bp.route("/api/json-files/<sha>")
def api_json_files(sha):
    if not re.fullmatch(r"[0-9a-fA-F]{64}", sha or ""):
        return jsonify({"error": "invalid sha"}), 400
    return jsonify(list_json_artifacts(sha))


@bp.route("/api/json-query/<sha>", methods=["POST"])
def api_json_query(sha):
    """Run a sandboxed dotted-path query against a stage JSON file (V5.17)."""
    if not re.fullmatch(r"[0-9a-fA-F]{64}", sha or ""):
        return jsonify({"error": "invalid sha"}), 400
    data = request.get_json(force=True, silent=True) or {}
    rel = (data.get("path") or "").strip().replace("\\", "/")
    expr = (data.get("expr") or "").strip()
    if not rel or ".." in rel or rel.startswith("/"):
        return jsonify({"error": "invalid path"}), 400
    p = resolve_file_path(sha, rel)
    if not p or not p.exists():
        return jsonify({"error": f"file not found: {rel}"}), 404
    if p.suffix.lower() != ".json":
        return jsonify({"error": "only .json files supported"}), 400
    # Size cap ~25 MB
    if p.stat().st_size > 25 * 1024 * 1024:
        return jsonify({"error": "file too large (>25MB)"}), 413
    try:
        blob = json.loads(p.read_text(encoding="utf-8", errors="replace"))
    except Exception as e:
        return jsonify({"error": f"json parse failed: {e}"}), 400
    try:
        result = _json_path_get(blob, expr)
    except Exception as e:
        return jsonify({"error": f"query failed: {e}"}), 400
    text = json.dumps(result, indent=2, default=str)
    # Truncate huge results for UI
    truncated = False
    if len(text) > 2_000_000:
        text = text[:2_000_000] + "\n… [truncated]"
        truncated = True
    return jsonify({
        "ok": True,
        "path": rel,
        "expr": expr,
        "truncated": truncated,
        "result": result if not truncated else None,
        "result_text": text,
        "keys": list(blob.keys())[:80] if isinstance(blob, dict) else [],
    })


def _revai_version() -> str:
    try:
        from revai import __version__
        return str(__version__)
    except Exception:
        try:
            import re as _re
            pp = Path(__file__).resolve().parent.parent.parent / "pyproject.toml"
            if pp.is_file():
                m = _re.search(r'(?m)^version\s*=\s*"([^"]+)"', pp.read_text(encoding="utf-8", errors="replace"))
                if m:
                    return m.group(1)
        except Exception:
            pass
    return "4.0.0"


@bp.route("/api/pipeline-map")
def api_pipeline_map():
    """Describe the pipeline for the Console help/landing screens (SSoT: STAGES)."""
    cfg = load_config()
    return jsonify({
        "version": _revai_version(),
        "stages": [
            {
                "id": sid,
                "label": STAGE_INFO[sid][0],
                "script": Path(STAGE_INFO[sid][1]).name,
                "deps": STAGE_DEPS.get(sid, []),
                **(STAGE_DETAILS.get(sid) or {}),
            }
            for sid in STAGE_ORDER
        ],
        "gates": {
            "all_green": "audit_pipeline.py — every stage green in pipeline-audit.json",
            "depth_gate": "deep-dive summary addresses EVERY capability domain (evidence or explicit 'not observed') — an unmentioned domain fails the run",
            "quality_green": "report_quality.py — no deterministic fallbacks / narrative stubs",
            "truly_green": "all_green + quality_green + zero failed tools (the quality bar)",
        },
        "product_mode": cfg.get("product_mode") or DEFAULT_CONFIG["product_mode"],
        "planner_model": cfg.get("llm_model") or os.environ.get("REVAI_LLM_PLANNER_MODEL", ""),
        "dropbox": "/opt/samples/incoming/user-drop",
    })


@bp.route("/api/browse")
def api_browse():
    return jsonify({"dirs": list_browser_dirs(), "upload": get_upload_instructions()})


@bp.route("/api/stage", methods=["POST"])
def api_stage():
    data = request.get_json(force=True, silent=True) or {}
    src = data.get("src_path", "").strip()
    family = data.get("family", "unknown").strip() or "unknown"
    if not src:
        return jsonify({"ok": False, "error": "src_path required"}), 400
    result = stage_sample(src, family=family)
    return jsonify(result) if result.get("ok") else (jsonify(result), 400)


@bp.route("/api/graph")
def api_graph():
    """Deep-dive agent graph topology (Mermaid) plus its tool inventory.

    Topology only: the prebuilt ReAct graph is a two-node loop, so this shows
    what executes, not what the model decides. Fail-open.
    """
    sys.path.insert(0, str(SCRIPTS_DIR))
    try:
        from agentic_langgraph import agent_graph_mermaid
        return jsonify(agent_graph_mermaid())
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)})

