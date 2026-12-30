"""revai/routes/orchestrator.py — orchestrator Flask Blueprint (v2.0.0)."""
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
    from revai.core.process_util import run_process_group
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
    from revai.routes.samples import _verdict_fields, list_samples
    from revai.routes.settings import _settings_public
    from revai.routes.evidence import curated_reports
else:
    from core.process_util import run_process_group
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
    from routes.samples import _verdict_fields, list_samples
    from routes.settings import _settings_public
    from routes.evidence import curated_reports

bp = Blueprint("orchestrator", __name__)

@bp.route("/api/steer/<sha>", methods=["GET", "POST"])
def api_steer(sha):
    """L2 mid-run and L3 post-hoc steering: read or record analyst direction.

    GET returns the recorded history, latest note, and merged effective note.
    POST appends a note (level: L2-mid-run or L3-post-hoc) for the active or
    next stage run to consume via effective_steering_note().

    A note is context. It reaches the analysis through the same
    load_steering_notes() / effective_steering_note() path a pre-run note uses,
    so there is one implementation of "what direction was given" and it cannot
    differ between "before the first run" and "after it". It cannot set a verdict.
    """
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    # P1: resolve the SAME case directory the stage process will use.
    #
    # This handler used to call case_dir(sha) in the app process, which has no
    # REVAI_RUN_MODE -> logs/<sha>. The stage process gets REVAI_RUN_MODE=ui from
    # get_stage_env -> logs/<sha>/ui. A note recorded here appeared in the UI and
    # was then invisible to the re-run it was written for, because the two sides
    # disagreed about which directory is the case dir. Both were correct uses of
    # case_dir(), which is why no structural check caught it.
    #
    # get_stage_env already computes the mode a stage would run with; reuse that
    # instead of re-deriving it here, so the two cannot drift again.
    if request.method == "POST":
        case = case_dir(sha, mode=run_mode_for(sha))
    else:
        case = _case_dir_ro(case_dir, sha, run_mode_for(sha))
    allowed_levels = ("L2-mid-run", "L3-post-hoc")
    if request.method == "POST":
        body = request.get_json(silent=True) or {}
        note = str(body.get("note") or "").strip()
        level = str(body.get("level") or "L3-post-hoc").strip()
        if level not in allowed_levels:
            return jsonify({"error": f"invalid steering level: {level}"}), 400
        try:
            record = append_steering_note(case, note, level)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({
            "ok": True,
            "sha": sha,
            "record": record,
            "history": read_steering_history(case),
            "latest": latest_steering_note(case),
            "effective": effective_steering_note(case),
            "levels": list(allowed_levels),
        }), 201
    return jsonify({
        "sha": sha,
        "history": read_steering_history(case),
        "latest": latest_steering_note(case),
        "effective": effective_steering_note(case),
        "levels": list(allowed_levels),
    })


ORCH_TOOL_TO_STAGE = {
    "run_intake": "intake",
    "run_quick_scan": "quick_scan",
    "run_winre_dynamic": "winre_dynamic",
    "run_deep_dive_agentic": "deep_dive",
    "run_decoder_verify": "decoder_verify",
    "run_function_recovery": "function_recovery",
    "run_artifact_gen": "artifact_gen",
    "run_behavioural_model": "behavioural_model",
    "behavioural_model": "behavioural_model",
    "run_yara_gen": "yara_gen",
    "run_publish": "correlate",
    "run_section_publish": "correlate",
    "run_audit": "audit",
    "run_depth": "depth",
    "check_quality": "check_quality",
}


_orch_procs: dict[str, subprocess.Popen] = {}
_orch_procs_lock = threading.Lock()


def _tail_file(path: Path, max_lines: int = 200) -> list[str]:
    if not path.is_file():
        return []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        return lines[-max_lines:]
    except Exception:
        return []


def _deep_dive_progress(path: Path, max_entries: int = 60) -> list[dict]:
    """Tail the deep-dive progress stream (one JSON object per line)."""
    entries: list[dict] = []
    for line in _tail_file(path, max_entries):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if isinstance(obj, dict):
            entries.append(obj)
    return entries


def _orch_marker_lines(path: Path) -> list[str]:
    """Scan full orchestrator.log for progress markers (publish stdout is huge)."""
    if not path.is_file():
        return []
    markers: list[str] = []
    try:
        with path.open(encoding="utf-8", errors="replace") as fh:
            for line in fh:
                s = line.rstrip("\n")
                if (
                    s.startswith("=====")
                    or "[orchestrator] TOOL " in s
                    or ("[orchestrator] " in s and " rc=" in s)
                    or "check_quality ok=" in s
                    or "truly_green=" in s
                ):
                    markers.append(s)
    except Exception:
        return []
    return markers


def _parse_orch_progress(log_lines: list[str]) -> dict:
    """Derive current/completed tools from orchestrator.log or task stdout lines.

    Supports formats written across stage_orchestrator generations:
      stdout: [orchestrator] TOOL run_quick_scan (attempt 1): ...
              [orchestrator] TOOL run_quick_scan: ...
              [orchestrator] run_quick_scan rc=0 12s
      file:   ===== 2026-12-04T08:38:33Z run_intake ATTEMPT 1 CMD ...
              ===== 2026-07-24T04:20:54Z run_intake CMD ...
              ===== rc=0
    """
    tools: list[dict] = []
    current = None
    for line in log_lines:
        if "[orchestrator] TOOL " in line:
            m = re.search(r"TOOL\s+([^\s:(]+)", line)
            if m:
                name = m.group(1)
                current = {"tool": name, "stage": ORCH_TOOL_TO_STAGE.get(name), "status": "running"}
                tools.append(current)
        elif re.search(
            r"=====\s+\S+\s+(run_\w+|check_quality|behavioural_model)(?:\s+ATTEMPT\s+\d+)?\s+CMD\b",
            line,
        ):
            m = re.search(
                r"=====\s+\S+\s+(run_\w+|check_quality|behavioural_model)(?:\s+ATTEMPT\s+\d+)?\s+CMD\b",
                line,
            )
            name = m.group(1)
            current = {"tool": name, "stage": ORCH_TOOL_TO_STAGE.get(name), "status": "running"}
            tools.append(current)
        elif "[orchestrator] " in line and " rc=" in line:
            m = re.search(r"\[orchestrator\]\s+(\S+)\s+rc=(\-?\d+)", line)
            if m:
                name, rc = m.group(1), int(m.group(2))
                for t in reversed(tools):
                    if t["tool"] == name and t.get("status") == "running":
                        t["status"] = "done" if rc == 0 else "error"
                        t["rc"] = rc
                        break
                if current and current.get("tool") == name:
                    current = None
        elif re.match(r"=====\s+rc=(\-?\d+)\s*$", line.strip()):
            m = re.match(r"=====\s+rc=(\-?\d+)\s*$", line.strip())
            rc = int(m.group(1))
            if current and current.get("status") == "running":
                current["status"] = "done" if rc == 0 else "error"
                current["rc"] = rc
                current = None
            else:
                for t in reversed(tools):
                    if t.get("status") == "running":
                        t["status"] = "done" if rc == 0 else "error"
                        t["rc"] = rc
                        break
        elif "===== TIMEOUT" in line:
            if current and current.get("status") == "running":
                current["status"] = "error"
                current["rc"] = -1
                current["detail"] = "TIMEOUT"
                current = None
        elif "check_quality ok=" in line:
            m = re.search(r"check_quality ok=(\w+)", line)
            tools.append({
                "tool": "check_quality",
                "stage": None,
                "status": "done" if m and m.group(1) == "True" else "error",
                "detail": line.strip()[-200:],
            })
            current = None
        elif "truly_green=" in line:
            tools.append({"tool": "finalize", "status": "done", "detail": line.strip()[-240:]})
    running = next((t for t in reversed(tools) if t.get("status") == "running"), None)
    return {"tools": tools, "current": running}


def _load_json_safe(path: Path) -> dict:
    if not path.is_file():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return {}


def _sync_pipeline_from_orch(sha: str, progress: dict, mode: str | None = None) -> None:
    """Update pipeline-status.json so existing Pipeline tab reflects orch progress."""
    state = load_pipeline_state(sha, mode)
    stages = state.setdefault("stages", {})
    for t in progress.get("tools") or []:
        stage = t.get("stage")
        if not stage:
            continue
        st = t.get("status")
        if st == "running":
            stages[stage] = {
                **(stages.get(stage) or {}),
                "status": "running",
                "via": "orchestrator",
            }
        elif st == "done":
            stages[stage] = {
                **(stages.get(stage) or {}),
                "status": "done",
                "returncode": t.get("rc", 0),
                "via": "orchestrator",
            }
        elif st == "error":
            stages[stage] = {
                **(stages.get(stage) or {}),
                "status": "error",
                "returncode": t.get("rc", 1),
                "via": "orchestrator",
            }
    save_pipeline_state(sha, state, mode)


def _winre_live(sha: str, mode: str | None) -> dict:
    """WinRE live block: pack status + last detonation run + availability.

    Fail-open: any error degrades to the pack status alone (never breaks the
    Console).
    """
    try:
        base = dict(winre_dynamic_status(sha, mode))
    except Exception:
        base = {"pack_present": False}
    try:
        from winre_runner import availability, read_run_status

        base["run"] = read_run_status(sha, mode=mode)
        ok, reason = availability()
        base["available"] = {"ok": ok, "reason": reason}
    except Exception as e:
        base["run"] = None
        base["available"] = {"ok": False, "reason": f"winre_runner unavailable: {e}"}
    return base


def orch_live_payload(sha: str, mode: str | None = None) -> dict:
    sha_ok = require_sha(sha)
    if not sha_ok:
        return {"error": "invalid sha", "running": False}
    sha = sha_ok
    try:
        root = _case_dir_ro(case_dir, sha, mode)
    except ValueError:
        base = LOGS_DIR / sha
        archived = sorted(
            p.name for p in base.iterdir()
            if p.is_dir() and any(p.name.startswith(f"{m}.") for m in ("agentic", "ui", "scripted"))
        ) if base.is_dir() else []
        return {
            "sha": sha,
            "status": "archived" if archived else "none",
            "running": False,
            "archived": bool(archived),
            "archived_modes": archived,
            "current": None,
            "current_tool": None,
            "current_stage": None,
            "current_detail": None,
            "tools": [],
            "deep_dive_progress": [],
            "log_tail": [],
            "task_id": None,
            "task_status": None,
            "task_log_tail": [],
            "winre": {"enabled": False, "available": False, "pack_present": False},
            "truly_green": None,
            "quality_green": None,
            "all_green": None,
            "quality_issues": [],
            "quality_checks": {},
            "deep": {},
            "stages_run": [],
            "artifacts": {
                "orchestrator_log": False,
                "orchestrator_trace": False,
                "quality_gate": False,
            },
        }
    log_path = root / "orchestrator.log"
    log_lines = _tail_file(log_path, 400)
    progress = _parse_orch_progress(_orch_marker_lines(log_path) or log_lines)
    if progress.get("tools"):
        try:
            _sync_pipeline_from_orch(sha, progress, mode)
        except Exception:
            pass
    trace = _load_json_safe(root / "orchestrator_trace.json")
    quality = _load_json_safe(root / "quality-gate.json")
    audit = _load_json_safe(root / "pipeline-audit.json")
    if not quality:
        quality = (
            ((audit.get("stages") or {}).get("publish") or {}).get("quality_pack")
            or (trace.get("quality") if isinstance(trace.get("quality"), dict) else {})
            or {}
        )
    if isinstance(trace.get("events"), list):
        rebuilt_by_tool: dict[str, dict] = {}
        for ev in trace["events"]:
            if not isinstance(ev, dict):
                continue
            name = ev.get("tool")
            if not name:
                continue
            is_skipped = bool(ev.get("skipped"))
            ok_ev = ev.get("ok")
            rc_ev = ev.get("rc")
            status_val = "skipped" if is_skipped else ("done" if (ok_ev is True or rc_ev == 0) else "error")
            rebuilt_by_tool[name] = {
                "tool": name,
                "stage": ev.get("stage") or ORCH_TOOL_TO_STAGE.get(name),
                "status": status_val,
                "skipped": is_skipped,
                "reason": ev.get("reason") or "",
                "rc": rc_ev,
                "duration_s": ev.get("elapsed_s"),
            }
        if not progress.get("tools") and rebuilt_by_tool:
            progress["tools"] = list(rebuilt_by_tool.values())
        elif rebuilt_by_tool:
            # Merge explicit skipped optional-stage records from trace into live tools list.
            existing_names = {t.get("tool") for t in progress.get("tools") or []}
            for name, entry in rebuilt_by_tool.items():
                if entry.get("skipped") and name not in existing_names:
                    progress["tools"].append(entry)
    deep = _load_json_safe(root / "deep_dive" / "agentic_deep_dive.json")
    def _pid_run_mode(pid: int | None) -> str:
        if not pid or os.name != "posix":
            return ""
        try:
            raw = Path(f"/proc/{int(pid)}/environ").read_bytes()
            for item in raw.split(b"\x00"):
                if item.startswith(b"REVAI_RUN_MODE="):
                    return item.split(b"=", 1)[1].decode("utf-8", errors="replace").strip()
        except Exception:
            pass
        return ""

    with _orch_procs_lock:
        proc = _orch_procs.get(sha)
        proc_alive = bool(proc and proc.poll() is None)
    running_flask = False
    if proc_alive and proc is not None:
        p_mode = _pid_run_mode(getattr(proc, "pid", None))
        if not mode or not p_mode or p_mode == mode:
            running_flask = True

    # Detect CLI-started orch — require explicit --sha <full> and matching mode
    cli_running = False
    try:
        ps = run_process_group(
            ["pgrep", "-af", "stage_orchestrator"],
            capture_output=True, text=True, timeout=5,
        )
        needle = f"--sha {sha}"
        for line in (ps.stdout or "").splitlines():
            if "python" not in line or "stage_orchestrator" not in line:
                continue
            if needle in line or f"--sha\t{sha}" in line:
                parts = line.split(None, 1)
                pid_val = int(parts[0]) if parts and parts[0].isdigit() else None
                p_mode = _pid_run_mode(pid_val)
                if mode and p_mode and p_mode != mode:
                    continue
                cli_running = True
                break
    except Exception:
        pass
    running = running_flask or cli_running
    if not running and trace.get("truly_green") is not None:
        status = "done" if trace.get("truly_green") else "error"
    elif running:
        status = "running"
    elif log_path.is_file():
        status = "idle"
    else:
        status = "none"
    # Flask task buffer (stdout) — useful before orchestrator.log exists / for live console
    task_id = None
    task_log_tail: list[str] = []
    task_status = None
    with tasks_lock:
        for tid, t in tasks.items():
            if t.get("kind") != "orchestrator":
                continue
            if t.get("sha") not in (sha, "pending", "pending_orch"):
                continue
            if t.get("status") == "running" or task_id is None:
                task_id = tid
                task_status = t.get("status")
                task_log_tail = list(t.get("log") or [])[-120:]
                if t.get("status") == "running":
                    break
    winre_info = _winre_live(sha, mode)
    # Surface WinRE stage state in tools mid-run (run_winre_dynamic runs
    # in-process rather than writing ===== ... CMD banners to orchestrator.log).
    # `winre-run.json` carries the WinRE driver's own mode (`agentic` even during
    # a `ui` run), so scope by mode-directory file presence + run_id match rather
    # than comparing `winre_run["mode"]` against the outer `ui` mode.
    winre_run = winre_info.get("run") if isinstance(winre_info, dict) else None
    mode_winre_file = (root / "winre-run.json").is_file() if mode else True
    from v2_lib import read_execution_context
    ctx_info = read_execution_context(sha, mode=mode) if mode else {}
    ctx_run_id = (ctx_info or {}).get("run_id") if isinstance(ctx_info, dict) else None
    winre_run_id = winre_run.get("run_id") if isinstance(winre_run, dict) else None
    run_id_matches = (not ctx_run_id or not winre_run_id or str(ctx_run_id) == str(winre_run_id))
    if (
        isinstance(winre_run, dict)
        and winre_run.get("state")
        and mode_winre_file
        and run_id_matches
    ):
        w_state = str(winre_run.get("state") or "")
        tools_list = progress.setdefault("tools", [])
        if not any(t.get("tool") == "run_winre_dynamic" for t in tools_list):
            if w_state == "running":
                entry = {"tool": "run_winre_dynamic", "stage": "winre_dynamic", "status": "running"}
                tools_list.append(entry)
                if not progress.get("current"):
                    progress["current"] = entry
            elif w_state in ("done", "completed", "ok", "skipped", "restore_required", "error", "failed"):
                ok_winre = w_state in ("done", "completed", "ok", "skipped") and winre_run.get("ok", True) is not False
                entry = {
                    "tool": "run_winre_dynamic",
                    "stage": "winre_dynamic",
                    "status": "done" if ok_winre else "error",
                    "rc": winre_run.get("rc", 0 if ok_winre else 1),
                    "elapsed_s": winre_run.get("elapsed_s"),
                }
                dd_idx = next(
                    (i for i, t in enumerate(tools_list) if t.get("tool") == "run_deep_dive_agentic"),
                    len(tools_list),
                )
                tools_list.insert(dd_idx, entry)
    cur = progress.get("current")
    current_tool = None
    current_stage = None
    if isinstance(cur, dict):
        current_tool = cur.get("tool")
        current_stage = cur.get("stage") or ORCH_TOOL_TO_STAGE.get(str(current_tool or ""))
    elif isinstance(cur, str):
        current_tool = cur
        current_stage = ORCH_TOOL_TO_STAGE.get(cur)
    return {
        "sha": sha,
        "status": status,
        "running": running,
        # String tool name for SPA lights; keep object for legacy/detail
        "current": current_tool,
        "current_tool": current_tool,
        "current_stage": current_stage,
        "current_detail": cur if isinstance(cur, dict) else None,
        "tools": progress.get("tools") or [],
        # Deep-dive ReAct progress stream (observability): tool start/end + LLM turns.
        "deep_dive_progress": _deep_dive_progress(
            root / "deep_dive" / "deep-dive-progress.jsonl"),
        "log_tail": log_lines[-120:],
        "task_id": task_id,
        "task_status": task_status,
        "task_log_tail": task_log_tail,
        # WinRE dynamic corroboration status (optional companion): pack presence
        # and what it contributes, plus the last detonation run and whether the
        # trigger is currently able to start one.
        "winre": winre_info,
        "truly_green": trace.get("truly_green"),
        "quality_green": trace.get("quality_green") if trace else quality.get("quality_green"),
        "all_green": audit.get("all_green"),
        "quality_issues": quality.get("issues") or [],
        "quality_checks": quality.get("checks") or {},
        "planner_model": trace.get("planner_model"),
        "judgment_model": trace.get("judgment_model"),
        "deep": {
            "checklist_ok": deep.get("checklist_ok"),
            "sql_deep_ok": deep.get("sql_deep_ok"),
            "successful_tool_calls": deep.get("successful_tool_calls"),
            "verdict": deep.get("verdict"),
            "engine": deep.get("engine") or deep.get("agentic_engine"),
        } if deep else {},
        "stages_run": trace.get("stages_run") or [],
        "elapsed_s": trace.get("elapsed_s"),
        "audit_meta": _build_audit_meta(root, audit=audit),
        "artifacts": {
            "orchestrator_log": log_path.is_file(),
            "orchestrator_trace": (root / "orchestrator_trace.json").is_file(),
            "quality_gate": (root / "quality-gate.json").is_file(),
            "pipeline_audit": (root / "pipeline-audit.json").is_file(),
        },
    }


def _build_audit_meta(root: Path, audit: dict | None = None) -> dict:
    """Compact non-secret summary of verdict, claim review, relocated cites, depth, & key artifacts."""
    ent = _load_json_safe(root / "publish" / "claim-entailment.json")
    depth = _load_json_safe(root / "depth-status.json")
    verdict = _load_json_safe(root / "verdict.json")
    meta: dict = {}
    if isinstance(verdict, dict) and verdict:
        if verdict.get("verdict"):
            meta["verdict"] = str(verdict.get("verdict"))
        if verdict.get("score") is not None:
            meta["score"] = verdict.get("score")
    if isinstance(audit, dict) and audit and "all_green" in audit:
        meta["all_green"] = bool(audit.get("all_green"))
    if isinstance(ent, dict) and ent:
        if "reviewer_is_independent" in ent:
            meta["reviewer_is_independent"] = bool(ent.get("reviewer_is_independent"))
        if ent.get("reviewer_model"):
            meta["reviewer_model"] = str(ent.get("reviewer_model"))
        if ent.get("relocated_total") is not None:
            meta["relocated_total"] = int(ent.get("relocated_total") or 0)
        by_st = ent.get("by_status") or {}
        if isinstance(by_st, dict) and by_st:
            meta["supported_total"] = int(by_st.get("semantically-supported") or 0)
            meta["violations_total"] = int(ent.get("violations_total") or 0)
            meta["insufficient_total"] = int(ent.get("insufficient_total") or 0)
            meta["claims_total"] = int(ent.get("claims_total") or 0)
    if isinstance(depth, dict) and depth:
        meta["depth_status"] = str(depth.get("status") or depth.get("state") or "")
    key_candidates = (
        "deep_dive/domain-findings.md",
        "agentic_recovery/recovered-symbols.json",
        "behavioural_model.json",
        "rule.yar",
        "rule.yml",
        "iocs.json",
        "depth-status.json",
        "AUDIT-REPORT.md",
    )
    if root.is_dir():
        meta["key_artifacts"] = [rel for rel in key_candidates if (root / rel).is_file()]
    return meta


def start_orchestrator(
    sha: str | None,
    sample_path: str | None,
    run_config_override: dict | None = None,
) -> dict:
    """Start stage_orchestrator as a tracked Flask task."""
    if sample_path:
        sample_path = str(Path(sample_path).resolve())
        if not Path(sample_path).is_file():
            return {"ok": False, "error": f"sample not found: {sample_path}"}
        cmd = [
            "python3", str(SCRIPTS_DIR / "stage_orchestrator.py"), sample_path,
        ]
        # SHA known after intake; use placeholder until we can read logs
        track_sha = sha or "pending"
    elif sha:
        cmd = [
            "python3", str(SCRIPTS_DIR / "stage_orchestrator.py"), "--sha", sha,
        ]
        track_sha = sha
    else:
        return {"ok": False, "error": "need sha or sample_path"}

    # Kill prior flask-managed orch for same sha
    with _orch_procs_lock:
        old = _orch_procs.get(track_sha)
        if old and old.poll() is None:
            try:
                old.kill()
            except Exception:
                pass

    task_id = uuid.uuid4().hex[:12]
    now = datetime.now(timezone.utc).isoformat()
    # Per-run semantics: one run-config snapshot merged with any explicit per-run UI overrides
    rc_snapshot = snapshot_run_config()
    if isinstance(run_config_override, dict):
        for _k in (
            "behavioural_model", "agentic_recovery", "artifact_gen",
            "decoder_verify", "depth", "depth_profile", "winre_run",
            "emulation_oracle", "unpack_pass", "deobfuscation_pass",
            "domain_graph", "deep_dive_graph", "ti_enrich", "hitl_verdict",
        ):
            if _k in run_config_override:
                rc_snapshot[_k] = run_config_override[_k]
    env = {**os.environ, **get_stage_env(rc_snapshot)}
    env["REVAI_AGENTIC_ENGINE"] = "langgraph"

    log_dir = LOGS_DIR / (sha or "pending_orch")
    if sha:
        log_dir = case_dir(sha, "ui")
        log_dir.mkdir(parents=True, exist_ok=True)
        persist_run_config_snapshot(sha, rc_snapshot)

    with tasks_lock:
        tasks[task_id] = {
            "task_id": task_id,
            "sha": track_sha,
            "stage": "orchestrator",
            "status": "running",
            "started_at": now,
            "finished_at": None,
            "returncode": None,
            "command": " ".join(cmd),
            "run_config": rc_snapshot,
            "log": [f"[{now}] $ {' '.join(cmd)}"],
            "kind": "orchestrator",
        }

    def _run():
        proc = None
        resolved_sha = sha
        try:
            popen_kw = (
                {"start_new_session": True}
                if os.name == "posix"
                else {"creationflags": getattr(
                    subprocess, "CREATE_NEW_PROCESS_GROUP", 0)}
            )
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=False,
                cwd="/opt/scripts",
                env=env,
                **popen_kw,
            )
            with _orch_procs_lock:
                _orch_procs[track_sha] = proc
                if sha:
                    _orch_procs[sha] = proc
            # Stream stdout to Flask task log only.
            # stage_orchestrator writes its own logs/<sha>/orchestrator.log — do not duplicate.
            for chunk in iter(proc.stdout.readline, b""):
                if not chunk:
                    continue
                line = chunk.decode("utf-8", errors="replace").rstrip()
                ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
                tagged = f"[{ts}] {line}"
                if not resolved_sha:
                    m = re.search(r"SHA256:\s*([a-f0-9]{64})", line)
                    if not m:
                        m = re.search(r"/([a-f0-9]{64})/", line)
                    if not m:
                        m = re.search(r"--sha\s+([a-f0-9]{64})", line)
                    if m:
                        resolved_sha = m.group(1)
                        with tasks_lock:
                            tasks[task_id]["sha"] = resolved_sha
                        with _orch_procs_lock:
                            _orch_procs[resolved_sha] = proc
                with tasks_lock:
                    tasks[task_id]["log"].append(tagged)
                    if len(tasks[task_id]["log"]) > 4000:
                        tasks[task_id]["log"] = tasks[task_id]["log"][-4000:]
            rc = proc.wait()
        except Exception as e:
            ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
            with tasks_lock:
                tasks[task_id]["log"].append(f"[{ts}] EXCEPTION: {e}")
            rc = -1
        now2 = datetime.now(timezone.utc).isoformat()
        with tasks_lock:
            tasks[task_id]["status"] = "done" if rc == 0 else "error"
            tasks[task_id]["returncode"] = rc
            tasks[task_id]["finished_at"] = now2
            if resolved_sha:
                tasks[task_id]["sha"] = resolved_sha
        with _orch_procs_lock:
            for k, v in list(_orch_procs.items()):
                if v is proc:
                    _orch_procs.pop(k, None)

    threading.Thread(target=_run, daemon=True).start()
    return {"ok": True, "task_id": task_id, "sha": track_sha, "command": " ".join(cmd)}


@bp.route("/api/orch/start", methods=["POST"])
def api_orch_start():
    data = request.get_json(force=True, silent=True) or {}
    sha = (data.get("sha") or "").strip() or None
    sample_path = (data.get("sample_path") or "").strip() or None
    rc_override = data.get("run_config") if isinstance(data.get("run_config"), dict) else None
    if sha and (SESSIONS_DIR / f"{sha}.json").exists() and not data.get("force_intake"):
        # Resume existing session via --sha
        result = start_orchestrator(sha, None, run_config_override=rc_override)
    else:
        if not sample_path and sha:
            samples = list_samples()
            s = next((x for x in samples if x.get("sha256") == sha), None)
            if s:
                sample_path = s.get("sample_path") or None
        if sample_path and not stage_path_allowed(sample_path):
            allowed = ", ".join(str(r) for r in STAGE_ALLOWED_ROOTS)
            return jsonify({"ok": False,
                            "error": f"sample_path outside allowed staging roots ({allowed})"}), 400
        result = start_orchestrator(sha, sample_path, run_config_override=rc_override)
    return jsonify(result) if result.get("ok") else (jsonify(result), 400)


@bp.route("/api/orch/<sha>/stop", methods=["POST"])
def api_orch_stop(sha):
    sha = require_sha(sha)
    if not sha:
        return jsonify({"ok": False, "error": "invalid sha"}), 400
    killed = []
    with _orch_procs_lock:
        proc = _orch_procs.pop(sha, None)
        if proc and proc.poll() is None:
            try:
                killed_pg = False
                if os.name == "posix":
                    try:
                        pgid = os.getpgid(proc.pid)
                        if pgid != os.getpgrp():
                            os.killpg(pgid, signal.SIGKILL)
                            killed_pg = True
                            killed.append(f"pgid:{pgid}")
                    except (ProcessLookupError, PermissionError, OSError):
                        pass
                if not killed_pg:
                    proc.kill()
                    killed.append(f"pid:{proc.pid}")
            except Exception as e:
                return jsonify({"ok": False, "error": str(e)}), 500
    return jsonify({"ok": True, "killed": killed, "sha": sha})


@bp.route("/api/orch/<sha>/live")
def api_orch_live(sha):
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    mode = _mode_from_request()
    return jsonify(orch_live_payload(sha, mode))


@bp.route("/api/orch/<sha>/trace")
def api_orch_trace(sha):
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    raw_mode = (request.args.get("mode") or "").strip()
    mode = _mode_from_request()
    p = case_dir(sha, mode, create=False) / "orchestrator_trace.json"
    if not p.is_file() and not raw_mode:
        # When ?mode= is omitted and multiple mode directories exist (e.g. both
        # agentic and ui), case_dir(sha, None) refuses to guess. Pick the newest
        # available trace across populated mode directories.
        candidates = [
            LOGS_DIR / sha / m / "orchestrator_trace.json"
            for m in ("ui", "agentic", "scripted")
        ]
        existing = [c for c in candidates if c.is_file()]
        if existing:
            p = max(existing, key=lambda c: c.stat().st_mtime)
    if not p.is_file():
        return jsonify({"error": "no orchestrator_trace.json"}), 404
    return jsonify(_load_json_safe(p))


@bp.route("/api/orch/<sha>/progress/stream")
def api_orch_progress_stream(sha):
    """Server-sent events over the deep-dive progress stream (plan #19c).

    Tails deep-dive-progress.jsonl and emits each JSON line as it appears, for up
    to five minutes. Backend-only: the JSONL field on /live keeps working whether
    or not anything consumes this.
    """
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    mode = _mode_from_request()
    progress_path = case_dir(sha, mode, create=False) / "deep_dive" / "deep-dive-progress.jsonl"
    try:
        stream_seconds = int(os.environ.get("REVAI_PROGRESS_STREAM_SECONDS") or 300)
    except ValueError:
        stream_seconds = 300

    def _events():
        offset = 0
        deadline = time.time() + stream_seconds
        yield ": open\n\n"
        while time.time() < deadline:
            try:
                if progress_path.is_file():
                    if progress_path.stat().st_size < offset:
                        offset = 0  # file rewritten for a new run
                    with progress_path.open("r", encoding="utf-8", errors="replace") as fh:
                        fh.seek(offset)
                        for line in fh:
                            line = line.strip()
                            if line:
                                yield f"data: {line}\n\n"
                        offset = fh.tell()
            except Exception:
                pass
            time.sleep(1.0)

    return Response(_events(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


_quality_refresh_locks: dict[str, threading.Lock] = {}
_quality_refresh_locks_guard = threading.Lock()


def _quality_refresh_lock(sha: str) -> threading.Lock:
    with _quality_refresh_locks_guard:
        lock = _quality_refresh_locks.get(sha)
        if lock is None:
            lock = threading.Lock()
            _quality_refresh_locks[sha] = lock
        return lock


def _quality_payload(sha: str, mode: str, *, cached_only: bool) -> dict:
    sys.path.insert(0, str(SCRIPTS_DIR))
    try:
        from report_quality import evaluate_sha_publish_quality
        if cached_only:
            q = evaluate_sha_publish_quality(LOGS_DIR, sha, cached_only=True)
        else:
            q = evaluate_sha_publish_quality(LOGS_DIR, sha)
    except Exception as e:
        q = {"ok": False, "error": str(e)}
    deep = _load_json_safe(case_dir(sha, mode, create=False) / "deep_dive" / "agentic_deep_dive.json")
    q["deep_checklist_ok"] = deep.get("checklist_ok")
    q["deep_sql_deep_ok"] = deep.get("sql_deep_ok")
    q["deep_tool_calls"] = deep.get("successful_tool_calls")
    try:
        from closure_review import build_closure_review
        q["closure_review"] = build_closure_review(case_dir(sha, mode, create=False))
    except Exception as e:
        q["closure_review"] = {"schema": "revai-closure-review/v1", "error": str(e)}
    return q


@bp.route("/api/quality/<sha>")
def api_quality(sha):
    """Read the quality summary from cached artifacts only (never calls the LLM)."""
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    mode = _mode_from_request()
    return jsonify(_quality_payload(sha, mode, cached_only=True))


@bp.route("/api/quality/<sha>/refresh", methods=["POST"])
def api_quality_refresh(sha):
    """Explicit quality refresh (may run the bounded claim-entailment review).

    Serialized per sample: a concurrent refresh returns 409 instead of
    duplicating LLM review work.
    """
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    mode = _mode_from_request()
    lock = _quality_refresh_lock(sha)
    if not lock.acquire(blocking=False):
        return jsonify({"error": "quality refresh already in progress", "sha": sha}), 409
    try:
        return jsonify(_quality_payload(sha, mode, cached_only=False))
    finally:
        lock.release()


@bp.route("/api/orch/active")
def api_orch_active():
    """List running orchestrators (Flask-managed or CLI)."""
    active = []
    seen_pids: set[int] = set()
    with _orch_procs_lock:
        for sha, proc in list(_orch_procs.items()):
            if proc.poll() is None and require_sha(sha):
                active.append({"sha": sha, "pid": proc.pid, "source": "flask"})
                seen_pids.add(int(proc.pid))
    try:
        ps = run_process_group(["pgrep", "-af", "stage_orchestrator"], capture_output=True, text=True, timeout=5)
        for line in (ps.stdout or "").splitlines():
            if "python" not in line:
                continue
            m = re.search(r"--sha\s+([a-fA-F0-9]{64})", line)
            if not m:
                continue
            sha = m.group(1).lower()
            pid = line.strip().split()[0]
            if pid.isdigit() and int(pid) not in seen_pids:
                active.append({"sha": sha, "pid": int(pid), "source": "cli", "cmd": line[:200]})
                seen_pids.add(int(pid))
    except Exception:
        pass
    return jsonify({"active": active})

