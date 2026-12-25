"""revai/routes/winre.py — winre Flask Blueprint (v2.0.0)."""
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
    

bp = Blueprint("winre", __name__)

@bp.route("/api/winre/status/<sha>")
def api_winre_status(sha):
    """WinRE dynamic-corroboration status for a case (optional integration).

    Reports whether a dynamic pack exists for this sample, what it contributes
    (network/dropped/artifact counts), whether the Console toggle will let it
    into the reports, and the last detonation run for this case (if any).
    Read-only and fail-open.
    """
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    mode = _mode_from_request()
    try:
        out = dict(winre_dynamic_status(sha, mode))
    except Exception as e:
        out = {"error": str(e), "pack_present": False}
    try:
        from winre_runner import availability, read_run_status, snapshot_state

        out["run"] = read_run_status(sha, mode=mode)
        ok, reason = availability()
        out["available"] = {"ok": ok, "reason": reason}
        # RC-69 (2026-11-11): the Console renders the snapshot-gate card from
        # this — RevAI is the control plane, so the gate state (marker,
        # ledger, last action) and the restore/attest workflow are surfaced
        # here instead of living only in WinRE's own UI.
        out["gate"] = snapshot_state()
    except Exception as e:
        out["available"] = {"ok": False, "reason": f"winre_runner unavailable: {e}"}
    return jsonify(out)


@bp.route("/api/winre/attest", methods=["POST"])
def api_winre_attest():
    """Attest `verified_clean` after the operator restored the FlareVM.

    RC-69 (2026-11-11): the restore itself is deliberately a hypervisor
    action WinRE never performs; this records the control-plane attestation
    once the operator has reverted and the guest marker is verified.
    """
    try:
        from winre_runner import attest_clean

        return jsonify(attest_clean())
    except Exception as e:
        return jsonify({"ok": False, "error": f"{type(e).__name__}: {e}"})


@bp.route("/api/winre/test", methods=["POST"])
def api_winre_test():
    """Test the FlareVM connection with the configured settings (no detonation)."""
    try:
        from winre_runner import probe

        return jsonify(probe())
    except Exception as e:
        return jsonify({"ok": False, "error": f"{type(e).__name__}: {e}"})


_winre_run_locks: dict[tuple[str, str], threading.Lock] = {}
_winre_run_locks_guard = threading.Lock()


def _winre_run_lock(sha: str, mode: str) -> threading.Lock:
    key = (sha, str(mode or ""))
    with _winre_run_locks_guard:
        lock = _winre_run_locks.get(key)
        if lock is None:
            lock = threading.Lock()
            _winre_run_locks[key] = lock
        return lock


@bp.route("/api/winre/run/<sha>", methods=["POST"])
def api_winre_run(sha):
    """Start an optional WinRE detonation for this case (background).

    Refuses when the switch is off / WinRE is unavailable, and when a run is
    already in flight. An atomic per-(sha, mode) lock prevents concurrent
    double detonations; state=running is persisted before the thread starts.
    Status is read back from the case's winre-run.json.
    """
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    try:
        from winre_runner import (
            _write_status,
            availability,
            read_run_status,
            run_dynamic,
        )
    except Exception as e:
        return jsonify({"ok": False, "error": f"winre_runner unavailable: {e}"}), 500
    case_mode = _mode_from_request() or run_mode_for(None)
    lock = _winre_run_lock(sha, case_mode)
    if not lock.acquire(blocking=False):
        return jsonify({"ok": False, "error": "winre_run_already_running",
                        "sha": sha, "mode": case_mode}), 409
    try:
        status = read_run_status(sha, mode=case_mode) or {}
        if status.get("state") == "running":
            lock.release()
            return jsonify({"ok": False, "error": "winre_run_already_running",
                            "status": status}), 409
        ok, reason = availability()
        if not ok:
            lock.release()
            return jsonify({"ok": False, "error": reason}), 400
        try:
            from v2_lib import current_run_id
            run_id = current_run_id(sha) or None
        except Exception:
            run_id = None
        standalone = run_id is None
        if run_id is None:
            # Console-only run: create an explicit standalone identity so the
            # pack still carries a run_id and later pipelines can see it is not
            # correlated to a parent execution.
            run_id = f"console-{uuid.uuid4().hex}"
        _write_status(sha, {
            "state": "running",
            "sha256": sha,
            "mode": case_mode,
            "run_id": run_id,
            "standalone": standalone,
            "started_at": datetime.now(timezone.utc).isoformat(),
            "ts": datetime.now(timezone.utc).isoformat(),
        }, mode=case_mode)
    except Exception:
        try:
            lock.release()
        except Exception:
            pass
        raise

    def _run() -> None:
        try:
            run_dynamic(sha, case_mode=case_mode, run_id=run_id)
        except Exception as e:
            print(f"[winre] run failed: {type(e).__name__}: {e}", flush=True)
            try:
                _write_status(sha, {
                    "state": "failed",
                    "sha256": sha,
                    "mode": case_mode,
                    "run_id": run_id,
                    "standalone": standalone,
                    "error": f"{type(e).__name__}: {e}",
                    "finished_at": datetime.now(timezone.utc).isoformat(),
                }, mode=case_mode)
            except Exception:
                pass
        finally:
            try:
                lock.release()
            except Exception:
                pass

    threading.Thread(target=_run, daemon=True).start()
    return jsonify({"ok": True, "started": True, "sha": sha,
                    "mode": case_mode, "run_id": run_id,
                    "standalone": standalone}), 202

