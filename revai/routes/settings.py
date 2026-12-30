"""revai/routes/settings.py — settings Flask Blueprint (v2.0.0)."""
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
        _read_reviewer_key,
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
        _read_reviewer_key,
        _session_pipeline_mode,
        _validate_sha_url_vars,
    )
    

bp = Blueprint("settings", __name__)

def _settings_public(cfg: dict) -> dict:
    """LLM-only surface for SPA (+ run_config for the Run-config panel).

    Never echoes the API key: the browser only learns whether a key is
    configured and where it is read from (the key itself lives in
    /opt/revai/config/llm.env / the service environment).
    """
    out = {k: cfg.get(k, DEFAULT_CONFIG.get(k, "")) for k in LLM_SETTINGS_KEYS}
    out["product_mode"] = cfg.get("product_mode") or DEFAULT_CONFIG["product_mode"]
    out["run_config"] = {**DEFAULT_RUN_CONFIG, **(cfg.get("run_config") or {})}
    key = out.get("llm_api_key") or ""
    out["llm_api_key"] = ""
    out["llm_api_key_set"] = bool(key and key != "***")
    out["llm_key_source"] = _llm_key_source()
    rkey = out.get("reviewer_api_key") or ""
    out["reviewer_api_key"] = ""
    out["reviewer_api_key_set"] = bool(rkey and rkey != "***")
    rev_model = (out.get("reviewer_model") or os.environ.get("REVAI_LLM_REVIEWER_MODEL") or "").strip()
    rev_url = (out.get("reviewer_api_url") or os.environ.get("REVAI_LLM_REVIEWER_API_URL") or "").strip()
    main_model = (out.get("llm_model") or os.environ.get("REVAI_LLM_MODEL") or "").strip()
    main_url = (out.get("llm_api_url") or os.environ.get("REVAI_LLM_API_URL") or "").strip()
    out["reviewer_model"] = rev_model
    out["reviewer_api_url"] = rev_url
    def _norm_url(u: str) -> str:
        s = (u or "").strip().rstrip("/")
        if not s:
            return ""
        return s if s.endswith("/chat/completions") else f"{s}/chat/completions"

    out["reviewer_is_independent"] = bool(
        (rev_model and main_model and rev_model != main_model)
        or (rev_url and main_url and _norm_url(rev_url) != _norm_url(main_url))
    )
    # Optional WinRE integration (non-secret settings + availability state).
    out.update({k: cfg.get(k, DEFAULT_CONFIG.get(k)) for k in WINRE_SETTINGS_KEYS})
    try:
        from winre_runner import availability

        ok, reason = availability()
        out["winre_available"] = {"ok": ok, "reason": reason}
    except Exception as e:
        out["winre_available"] = {"ok": False, "reason": f"winre_runner unavailable: {e}"}
    return out


_RUN_CONFIG_KEYS = (
    "profile", "stage_retries", "tool_retries", "timeout_scale",
    "recursion_limit", "deep_max_steps", "retry_transient_only",
    "budget_warnings", "redundant_nudge", "hallucination_check",
    "failure_taxonomy", "agentic_recovery",
    "emulation_oracle", "unpack_pass", "deobfuscation_pass", "artifact_gen",
    "decoder_verify",
    "recovery_max_funcs", "recovery_tier_cap",
    "winre_dynamic", "winre_logs", "winre_run",
    # Both were CLI-only: read by the pipeline but absent from every persisted
    # key list, so an operator could only set them by exporting a variable by
    # hand. CLI/UI parity is a must, so they join run_config with the rest.
    "ti_enrich", "depth", "depth_ceiling_seconds",
    # #26: the depth PROFILE. "d0" is the vocabulary loop over the pipeline's
    # own evidence; "full" is the domain-node substrate with the raised
    # ceiling and the forced emulation/unpack/solver. A string, not a boolean,
    # because the two profiles are different investigations, not on/off.
    "depth_profile", "depth_full_max_steps",
    # #8: the behavioural-model stage was CLI-only -- read by the pipeline but
    # absent from every persisted key list, so an operator could only set it by
    # exporting a variable. CLI/UI parity is a must, so it joins the rest.
    "behavioural_model",
    # 2026-11-07 review: the domain-graph deep-dive phase (#20) and the
    # capability-coverage substrate. REVAI_DOMAIN_GRAPH turns on the per-domain
    # capability ledger; REVAI_DEEP_DIVE_GRAPH replaces the flat ReAct planner
    # loop with the domain-node graph (it forces the domain mode on).
    "domain_graph", "deep_dive_graph", "deep_dive_graph_max_steps",
    # HITL verdict-conflict stop (Run All parity with the other spines).
    "hitl_verdict",
)


@bp.route("/api/settings", methods=["GET"])
def api_settings_get():
    """Return LLM settings for the SPA."""
    return jsonify(_settings_public(load_config()))


@bp.route("/api/settings", methods=["POST"])
def api_settings_post():
    """Persist LLM settings + run configuration (budget/retries/timeout)."""
    data = request.get_json(force=True, silent=True) or {}
    cfg = load_config()
    for key in LLM_SETTINGS_KEYS:
        if key not in data:
            continue
        if key in ("llm_api_key", "reviewer_api_key"):
            # The UI never stores secrets: key submissions are ignored here.
            # Configure keys in /opt/revai/config/llm.env (read by the
            # service via systemd EnvironmentFile).
            continue
        cfg[key] = data[key]
    # Optional WinRE integration settings (non-secret; the SSH key is a path).
    for key in WINRE_SETTINGS_KEYS:
        if key in data:
            cfg[key] = data[key]
    # Pipeline gates the Console may set. Both were CLI-only: read by the
    # pipeline but absent from every persisted key list, so an operator could
    # only set them by exporting a variable by hand. Non-secret, so the UI can
    # hold them like any other setting.
    for key in ("ti_enrich", "depth_ceiling_seconds"):
        if key in data:
            cfg[key] = data[key]
    if isinstance(data.get("run_config"), dict):
        rc = dict(DEFAULT_RUN_CONFIG)
        for key in _RUN_CONFIG_KEYS:
            if key in data["run_config"]:
                rc[key] = data["run_config"][key]
        cfg["run_config"] = rc
    cfg["product_mode"] = DEFAULT_CONFIG["product_mode"]
    save_config(cfg)
    return jsonify({"ok": True, "config": _settings_public(load_config())})


@bp.route("/api/settings/reviewer/test", methods=["POST"])
def api_settings_reviewer_test():
    """Run a 1-token connectivity probe against the resolved reviewer endpoint."""
    cfg = load_config()
    model = (cfg.get("reviewer_model") or os.environ.get("REVAI_LLM_REVIEWER_MODEL") or cfg.get("llm_model") or os.environ.get("REVAI_LLM_MODEL") or "").strip()
    url = (cfg.get("reviewer_api_url") or os.environ.get("REVAI_LLM_REVIEWER_API_URL") or cfg.get("llm_api_url") or os.environ.get("REVAI_LLM_API_URL") or "").strip()
    key = (_read_reviewer_key() or _read_llm_key() or "").strip()
    if not model or not url or not key:
        return jsonify({"ok": False, "error": "reviewer model, API URL, or API key not configured"}), 400
    try:
        from v2_lib import llm_judge
        resp = llm_judge(
            "Reply with OK",
            model=model,
            max_retries=1,
            timeout_s=30,
            max_tokens_override=8,
            api_url_override=url,
            api_key_override=key,
        )
        ok = bool(resp and resp.get("choices"))
        pub = _settings_public(cfg)
        return jsonify({
            "ok": ok,
            "model": model,
            "reviewer_is_independent": pub.get("reviewer_is_independent", False),
        })
    except Exception as exc:
        return jsonify({"ok": False, "model": model, "error": f"{type(exc).__name__}: {str(exc)[:200]}"}), 502

