"""revai/routes/_ctx.py — shared Console state, config, stage & validation helpers."""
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

SCRIPTS_DIR_DEFAULT = Path("/opt/scripts")
if str(SCRIPTS_DIR_DEFAULT) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR_DEFAULT))

if __package__ and __package__.startswith("revai"):
    from revai.steering import effective_steering_note
    from revai.steering_history import (
        append_steering_note,
        latest_steering_note,
        read_steering_history,
    )
    from revai.v2_lib import case_dir, winre_dynamic_status
    from revai.core.process_util import terminate_process_tree
else:
    from steering import effective_steering_note
    from steering_history import (
        append_steering_note,
        latest_steering_note,
        read_steering_history,
    )
    from v2_lib import case_dir, winre_dynamic_status
    from core.process_util import terminate_process_tree

SESSIONS_DIR = Path("/opt/samples/sessions")


LOGS_DIR = Path("/opt/samples/logs")


SCRIPTS_DIR = Path("/opt/scripts")


CONFIG_PATH = Path("/opt/samples/pipeline-config.json")


LLM_ENV_PATH = Path(os.environ.get("REVAI_LLM_ENV", "/opt/revai/config/llm.env"))


STAGE_ALLOWED_ROOTS = (
    Path("/opt/samples/incoming"),
    Path("/opt/samples/mta-routing"),
)


UI_DIST = Path(os.environ.get("CADRE_UI_DIST", str(SCRIPTS_DIR / "ui")))


if not (UI_DIST / "index.html").is_file():
    for _cand in (
        Path(__file__).resolve().parent.parent / "ui",
        Path(__file__).resolve().parent / "ui",
    ):
        if (_cand / "index.html").is_file():
            UI_DIST = _cand
            break


STAGE_TIMEOUT_S = int(os.environ.get("STAGE_TIMEOUT_S", "14400"))


DEFAULT_RUN_CONFIG: dict[str, object] = {
    "profile": "standard",
    "stage_retries": 1,
    "tool_retries": 1,
    "timeout_scale": 1,
    "recursion_limit": 40,
    "deep_max_steps": 32,
    "retry_transient_only": True,
    "budget_warnings": True,
    "redundant_nudge": True,
    "hallucination_check": True,
    "failure_taxonomy": True,
    # Fast / zero-LLM / core defaults: ON
    "behavioural_model": True,
    "decoder_verify": True,
    "domain_graph": True,
    "deep_dive_graph": True,
    "deep_dive_graph_max_steps": 16,
    "emulation_oracle": True,
    "unpack_pass": True,
    "deobfuscation_pass": True,
    "ti_enrich": True,
    "winre_dynamic": True,
    # Heavy optional defaults: OFF (opt-in via Settings or Run Options)
    "agentic_recovery": False,
    "artifact_gen": False,
    "depth": False,
    "depth_profile": "d0",
    "depth_full_max_steps": 16,
    "winre_run": False,
    "hitl_verdict": False,
    "recovery_max_funcs": 200,
    "recovery_tier_cap": 20,
}

DEFAULT_CONFIG = {
    # LLM backend is configured by the user at runtime (env or UI settings).
    # No hardcoded model, API key, endpoint, or reasoning level in code.
    "llm_model": "",
    "llm_api_url": "",
    "llm_api_key": "",
    "llm_reasoning": "",
    # Optional independent claim-reviewer role (never stores secret key in JSON).
    "reviewer_model": "",
    "reviewer_api_url": "",
    "reviewer_api_key": "",
    "product_mode": "LLM-only · static RE · LangGraph orch",
    "run_config": dict(DEFAULT_RUN_CONFIG),
    # Optional dynamic companion (WinRE on a FlareVM). Non-secret only: the SSH
    # key is stored as a PATH; key material never enters the Console.
    "winre_enabled": False,
    "flare_host": "",
    "flare_user": "FLARE-VM",
    "flare_ssh_port": 22,
    "flare_ssh_key": "~/.ssh/winre-flare",
    "winre_logs": "/opt/winre/logs",
    "winre_mode": "agentic",
    "winre_window": 150,
    # A 150s window is a cap, not a promise, when the legacy 10s idle-stop is
    # enabled. Keep adaptive stopping opt-in so delayed behavior gets observed.
    "winre_adaptive": False,
    "winre_pesieve": True,
    "winre_agentic_dbg": False,
    "winre_snapshot_gate": "enforce",
    # WinRE always uses its own LLM config on the driver host.
    "winre_llm_source": "winre_env",
}


LLM_SETTINGS_KEYS = (
    "llm_model", "llm_api_url", "llm_api_key", "llm_reasoning", "product_mode",
    "reviewer_model", "reviewer_api_url", "reviewer_api_key",
)


WINRE_SETTINGS_KEYS = (
    "winre_enabled", "flare_host", "flare_user", "flare_ssh_port", "flare_ssh_key",
    "winre_logs", "winre_mode", "winre_window", "winre_adaptive", "winre_pesieve",
    "winre_agentic_dbg", "winre_snapshot_gate", "winre_llm_source",
)


STAGES = [
    ("intake",     "intake",     str(SCRIPTS_DIR / "intake_v2.py"),        []),
    ("quick_scan", "quick_scan", str(SCRIPTS_DIR / "quick_scan_v2.py"),   []),
    ("winre_dynamic", "winre_dynamic", str(SCRIPTS_DIR / "winre_runner.py"), []),
    ("deep_dive",  "deep_dive",  str(SCRIPTS_DIR / "deep_dive_agentic.py"), []),
    ("decoder_verify", "decoder_verify", str(SCRIPTS_DIR / "decoder_verify.py"), []),
    ("function_recovery", "function_recovery", str(SCRIPTS_DIR / "agentic_recover_v4.py"), []),
    ("artifact_gen", "artifact_gen", str(SCRIPTS_DIR / "artifact_gen.py"), []),
    ("yara_gen",   "yara_gen",   str(SCRIPTS_DIR / "yara_gen_v2.py"),     []),
    # Plan #8 (2026-11-07): the behavioural-model stage joins the Console's
    # registry — self-skips (rc=0) when REVAI_ENABLE_BEHAVIOURAL_MODEL is
    # unset, the same contract as function_recovery/artifact_gen. Without
    # this row the Console could not run stage 4.7 at all.
    ("behavioural_model", "behavioural_model", str(SCRIPTS_DIR / "behavioural_model.py"), []),
    ("correlate",  "correlate",  str(SCRIPTS_DIR / "section_publisher.py"), []),
    ("audit",      "audit",      str(SCRIPTS_DIR / "audit_pipeline.py"),   []),
    # Depth mode is opt-in (REVAI_DEPTH=1) and runs AFTER the audit, so it is
    # last in the Console's registry too -- the same position the scripted spine
    # appends it in. Without this row the Console could not run depth mode at
    # all: app.py had no reference to depth_agent/understanding.json, so the CLI
    # ran it and the UI silently could not.
    ("depth",      "depth",      str(SCRIPTS_DIR / "depth_agent.py"),      []),
]


STAGE_INFO = {sid: (label, script, args) for sid, label, script, args in STAGES}


STAGE_ORDER = [s[0] for s in STAGES]


STAGE_DEPS = {
    "intake": [],
    "quick_scan": ["intake"],
    "winre_dynamic": ["quick_scan"],
    "deep_dive": ["quick_scan"],
    "decoder_verify": ["deep_dive"],
    "function_recovery": ["deep_dive"],
    "artifact_gen": ["deep_dive"],
    "yara_gen": ["deep_dive"],
    # The behavioural model reads the run's artifacts (the domain ledger and
    # iocs.json); the scripted spine inserts it after yara_gen, before publish.
    "behavioural_model": ["yara_gen"],
    "correlate": ["yara_gen"],
    "audit": ["correlate"],
    # Depth reads everything the pipeline produced, so it depends on the audit,
    # exactly as the scripted spine orders it.
    "depth": ["audit"],
}


STAGE_DETAILS = {
    "depth": {
        "num": 8.5, "title": "Depth (understanding)",
        "desc": "Post-pipeline depth run: map HOW the sample works",
        "long_desc": (
            "Opt-in (REVAI_DEPTH=1). Runs AFTER the audit. Objective is "
            "UNDERSTANDING, not a verdict: it produces a function map "
            "(understanding.json) and never a judgment. It never gates the "
            "pipeline. A run that did no analysis reports that explicitly "
            "rather than an empty map."
        ),
        "artifacts": ["understanding.json"],
        "dir": None,
    },
    "intake": {
        "num": 1, "title": "Intake",
        "desc": "Load sample into Ghidra + IDA, create session registry",
        "long_desc": "Runs Ghidra analyzeHeadless to import + analyze the binary, runs idasql bootstrap to create the .i64, and writes the session JSON that all downstream stages use.",
        "artifacts": ["session.json", "intake-analyzeHeadless.log"],
        "dir": None,
    },
    "quick_scan": {
        "num": 2, "title": "Quick Scan",
        "desc": "Run triage tools → evidence-grounded LLM verdict",
        "long_desc": "Executes capa, YARA, FLOSS, r2, upx, xorsearch, and more in parallel. Assembles signal-prioritized evidence cards and asks the LLM for a triage verdict.",
        "artifacts": ["00-tools-raw.json", "01-sql-evidence.json", "02-prompt.txt", "03-llm-raw.json", "04-verdict.json"],
        "dir": "quick_scan",
    },
    "winre_dynamic": {
        "num": 2.5, "title": "WinRE Dynamic (optional)",
        "desc": "FlareVM dynamic detonation + PCAP/Frida/Procmon pack",
        "long_desc": "Optional FlareVM dynamic detonation stage (REVAI_WINRE_RUN=1); captures runtime network/procmon/Frida/memory dumps before deep dive.",
        "artifacts": ["winre-run.json"],
        "dir": None,
    },
    "deep_dive": {
        "num": 3, "title": "Deep Dive (agentic)",
        "desc": "LangGraph/agentic deep RE for all samples",
        "long_desc": (
            "Always runs deep_dive_agentic.py (SQL-first checklist + agent loop). "
            "Stage orchestration: stage_orchestrator.py / pipeline_single.py. "
            "Flare dynamic is NOT in the core spine (analyst-optional)."
        ),
        "artifacts": [
            "00-sql-evidence.json", "01-tools-raw.json", "02-cff-findings.json",
            "03-prompt.txt", "04-llm-raw.json", "05-deep-dive.json",
            "agentic_deep_dive.json",
        ],
        "dir": "deep_dive",
    },
    "decoder_verify": {
        "num": 3.5, "title": "Decoder Verification (RE-3)",
        "desc": "Sandboxed pure-Python decoder verification",
        "long_desc": (
            "Optional sandboxed stage after deep dive and before YARA/publish: "
            "verifies a deterministic XOR/overlay decoder hypothesis and writes "
            "verified_decodings.json. Enabled by default; set "
            "REVAI_ENABLE_DECODER_VERIFY=0 to opt out."
        ),
        "artifacts": ["verified_decodings.json"],
        "dir": None,
    },
    "function_recovery": {
        "num": 4, "title": "Function Recovery (agentic, optional)",
        "desc": "Recover function names (opt-in, LLM-based)",
        "long_desc": (
            "Optional agentic stage: walks the call graph bottom-up and asks the "
            "LLM to name functions (FUN_… → parse_http_header) with typed "
            "signatures. Runs between deep dive and YARA when enabled via "
            "REVAI_ENABLE_AGENTIC_RECOVERY=1 (Settings → run config). Writeback "
            "to the Ghidra/IDA SQL DB only at confidence ≥ 0.7; never deletes. "
            "Self-skips with rc=0 when the flag is off — never breaks a run."
        ),
        "artifacts": ["function_recovery.json"],
        "dir": None,
    },
    "artifact_gen": {
        "num": 4, "title": "Analysis Scripts (optional)",
        "desc": "Generate + verify a sample-specific extraction script",
        "long_desc": (
            "Optional stage (plan #11): the LLM authors one small, sample-specific "
            "extraction script; the pipeline runs it in a bounded sandbox "
            "(isolated interpreter, scrubbed env, rlimits, timeout, network "
            "isolation when available) and then re-derives every claimed value from "
            "the sample bytes with its own code. Values that were already visible in "
            "the generation prompt, or that appear as literals in the script, are "
            "flagged as not independent. Publish attaches a presence-gated "
            "'Appendix: Analysis Scripts' section. Runs only when enabled via "
            "REVAI_ENABLE_ARTIFACT_GEN=1 (Settings → run config); self-skips with "
            "rc=0 otherwise and never gates the verdict."
        ),
        "artifacts": ["artifact-gen.json", "03-generated.py", "05-verification.json"],
        "dir": "artifact_gen",
    },
    "behavioural_model": {
        "num": 4, "title": "Behavioural Model (optional)",
        "desc": "Assemble what the sample does from the run's evidence",
        "long_desc": (
            "Optional stage (plan #8): what the sample DOES, assembled from the "
            "capability-coverage ledger, the extracted IoCs and the observations "
            "behind each observed capability -- capabilities with their provenance "
            "(observed / inferred / unknown), the concrete objects they act on "
            "(registry keys, URLs, domains, IPs, files, mutexes), the observations, "
            "and the gaps. Deterministic, never authored by the model: a "
            "model-authored behavioural model is a plausible story, and a plausible "
            "story about a malware sample is the most expensive kind of wrong. Runs "
            "only when enabled via REVAI_ENABLE_BEHAVIOURAL_MODEL=1 (Settings -> run "
            "config); self-skips with rc=0 otherwise and never gates the verdict."
        ),
        "artifacts": ["behavioural_model.json"],
        "dir": None,
    },
    "yara_gen": {
        "num": 4, "title": "YARA Gen",
        "desc": "Generate YARA + Sigma detection rules",
        "long_desc": "Collects strings from Ghidra/IDA, verdict IOCs, and hex signatures, then builds a YARA rule and a Sigma rule. Optionally validates the YARA rule against the sample.",
        "artifacts": ["rule.yar", "rule.yara.json", "rule.yml"],
        "dir": None,
    },
    "publish": {
        "num": 5, "title": "Publish",
        "desc": "Generate REPORT-MASTER v2 from all evidence",
        "long_desc": "Collects the verdict, deep-dive, YARA, audit trail and run-bound tool artifacts, then asks the configured LLM to write the 16-section REPORT-MASTER markdown. The publisher does not call external providers; it can include the upstream optional VirusTotal/Hybrid Analysis hash-lookup artifact when enabled. No malware-family intelligence corpus is searched.",
        "artifacts": ["00-prompt.txt", "01-llm-raw.json", "02-REPORT-MASTER-v2.md"],
        "dir": "publish",
    },
    "correlate": {
        "num": 6, "title": "Correlate",
        "desc": "Section-based Map-Reduce report with cross-references",
        "long_desc": "Pass 1 generates report sections from topic-routed run evidence. Pass 2 adds cross-section context. Exact prompts and raw model responses are retained per call. The publisher does not perform lookup itself; an upstream optional VirusTotal/Hybrid Analysis hash-only result may be included when enabled. No threat-intelligence corpus is searched. Produces REPORT-MASTER-v3.md.",
        "artifacts": ["00-tools-raw.json", "01-section-results.json", "02-REPORT-MASTER-v3.md"],
        "dir": "correlate",
    },
    "audit": {
        "num": 7, "title": "Audit",
        "desc": "Strict full-stage audit (standard|large) → pipeline-audit.json",
        "long_desc": (
            "Runs audit_pipeline.py with session pipeline_mode. "
            "Pass = all_green in pipeline-audit.json + AUDIT-REPORT.md. "
            "Required gate for S1/S3 evidence and S4 UI calibration."
        ),
        "artifacts": ["pipeline-audit.json", "AUDIT-REPORT.md"],
        "dir": None,
    },
}


ROOT_FILE_STAGE_MAP = {
    "verdict.json": "quick_scan",
    "prompt.txt": "quick_scan",
    "audit.jsonl": "session",
    "ghidrasql-server.log": "intake",
    "idasql-server.log": "intake",
    "intake-analyzeHeadless.log": "intake",
    "intake-idasql.log": "intake",
    "pipeline-status.json": "session",
    "pipeline-audit.json": "audit",
    "AUDIT-REPORT.md": "audit",
    "function_recovery.json": "function_recovery",
}


tasks: dict[str, dict] = {}
tasks_lock = threading.Lock()


def _case_dir_ro(fn, sha: str, mode: str | None = None) -> Path:
    """Read-only case_dir call supporting both `create=False` and 2-arg test stubs."""
    try:
        return fn(sha, mode, create=False)
    except TypeError:
        return fn(sha, mode)


def get_status_path(sha: str, mode: str | None = None, *, create: bool = True) -> Path:
    if create:
        LOGS_DIR.mkdir(parents=True, exist_ok=True)
    return case_dir(sha, mode, create=create) / "pipeline-status.json"


def load_pipeline_state(sha: str, mode: str | None = None) -> dict:
    p = get_status_path(sha, mode, create=False)
    if p.exists():
        try:
            return json.loads(p.read_text())
        except Exception:
            pass
    return {"sha": sha, "stages": {}}


def infer_pipeline_state(sha: str, mode: str | None = None) -> dict:
    """Merge pipeline-status.json with artifact existence.

    Returns per-stage:
      - status: done / done-inferred / pending / error
      - source: 'pipeline-status' or 'artifact-inference'
      - started_at / finished_at from pipeline-status if available
    """
    state = load_pipeline_state(sha, mode)
    stages = state.get("stages", {})
    out = {"sha": sha, "stages": {}}
    for s in STAGE_ORDER:
        info = stages.get(s) or {}
        status = info.get("status")
        if status in ("done", "error", "running"):
            out["stages"][s] = {**info, "source": "pipeline-status"}
            continue
        # infer from artifacts
        d = STAGE_DETAILS[s]
        artifacts = d.get("artifacts") or []
        if s == "intake":
            artifacts = ["intake-analyzeHeadless.log"]
        dir_name = d.get("dir")
        all_present = True
        for art in artifacts:
            if dir_name:
                p = case_dir(sha, mode, create=False) / dir_name / art
            else:
                if art == "session.json":
                    p = SESSIONS_DIR / f"{sha}.json"
                else:
                    p = case_dir(sha, mode, create=False) / art
            if not p.exists():
                all_present = False
                break
        if all_present and artifacts:
            out["stages"][s] = {"status": "done-inferred", "source": "artifact-inference"}
        else:
            out["stages"][s] = {"status": "pending", "source": "artifact-inference"}
    return out


def save_pipeline_state(sha: str, state: dict, mode: str | None = None):
    p = get_status_path(sha, mode)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(state, indent=2, default=str))


_SHA_RE = re.compile(r"^[0-9a-fA-F]{64}$")


_FILE_READ_MAX = 50 * 1024 * 1024  # 50 MB


def require_sha(sha: str | None) -> str | None:
    """Return lowercased 64-hex SHA or None if invalid (blocks path traversal)."""
    if not sha or not _SHA_RE.fullmatch(sha):
        return None
    return sha.lower()


def _mode_from_request() -> str | None:
    """Read ?mode= from request, validate, return explicit mode or None (legacy)."""
    m = (request.args.get("mode") or "").strip()
    if not m or m == "legacy":
        return None
    if m not in ("scripted", "agentic", "ui"):
        return None
    return m


def _validate_sha_url_vars():
    """P0.4: reject any non-64-hex <sha> URL variable on every route.

    Edge-level guard so no route (present or future) can join an
    unvalidated sha into a filesystem path. Hex-only = no traversal.
    """
    if request.view_args and "sha" in request.view_args:
        sha = request.view_args["sha"]
        if not sha or not _SHA_RE.fullmatch(sha):
            return jsonify({"error": "invalid sha"}), 400
    return None


def resolve_file_path(sha: str, rel_path: str, mode: str | None = None) -> Path | None:
    """Resolve a relative path safely, allowing session.json as a special case."""
    sha_ok = require_sha(sha)
    if not sha_ok:
        return None
    if not rel_path or ".." in rel_path.replace("\\", "/") or rel_path.startswith(("/", "\\")):
        return None
    if rel_path == "session.json":
        sess = SESSIONS_DIR / f"{sha_ok}.json"
        return sess if sess.exists() else None
    base = (case_dir(sha_ok, mode)).resolve()
    full = (base / rel_path).resolve()
    try:
        full.relative_to(base)
    except ValueError:
        return None
    return full if full.exists() and full.is_file() else None


def stage_path_allowed(src_path: str) -> bool:
    """P0.2: True only if src_path resolves under an allowed staging root."""
    if not src_path:
        return False
    try:
        real = Path(src_path).resolve(strict=False)
    except Exception:
        return False
    for root in STAGE_ALLOWED_ROOTS:
        try:
            real.relative_to(root.resolve())
            return True
        except ValueError:
            continue
    return False


def _read_llm_key() -> str:
    """LLM API key from the process environment (systemd EnvironmentFile) or
    the LLM env file. Used to build the stage environment and to report
    configured/not-configured to the SPA — the UI never stores secrets and the
    raw value is never sent to the browser."""
    key = (os.environ.get("REVAI_LLM_API_KEY") or "").strip()
    if key:
        return key
    try:
        for line in LLM_ENV_PATH.read_text().splitlines():
            line = line.strip()
            if line.startswith("REVAI_LLM_API_KEY="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    except Exception:
        pass
    return ""


def _read_reviewer_key() -> str:
    """Optional independent reviewer API key from env or llm.env (never echoed)."""
    key = (os.environ.get("REVAI_LLM_REVIEWER_API_KEY") or "").strip()
    if key:
        return key
    try:
        for line in LLM_ENV_PATH.read_text().splitlines():
            line = line.strip()
            if line.startswith("REVAI_LLM_REVIEWER_API_KEY="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    except Exception:
        pass
    return ""


def _llm_key_source() -> str:
    """Where the configured key comes from (for the Settings page hint)."""
    if (os.environ.get("REVAI_LLM_API_KEY") or "").strip():
        return "environment"
    if LLM_ENV_PATH.is_file():
        return str(LLM_ENV_PATH)
    return ""


def load_config() -> dict:
    """Load pipeline UI settings from persistent JSON, merging with defaults.

    Secrets are never stored: any legacy plaintext `llm_api_key` in the JSON is
    scrubbed, and the key is read from the environment / LLM env file.
    """
    cfg = dict(DEFAULT_CONFIG)
    cfg["run_config"] = dict(DEFAULT_RUN_CONFIG)
    if CONFIG_PATH.exists():
        try:
            loaded = json.loads(CONFIG_PATH.read_text())
            if isinstance(loaded, dict):
                saved_rc = loaded.pop("run_config", None)
                cfg.update(loaded)
                if isinstance(saved_rc, dict):
                    cfg["run_config"] = {**DEFAULT_RUN_CONFIG, **saved_rc}
        except Exception:
            pass
    legacy_key = (cfg.get("llm_api_key") or "").strip()
    if legacy_key and legacy_key != "***":
        cfg["llm_api_key"] = ""
        try:
            scrubbed = {k: v for k, v in cfg.items() if k != "llm_api_key"}
            CONFIG_PATH.write_text(json.dumps({**scrubbed, "llm_api_key": ""}, indent=2))
        except Exception:
            pass
    cfg["llm_api_key"] = _read_llm_key()
    cfg["reviewer_api_key"] = _read_reviewer_key()
    return cfg


def save_config(cfg: dict) -> None:
    """Persist pipeline UI settings — never persists the LLM API keys (P0.3)."""
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    safe = dict(cfg)
    safe["llm_api_key"] = ""
    safe["reviewer_api_key"] = ""
    CONFIG_PATH.write_text(json.dumps(safe, indent=2))


def snapshot_run_config() -> dict:
    """Per-run run-config snapshot (plan #8 semantics, 2026-08-07).

    Called ONCE at run start (run_stage / run_all_stages / start_orchestrator)
    and pinned to the run's task + session.json. Every stage of that run uses
    the snapshot; mid-run Settings changes never leak into the in-flight run.
    The persisted run_config is the default for the NEXT run. CLI runs never
    read this — they use REVAI_* env vars only (3 modes, 3 config channels).
    """
    try:
        return dict(load_config().get("run_config") or {})
    except Exception:
        return {}


def persist_run_config_snapshot(sha: str, rc: dict) -> None:
    """Record the per-run snapshot in session.json (audit/trace visibility)."""
    try:
        p = SESSIONS_DIR / f"{sha}.json"
        if not p.exists():
            return
        sess = json.loads(p.read_text())
        sess["run_config"] = rc
        p.write_text(json.dumps(sess, indent=2, default=str))
    except Exception:
        pass


def run_mode_for(_rc: dict | None = None) -> str:
    """The run mode a UI-started stage will use.

    Extracted from get_stage_env so the mode lives in ONE place.
    api_steer needs the same directory the stage will write to, and resolving it
    separately is what produced the P1 defect: the app process had no
    REVAI_RUN_MODE (resolving to logs/<sha>) while each stage got "ui"
    (logs/<sha>/ui), so a steering note was recorded in one place and read from
    the other. Both sides were correct uses of case_dir() -- which is exactly
    why no structural check caught it.
    """
    return "ui"


def get_stage_env(rc: dict | None = None) -> dict[str, str]:
    """Build the environment variables passed to every spawned stage.

    `rc` = per-run run-config snapshot (taken once at run start by
    snapshot_run_config). When None, falls back to the persisted run_config.
    LLM settings are injected only when the UI has explicitly set them,
    otherwise the stage scripts inherit them from the system environment.
    """
    cfg = load_config()
    env: dict[str, str] = {
        # Post-opt standard defaults (S1/S4) — match CLI rebench / S2 ui_default
        "CADRE_FLOSS_PROFILE": os.environ.get("CADRE_FLOSS_PROFILE", "auto"),
        "CADRE_CAPA_ENGINE": os.environ.get("CADRE_CAPA_ENGINE", "auto"),
        "REVAI_RUN_MODE": run_mode_for(rc),
    }
    # LLM backend: the env file is the single source of truth for model choice.
    # The Console may set the DEFAULT model, but role separation is the file's
    # call: setting REVAI_LLM_VERDICT_MODEL here collapsed planner / judgment /
    # reporting onto one model for every console-started run (observed
    # 2026-09-27). So: set only the default, and carry the file's role pins
    # through unchanged.
    llm_model = (cfg.get("llm_model") or "").strip()
    if llm_model:
        env["REVAI_LLM_MODEL"] = llm_model
        env["REVAI_LLM_MODEL_REQUESTED"] = llm_model
    for _role in ("REVAI_LLM_PLANNER_MODEL", "REVAI_LLM_VERDICT_MODEL"):
        if (os.environ.get(_role) or "").strip():
            env[_role] = os.environ[_role]
    llm_api_url = cfg.get("llm_api_url", "").strip()
    if llm_api_url:
        env["REVAI_LLM_API_URL"] = llm_api_url
    llm_reasoning = cfg.get("llm_reasoning", "").strip()
    if llm_reasoning:
        env["REVAI_LLM_REASONING"] = llm_reasoning
    elif (os.environ.get("REVAI_LLM_REASONING") or "").strip():
        env["REVAI_LLM_REASONING"] = os.environ["REVAI_LLM_REASONING"].strip()
    # Key: always from the service environment / LLM env file — never from the
    # UI config (the UI cannot store secrets).
    llm_api_key = _read_llm_key()
    if llm_api_key:
        env["REVAI_LLM_API_KEY"] = llm_api_key
    rev_model = (cfg.get("reviewer_model") or os.environ.get("REVAI_LLM_REVIEWER_MODEL") or "").strip()
    rev_url = (cfg.get("reviewer_api_url") or os.environ.get("REVAI_LLM_REVIEWER_API_URL") or "").strip()
    rev_key = _read_reviewer_key()
    if rev_model:
        env["REVAI_LLM_REVIEWER_MODEL"] = rev_model
    if rev_url:
        env["REVAI_LLM_REVIEWER_API_URL"] = rev_url
    if rev_key:
        env["REVAI_LLM_REVIEWER_API_KEY"] = rev_key
    # Run configuration (budget / retries / timeout scale) — per-run snapshot
    # merged over canonical DEFAULT_RUN_CONFIG so UI & subprocess env agree 1:1
    # even when /opt/samples/pipeline-config.json does not exist yet.
    rc = {**DEFAULT_RUN_CONFIG, **(rc if rc is not None else (cfg.get("run_config") or {}))}
    if rc.get("profile"):
        env["REVAI_RUN_PROFILE"] = str(rc["profile"])
    if rc.get("stage_retries") is not None:
        env["REVAI_STAGE_RETRIES"] = str(int(rc["stage_retries"]))
    if rc.get("tool_retries") is not None:
        env["REVAI_TOOL_RETRIES"] = str(int(rc["tool_retries"]))
    if rc.get("timeout_scale") is not None:
        env["REVAI_TOOL_TIMEOUT_SCALE"] = str(float(rc["timeout_scale"]))
    if rc.get("recursion_limit"):
        env["REVAI_ORCH_RECURSION_LIMIT"] = str(int(rc["recursion_limit"]))
    if rc.get("deep_max_steps"):
        env["REVAI_DEEP_MAX_STEPS"] = str(int(rc["deep_max_steps"]))
    if "retry_transient_only" in rc:
        env["REVAI_RETRY_TRANSIENT_ONLY"] = "1" if rc["retry_transient_only"] else "0"
    # Agent-loop discipline feature toggles (default ON — explicit off only)
    for _key, _flag in (
        ("budget_warnings", "REVAI_BUDGET_WARNINGS"),
        ("redundant_nudge", "REVAI_REDUNDANT_NUDGE"),
        ("hallucination_check", "REVAI_HALLUCINATION_CHECK"),
        ("failure_taxonomy", "REVAI_FAILURE_TAXONOMY"),
    ):
        if _key in rc:
            env[_flag] = "1" if rc[_key] else "0"
    # Optional agentic function-recovery stage (opt-in; self-skips when off)
    if "agentic_recovery" in rc:
        env["REVAI_ENABLE_AGENTIC_RECOVERY"] = "1" if rc["agentic_recovery"] else "0"
    # Optional analysis-stage toggles (emulation oracle / unpack pass / angr-z3 /
    # verifiable artifact generation) — plus the 2026-11-07 additions: the
    # behavioural model (plan #8), the domain-graph deep-dive phase (#20) and
    # its step budget.
    for _key, _flag in (
        ("emulation_oracle", "REVAI_ENABLE_EMULATION_ORACLE"),
        ("unpack_pass", "REVAI_ENABLE_UNPACK_PASS"),
        ("deobfuscation_pass", "ENABLE_DEOBFUSCATION_PASS"),
        ("artifact_gen", "REVAI_ENABLE_ARTIFACT_GEN"),
        ("decoder_verify", "REVAI_ENABLE_DECODER_VERIFY"),
        ("behavioural_model", "REVAI_ENABLE_BEHAVIOURAL_MODEL"),
        ("domain_graph", "REVAI_DOMAIN_GRAPH"),
        ("deep_dive_graph", "REVAI_DEEP_DIVE_GRAPH"),
    ):
        if _key in rc:
            env[_flag] = "1" if rc[_key] else "0"
    if rc.get("deep_dive_graph_max_steps") is not None:
        try:
            env["REVAI_DEEP_DIVE_GRAPH_MAX_STEPS"] = str(
                int(rc["deep_dive_graph_max_steps"]))
        except (TypeError, ValueError):
            pass
    if rc.get("recovery_max_funcs") is not None:
        env["REVAI_AGENTIC_RECOVERY_MAX_FUNCS"] = str(int(rc["recovery_max_funcs"]))
    if rc.get("recovery_tier_cap") is not None:
        env["REVAI_AGENTIC_RECOVERY_TIER_CAP"] = str(int(rc["recovery_tier_cap"]))
    # WinRE dynamic corroboration (optional; ON by default so existing behaviour is
    # unchanged). The Console toggle controls both halves together: the evidence-pack
    # corroboration block and the deterministic report section. An explicit logs
    # root lets a case pull its pack from somewhere other than /opt/winre/logs.
    if "winre_dynamic" in rc:
        _off = "1" if not rc["winre_dynamic"] else "0"
        env["REVAI_DISABLE_DYNAMIC_CORROBORATION"] = _off
        env["REVAI_DISABLE_DYNAMIC_SECTION"] = _off
    # The two gates that used to be CLI-only. ti_enrich is a boolean like the
    # rest; the ceiling is a number, so a bad value must not kill a run -- it
    # falls back to the pipeline default, which is what depth_agent does.
    # 2026-11-07 review: set ONLY when the run config actually carries the
    # key — an unconditional write disabled a service-env REVAI_TI_ENRICH=1
    # for every Console run and masked depth_agent's full-profile ceiling.
    if "ti_enrich" in rc:
        env["REVAI_TI_ENRICH"] = "1" if rc.get("ti_enrich") else "0"
    if rc.get("depth_ceiling_seconds") is not None:
        try:
            env["REVAI_DEPTH_CEILING_SECONDS"] = str(
                int(rc["depth_ceiling_seconds"]))
        except (TypeError, ValueError):
            pass
    # Depth toggle + profile (#26): respect explicit depth=False so fresh browser
    # runs stay fast; opt-in via Run Options / Settings or REVAI_DEPTH env.
    _dp = str(rc.get("depth_profile") or "").strip().lower()
    if rc.get("depth"):
        env["REVAI_DEPTH"] = _dp if _dp in ("d0", "full") else "1"
    elif _dp == "full":
        env["REVAI_DEPTH"] = "full"
    else:
        env["REVAI_DEPTH"] = ""
    # The full profile's step budget. A bad value must not kill a run -- it
    # falls back to depth_agent's own default, which is what it does.
    try:
        env["REVAI_DEPTH_FULL_MAX_STEPS"] = str(
            int(rc.get("depth_full_max_steps") or 16))
    except (TypeError, ValueError):
        env["REVAI_DEPTH_FULL_MAX_STEPS"] = "16"
    if rc.get("winre_logs"):
        env["REVAI_WINRE_LOGS"] = str(rc["winre_logs"])
    # Optional WinRE agentic debugger toggle (Settings / per-run override)
    _agentic_dbg = rc.get("winre_agentic_dbg") if "winre_agentic_dbg" in rc else cfg.get("winre_agentic_dbg")
    if _agentic_dbg:
        env["REVAI_WINRE_AGENTIC_DBG"] = "1"
    elif "winre_agentic_dbg" in rc:
        env["REVAI_WINRE_AGENTIC_DBG"] = "0"
    # Optional WinRE detonation stage (opt-in per run): when set, the orchestrator
    # (or pipeline_single) calls winre_runner before publish; it skips itself when
    # WinRE is not installed/configured.
    if "winre_run" in rc:
        env["REVAI_WINRE_RUN"] = "1" if rc["winre_run"] else "0"
    return env


def _session_pipeline_mode(sha: str) -> str:
    """Return single|standard|large from session (orchestrator prefers single)."""
    try:
        sess = json.loads((SESSIONS_DIR / f"{sha}.json").read_text())
        mode = (sess.get("pipeline_mode") or "").strip().lower()
        if mode in ("single", "standard", "large"):
            return mode
        from v2_lib import resolve_pipeline_mode
        info = resolve_pipeline_mode(sess)
        return info.get("mode") or "single"
    except Exception:
        return "single"


def build_stage_command(stage: str, sha: str, sample_path: str,
                        rc_snapshot: dict | None = None) -> list:
    label, script, extra_args = STAGE_INFO[stage]
    if stage == "intake":
        override = (os.environ.get("CADRE_PIPELINE_MODE") or "single").strip().lower()
        cmd = ["python3", script] + list(extra_args) + [sample_path]
        if override == "single":
            cmd.extend(["--mode", (os.environ.get("CADRE_INTAKE_MODE") or "auto").strip() or "auto"])
        elif override in ("standard", "large"):
            cmd.extend(["--mode", override])
        return cmd
    if stage == "yara_gen":
        try:
            family = Path(sample_path).parent.parent.name
            if not family or family.lower() in ("corpus", "incoming"):
                family = "unknown"
        except Exception:
            family = "unknown"
        return ["python3", script, "--family", family, sha]
    if stage == "deep_dive":
        return ["python3", script, sha]  # deep_dive_agentic — no --mode
    if stage == "depth":
        # Depth is opt-in, so the button must set the gate itself: an operator
        # clicking "Depth" in the Console has already opted in, and requiring
        # them to ALSO export REVAI_DEPTH=1 by hand is the parity gap.
        # An EXPLICIT choice passes through untouched: the run snapshot's
        # depth_profile (d0/full) is set in the child env by get_stage_env,
        # and a server-exported REVAI_DEPTH=full is a profile (#26) that a
        # bare `env REVAI_DEPTH=1` prefix must not flatten — 2026-11-07
        # review: this check used to read the SERVER env only, so a Console
        # run-config "full" was flattened by the prefix.
        cmd = ["python3", script, sha]
        _rc_profile = str((rc_snapshot or {}).get("depth_profile") or ""
                          ).strip().lower()
        if not _rc_profile and not (os.environ.get("REVAI_DEPTH") or "").strip():
            cmd = ["env", "REVAI_DEPTH=1"] + cmd
        return cmd
    if stage == "audit":
        mode = _session_pipeline_mode(sha)
        audit_mode = "large" if mode in ("single", "large") else "standard"
        return ["python3", script, "--mode", audit_mode, sha]
    return ["python3", script] + list(extra_args) + [sha]


def run_stage(sha: str, stage: str, sample_path: str, rc_snapshot: dict | None = None) -> str:
    """Spawn one stage, stream stdout to in-memory + on-disk log.

    G4: manual stage clicks now respect `REVAI_STAGE_RETRIES` (run-config
    value > 0): transient failures are retried automatically; non-transient
    failures surface immediately (human re-clicks).

    Per-run semantics (2026-08-07): rc_snapshot is the run-config captured
    once at run start (snapshot_run_config). All stages of a run share it;
    mid-run Settings edits do not leak in. Callers that don't pass a snapshot
    (standalone single-stage click) capture one now.
    """
    task_id = uuid.uuid4().hex[:12]
    if rc_snapshot is None:
        rc_snapshot = snapshot_run_config()
    cmd = build_stage_command(stage, sha, sample_path, rc_snapshot)
    now = datetime.now(timezone.utc).isoformat()
    with tasks_lock:
        tasks[task_id] = {
            "task_id": task_id, "sha": sha, "stage": stage,
            "status": "running", "started_at": now, "finished_at": None,
            "returncode": None, "command": " ".join(cmd),
            "run_config": rc_snapshot,
            "log": [f"[{now}] $ {' '.join(cmd)}"],
        }
    persist_run_config_snapshot(sha, rc_snapshot)
    state = load_pipeline_state(sha, "ui")
    state.setdefault("stages", {})[stage] = {
        "status": "running", "started_at": now, "returncode": None,
        "log_tail": tasks[task_id]["log"][-50:],
    }
    save_pipeline_state(sha, state, "ui")

    # persistent stage log file
    stage_log_dir = case_dir(sha, "ui") / stage
    stage_log_dir.mkdir(parents=True, exist_ok=True)
    stage_log_path = stage_log_dir / "stage.log"

    # Retry budget from the per-run run-config snapshot (manual clicks; 0 = no retry)
    _rcfg = rc_snapshot
    _retries = int(_rcfg.get("stage_retries") or 0)

    def _log_line(text: str) -> None:
        ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
        tagged = f"[{ts}] {text}"
        with tasks_lock:
            tasks[task_id]["log"].append(tagged)
            if len(tasks[task_id]["log"]) > 2000:
                tasks[task_id]["log"] = tasks[task_id]["log"][-2000:]
        st = load_pipeline_state(sha, "ui")
        st.setdefault("stages", {}).setdefault(stage, {})
        st["stages"][stage]["log_tail"] = tasks[task_id]["log"][-50:]
        save_pipeline_state(sha, st, "ui")

    def _spawn_once(attempt: int) -> tuple[int, list[str]]:
        proc = None
        timed_out = False
        captured: list[str] = []

        def _kill():
            nonlocal timed_out
            timed_out = True
            if proc is not None and proc.poll() is None:
                try:
                    if os.name == "posix":
                        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                    else:
                        terminate_process_tree(proc)
                except Exception:
                    pass
                try:
                    proc.kill()
                except Exception:
                    pass

        timer = threading.Timer(STAGE_TIMEOUT_S, _kill)
        popen_extra = (
            {"start_new_session": True}
            if os.name == "posix"
            else {"creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)}
        )
        try:
            proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=False, bufsize=1,
                cwd="/opt/scripts",
                env={**os.environ, **get_stage_env(rc_snapshot)},
                **popen_extra,
            )
            timer.start()
            with open(stage_log_path, "w", encoding="utf-8", errors="replace") as logf:
                for chunk in iter(proc.stdout.readline, b""):
                    if not chunk:
                        continue
                    line = chunk.decode("utf-8", errors="replace").rstrip()
                    captured.append(line)
                    ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
                    tagged = f"[{ts}] {line}"
                    logf.write(tagged + "\n")
                    logf.flush()
                    _log_line(line)
            try:
                rc = proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                _kill()
                try:
                    rc = proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    rc = -9
            if timed_out:
                rc = -9
                _log_line(f"STAGE TIMEOUT after {STAGE_TIMEOUT_S}s")
        except Exception as e:
            _log_line(f"EXCEPTION: {e}")
            rc = -1
        finally:
            timer.cancel()
        return rc, captured

    def _run():
        attempts = 0
        rc = None
        while True:
            attempts += 1
            rc, captured = _spawn_once(attempts)
            if rc == 0 or attempts > _retries or stage == "audit":
                if rc != 0 and stage == "audit" and _retries:
                    _log_line(
                        "Audit remains red; automatic whole-stage retry is "
                        "disabled because it would replay completed semantic-review calls"
                    )
                break
            tail = " ".join(captured[-200:])
            try:
                sys.path.insert(0, "/opt/scripts")
                from v2_lib import is_transient_failure  # type: ignore
                _transient = is_transient_failure(tail)
            except Exception:
                _transient = False
            if not _transient:
                break
            _log_line(
                f"STAGE transient failure rc={rc} -> retry {attempts}/{_retries}"
            )
        if attempts > 1:
            _log_line(f"STAGE completed after {attempts} attempt(s) rc={rc}")
        now = datetime.now(timezone.utc).isoformat()
        with tasks_lock:
            tasks[task_id]["status"] = "done" if rc == 0 else "error"
            tasks[task_id]["finished_at"] = now
            tasks[task_id]["returncode"] = rc
            if rc == 0:
                tasks[task_id]["log"].append(f"[{now}] {stage} DONE rc=0")
            else:
                tasks[task_id]["log"].append(f"[{now}] {stage} FAILED rc={rc}")
        state = load_pipeline_state(sha, "ui")
        state.setdefault("stages", {}).setdefault(stage, {})
        state["stages"][stage]["status"] = "done" if rc == 0 else "error"
        state["stages"][stage]["finished_at"] = now
        state["stages"][stage]["returncode"] = rc
        save_pipeline_state(sha, state, "ui")

    threading.Thread(target=_run, daemon=True).start()
    return task_id


def run_all_stages(sha: str, sample_path: str) -> str:
    """Run all pipeline stages in sequence. Halts on first failure.

    Per-run semantics: one run-config snapshot for the whole run (captured
    once here), shared by every stage — mid-run Settings edits don't leak in.
    """
    master_id = uuid.uuid4().hex[:12]
    now = datetime.now(timezone.utc).isoformat()
    rc_snapshot = snapshot_run_config()
    with tasks_lock:
        tasks[master_id] = {
            "task_id": master_id, "sha": sha, "stage": "all",
            "status": "running", "started_at": now, "finished_at": None,
            "returncode": None, "command": f"Run All on {sha[:12]}",
            "run_config": rc_snapshot,
            "log": [f"[{now}] === starting Run All on {sha[:12]} ==="],
        }
    def _seq():
        for stage, _, _, _ in STAGES:
            ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
            # HITL verdict-conflict stop (2026-11-07 review, parity with the
            # scripted + agentic spines): before publish, when the gate is on
            # and quick != deep, halt for human review instead of publishing
            # a verdict nobody reconciled.
            if stage.startswith("publish") and (
                    rc_snapshot.get("hitl_verdict")
                    or os.environ.get("REVAI_HITL_VERDICT", "").strip().lower()
                    in ("1", "true", "yes", "on")):
                try:
                    from pipeline_single import _deep_verdict, _quick_verdict
                    qv, dv = _quick_verdict(sha), _deep_verdict(sha)
                except Exception:
                    qv, dv = "", ""
                if qv and dv and qv != dv:
                    with tasks_lock:
                        tasks[master_id]["log"].append(
                            f"[{ts}] HITL stop before {stage}: "
                            f"quick_verdict={qv} deep_verdict={dv} -- "
                            "reconcile and resume manually")
                        tasks[master_id]["status"] = "error"
                        tasks[master_id]["returncode"] = 0
                        tasks[master_id]["finished_at"] = (
                            datetime.now(timezone.utc).isoformat())
                    return
            with tasks_lock:
                tasks[master_id]["log"].append(f"[{ts}] ---> starting stage: {stage}")
            subtask_id = run_stage(sha, stage, sample_path, rc_snapshot=rc_snapshot)
            while True:
                with tasks_lock:
                    st = tasks[subtask_id]["status"]
                if st in ("done", "error"):
                    break
                time.sleep(0.5)
            with tasks_lock:
                rc = tasks[subtask_id]["returncode"]
            ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
            with tasks_lock:
                if rc == 0:
                    tasks[master_id]["log"].append(f"[{ts}] <--- {stage} OK")
                else:
                    tasks[master_id]["log"].append(f"[{ts}] <--- {stage} FAILED rc={rc} -- halting")
                    tasks[master_id]["status"] = "error"
                    tasks[master_id]["returncode"] = rc
                    tasks[master_id]["finished_at"] = datetime.now(timezone.utc).isoformat()
                    return
        ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
        with tasks_lock:
            tasks[master_id]["log"].append(f"[{ts}] === all pipeline stages complete ===")
            tasks[master_id]["status"] = "done"
            tasks[master_id]["returncode"] = 0
            tasks[master_id]["finished_at"] = datetime.now(timezone.utc).isoformat()
    threading.Thread(target=_seq, daemon=True).start()
    return master_id

