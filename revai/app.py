"""app.py — professional web UI for the RevAI malware pipeline.

Workflow:
  1. STAGE  — pick a file + family, click Stage
  2. RUN    — per-stage buttons (intake → quick_scan → deep_dive → function_recovery* → yara_gen → publish → correlate → audit)
            *function_recovery = optional, off by default (Settings → run config)
  3. REVIEW — Evidence tree, rendered reports, raw tool output, live log

State persisted to /opt/samples/logs/<sha>/pipeline-status.json.
"""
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

from flask import Flask, jsonify, render_template, request, Response, send_from_directory, redirect

SESSIONS_DIR = Path("/opt/samples/sessions")
LOGS_DIR = Path("/opt/samples/logs")
SCRIPTS_DIR = Path("/opt/scripts")
sys.path.insert(0, str(SCRIPTS_DIR))
from v2_lib import case_dir, winre_dynamic_status  # noqa: E402
from steering import effective_steering_note  # noqa: E402
from steering_history import (  # noqa: E402
    append_steering_note,
    latest_steering_note,
    read_steering_history,
)
CONFIG_PATH = Path("/opt/samples/pipeline-config.json")
# The LLM API key comes ONLY from the service environment / this env file (the
# same file the systemd unit loads). The UI never stores secrets.
LLM_ENV_PATH = Path(os.environ.get("REVAI_LLM_ENV", "/opt/revai/config/llm.env"))
# P0.2: HTTP staging/orch only accepts samples under these roots (realpath-checked).
STAGE_ALLOWED_ROOTS = (
    Path("/opt/samples/incoming"),
    Path("/opt/samples/mta-routing"),
)
# SPA build (deployed to /opt/scripts/ui/). Fallback: sibling of app.py.
UI_DIST = Path(os.environ.get("CADRE_UI_DIST", str(SCRIPTS_DIR / "ui")))
if not (UI_DIST / "index.html").is_file():
    _local = Path(__file__).resolve().parent / "ui"
    if (_local / "index.html").is_file():
        UI_DIST = _local

# Hard timeout for any single stage in the Flask UI.  The deep-analysis
# stages can take 1–2 hours on large samples, so cap at 4 hours.
STAGE_TIMEOUT_S = int(os.environ.get("STAGE_TIMEOUT_S", "14400"))

DEFAULT_CONFIG = {
    # LLM backend is configured by the user at runtime (env or UI settings).
    # No hardcoded model, API key, endpoint, or reasoning level in code.
    "llm_model": "",
    "llm_api_url": "",
    "llm_api_key": "",
    "llm_reasoning": "",
    "product_mode": "LLM-only · static RE · LangGraph orch",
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

# Settings keys exposed to SPA.
LLM_SETTINGS_KEYS = ("llm_model", "llm_api_url", "llm_api_key", "llm_reasoning", "product_mode")

# Optional WinRE integration settings (non-secret; SSH key is a path only).
WINRE_SETTINGS_KEYS = (
    "winre_enabled", "flare_host", "flare_user", "flare_ssh_port", "flare_ssh_key",
    "winre_logs", "winre_mode", "winre_window", "winre_adaptive", "winre_pesieve",
    "winre_agentic_dbg", "winre_snapshot_gate", "winre_llm_source",
)

# Core spine (static RE + LLM). Dynamic analysis is analyst-optional only.
# CLI: pipeline_single.py / stage_orchestrator.py (no Flare in spine).
STAGES = [
    ("intake",     "intake",     str(SCRIPTS_DIR / "intake_v2.py"),        []),
    ("quick_scan", "quick_scan", str(SCRIPTS_DIR / "quick_scan_v2.py"),   []),
    ("winre_dynamic", "winre_dynamic", str(SCRIPTS_DIR / "winre_runner.py"), []),
    ("deep_dive",  "deep_dive",  str(SCRIPTS_DIR / "deep_dive_agentic.py"), []),
    ("function_recovery", "function_recovery", str(SCRIPTS_DIR / "agentic_recover_v4.py"), []),
    ("artifact_gen", "artifact_gen", str(SCRIPTS_DIR / "artifact_gen.py"), []),
    ("yara_gen",   "yara_gen",   str(SCRIPTS_DIR / "yara_gen_v2.py"),     []),
    # Plan #8 (2026-11-07): the behavioural-model stage joins the Console's
    # registry — self-skips (rc=0) when REVAI_ENABLE_BEHAVIOURAL_MODEL is
    # unset, the same contract as function_recovery/artifact_gen. Without
    # this row the Console could not run stage 4.7 at all.
    ("behavioural_model", "behavioural_model", str(SCRIPTS_DIR / "behavioural_model.py"), []),
    ("publish",    "publish",    str(SCRIPTS_DIR / "publish_report_v2.py"), ["--template", "full"]),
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
    "function_recovery": ["deep_dive"],
    "artifact_gen": ["deep_dive"],
    "yara_gen": ["deep_dive"],
    # The behavioural model reads the run's artifacts (the domain ledger and
    # iocs.json); the scripted spine inserts it after yara_gen, before publish.
    "behavioural_model": ["yara_gen"],
    "publish": ["yara_gen"],
    "correlate": ["publish"],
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

# Root-level files that are not stored in a stage sub-directory but conceptually
# belong to one pipeline stage. Used by /api/evidence to avoid a confusing "root"
# bucket in the evidence tree.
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

# in-memory task registry
tasks: dict = {}
tasks_lock = threading.Lock()

app = Flask(__name__)


# ============== filesystem helpers ==============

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
        case_dir(sha, m) / "verdict.json" for m in ("ui", "agentic", "scripted")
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
            })
        except Exception as e:
            out.append({"sha256": sf.stem, "sha_short": sf.stem[:12], "display_name": sf.stem[:12],
                        "group": "error", "date_bucket": "Older", "error": str(e)})
    return out


# Preset jq-like paths for Raw Audit pane (V5.17) — mirrors RAW-AUDIT-CHEATSHEET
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


def list_json_artifacts(sha: str) -> list:
    """JSON files under logs/<sha> suitable for Raw Audit."""
    base = case_dir(sha)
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
            "windows_powershell": "scp -i $env:USERPROFILE\\.ssh\\remnux-lab-key C:\\path\\to\\sample.exe remnux@<remnux-ip>:/opt/samples/incoming/user-drop/",
            "windows_cmd": "scp -i %USERPROFILE%\\.ssh\\remnux-lab-key C:\\path\\to\\sample.exe remnux@<remnux-ip>:/opt/samples/incoming/user-drop/",
            "linux_mac": "scp -i ~/.ssh/remnux-lab-key /path/to/sample.exe remnux@<remnux-ip>:/opt/samples/incoming/user-drop/",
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
    # Initialize progress file
    prog_dir = case_dir(sha)
    prog_dir.mkdir(parents=True, exist_ok=True)
    prog_path = prog_dir / "intake-progress.json"
    prog_path.write_text(json.dumps({
        "sha": sha, "stage": "starting", "pct": 0,
        "started_at": datetime.now(timezone.utc).isoformat(),
        "msg": "launching intake_v2.py",
    }))
    # Delegate to intake_v2.py so Ghidra + IDA bootstrap actually runs.
    try:
        proc = subprocess.run(
            ["python3", str(SCRIPTS_DIR / "intake_v2.py"),
             str(src), "--project-name", family_clean],
            capture_output=True, text=True, timeout=1800,
            cwd="/opt/scripts",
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


@app.route("/api/intake-progress/<sha>")
def api_intake_progress(sha):
    """Return the latest intake progress for a sample (UI polling endpoint)."""
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    p = case_dir(sha, _mode_from_request()) / "intake-progress.json"
    if not p.exists():
        return jsonify({"stage": "none", "pct": 0, "msg": "no intake started"})
    try:
        return jsonify(json.loads(p.read_text()))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ============== state persistence ==============

def get_status_path(sha: str, mode: str | None = None) -> Path:
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    return case_dir(sha, mode) / "pipeline-status.json"


def load_pipeline_state(sha: str, mode: str | None = None) -> dict:
    p = get_status_path(sha, mode)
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
                p = case_dir(sha, mode) / dir_name / art
            else:
                if art == "session.json":
                    p = SESSIONS_DIR / f"{sha}.json"
                else:
                    p = case_dir(sha, mode) / art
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


@app.before_request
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
    if CONFIG_PATH.exists():
        try:
            cfg.update(json.loads(CONFIG_PATH.read_text()))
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
    return cfg


def save_config(cfg: dict) -> None:
    """Persist pipeline UI settings — never persists the LLM API key (P0.3)."""
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    safe = dict(cfg)
    safe["llm_api_key"] = ""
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
    # Run configuration (budget / retries / timeout scale) — per-run snapshot
    # (default = persisted run_config) becomes env vars so every spawned stage
    # (orchestrator, quick_scan, deep dive) picks them up via v2_lib.run_profile().
    rc = rc if rc is not None else (cfg.get("run_config") or {})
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
    # The depth profile (#26): "d0" or "full". Absent leaves the exported
    # env (or the default) in place, so a CLI-exported REVAI_DEPTH=full is
    # never silently downgraded by a Console run that did not choose one.
    _dp = str(rc.get("depth_profile") or "").strip().lower()
    if _dp in ("d0", "full"):
        env["REVAI_DEPTH"] = _dp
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



# ============== stage runner ==============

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
                    proc.kill()
                except Exception:
                    pass

        timer = threading.Timer(STAGE_TIMEOUT_S, _kill)
        try:
            proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=False, bufsize=1,
                cwd="/opt/scripts",
                env={**os.environ, **get_stage_env(rc_snapshot)},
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
                proc.kill()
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


# ============== routes ==============

def _spa_index():
    """Serve React SPA index.html when built; else fall back to legacy Jinja."""
    idx = UI_DIST / "index.html"
    if idx.is_file():
        return send_from_directory(UI_DIST, "index.html")
    return render_template(
        "index.html",
        stages=[s[0] for s in STAGES],
        stage_labels={s[0]: s[1] for s in STAGES},
        stage_details=STAGE_DETAILS,
    )


@app.route("/")
def index():
    return _spa_index()


@app.route("/legacy")
def legacy_ui():
    """Jinja UI retired — redirect to the RevAI Console."""
    return redirect("/", code=302)


@app.route("/assets/<path:filename>")
def spa_assets(filename):
    assets = UI_DIST / "assets"
    if not assets.is_dir():
        return jsonify({"error": "SPA not deployed"}), 404
    return send_from_directory(assets, filename)


@app.route("/api/samples")
def api_samples():
    return jsonify(list_samples())


@app.route("/api/json-presets")
def api_json_presets():
    """Preset queries for Raw Audit pane (V5.17)."""
    return jsonify(JSON_QUERY_PRESETS)


@app.route("/api/json-files/<sha>")
def api_json_files(sha):
    if not re.fullmatch(r"[0-9a-fA-F]{64}", sha or ""):
        return jsonify({"error": "invalid sha"}), 400
    return jsonify(list_json_artifacts(sha))


@app.route("/api/json-query/<sha>", methods=["POST"])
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


@app.route("/api/pipeline-map")
def api_pipeline_map():
    """Describe the pipeline for the Console help/landing screens (SSoT: STAGES)."""
    cfg = load_config()
    return jsonify({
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


@app.route("/api/browse")
def api_browse():
    return jsonify({"dirs": list_browser_dirs(), "upload": get_upload_instructions()})


def _settings_public(cfg: dict) -> dict:
    """LLM-only surface for SPA (+ run_config for the Run-config panel).

    Never echoes the API key: the browser only learns whether a key is
    configured and where it is read from (the key itself lives in
    /opt/revai/config/llm.env / the service environment).
    """
    out = {k: cfg.get(k, DEFAULT_CONFIG.get(k, "")) for k in LLM_SETTINGS_KEYS}
    out["product_mode"] = cfg.get("product_mode") or DEFAULT_CONFIG["product_mode"]
    out["run_config"] = cfg.get("run_config") or {}
    key = out.get("llm_api_key") or ""
    out["llm_api_key"] = ""
    out["llm_api_key_set"] = bool(key and key != "***")
    out["llm_key_source"] = _llm_key_source()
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
    "ti_enrich", "depth_ceiling_seconds",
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


@app.route("/api/settings", methods=["GET"])
def api_settings_get():
    """Return LLM settings for the SPA."""
    return jsonify(_settings_public(load_config()))


@app.route("/api/settings", methods=["POST"])
def api_settings_post():
    """Persist LLM settings + run configuration (budget/retries/timeout)."""
    data = request.get_json(force=True, silent=True) or {}
    cfg = load_config()
    for key in LLM_SETTINGS_KEYS:
        if key not in data:
            continue
        if key == "llm_api_key":
            # The UI never stores secrets: key submissions are ignored here.
            # Configure the key in /opt/revai/config/llm.env (read by the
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
        rc = {}
        for key in _RUN_CONFIG_KEYS:
            if key in data["run_config"]:
                rc[key] = data["run_config"][key]
        cfg["run_config"] = rc
    cfg["product_mode"] = DEFAULT_CONFIG["product_mode"]
    save_config(cfg)
    return jsonify({"ok": True, "config": _settings_public(load_config())})


@app.route("/api/modes/<sha>")
def api_modes(sha):
    """List available run modes (subdirectories) for a sample."""
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    base = LOGS_DIR / sha
    modes = []
    if base.is_dir():
        for d in sorted(base.iterdir()):
            if d.is_dir() and d.name not in ("deep_dive", "quick_scan", "publish", "correlate", "agentic_recovery", "ghidra-snapshots", "ida-snapshots"):
                modes.append(d.name)
    return jsonify({"sha": sha, "modes": modes})


@app.route("/api/status/<sha>")
def api_status(sha):
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    mode = _mode_from_request()
    return jsonify(infer_pipeline_state(sha, mode))


@app.route("/api/deps/<sha>")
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


@app.route("/api/task/<task_id>")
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


@app.route("/api/stage", methods=["POST"])
def api_stage():
    data = request.get_json(force=True, silent=True) or {}
    src = data.get("src_path", "").strip()
    family = data.get("family", "unknown").strip() or "unknown"
    if not src:
        return jsonify({"ok": False, "error": "src_path required"}), 400
    result = stage_sample(src, family=family)
    return jsonify(result) if result.get("ok") else (jsonify(result), 400)


@app.route("/api/run/<sha>/<stage>", methods=["POST"])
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



@app.route("/api/steer/<sha>", methods=["GET", "POST"])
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
    case = case_dir(sha, mode=run_mode_for(sha))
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


@app.route("/api/run_all/<sha>", methods=["POST"])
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


@app.route("/api/reset/<sha>", methods=["POST"])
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
    log_dir = (case_dir(sha)).resolve()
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


def _evidence_tree(sha: str, mode: str | None = None) -> list[dict]:
    """Full evidence file tree for a sample (logs + session.json)."""
    base = case_dir(sha, mode)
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


# Curated report catalog (product policy — not a frontend regex).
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


@app.route("/api/evidence/<sha>")
def api_evidence(sha):
    """Return the evidence file tree for a sample (logs + session.json)."""
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    mode = _mode_from_request()
    return jsonify(_evidence_tree(sha, mode))


@app.route("/api/artifacts/<sha>/reports")
def api_artifacts_reports(sha):
    """Curated report catalog for the RevAI Console (Reports mode)."""
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    mode = _mode_from_request()
    internals = request.args.get("internals", "").lower() in ("1", "true", "yes")
    files = curated_reports(sha, mode=mode, internals=internals)
    return jsonify({"sha": sha, "mode": "reports", "internals": internals, "files": files})


@app.route("/api/file/<sha>")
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


@app.route("/api/download/<sha>")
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


@app.route("/api/render/<sha>")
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


# ---------------------------------------------------------------------------
# Ghidra write-back (rename / bookmark / rollback)
# ---------------------------------------------------------------------------

@app.route("/api/annotate/<sha>")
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


@app.route("/api/annotate/<sha>/apply", methods=["POST"])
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


@app.route("/api/annotate/<sha>/rollback", methods=["POST"])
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


# ---------------------------------------------------------------------------
# IDA write-back (rename / bookmark / comment / rollback) — local idasql
# ---------------------------------------------------------------------------

@app.route("/api/ida-annotate/<sha>")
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


@app.route("/api/ida-annotate/<sha>/apply", methods=["POST"])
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


@app.route("/api/ida-annotate/<sha>/rollback", methods=["POST"])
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


# ---------------------------------------------------------------------------
# HITL #2 (manual approval of low-confidence annotations) + HITL #3
# (critical-impact findings). Pairs with the hitl modules.
# ---------------------------------------------------------------------------

# Mirror of hitl-2-confidence.py threshold. Keep in sync.
HITL_2_CONFIDENCE_THRESHOLD = 50
# Critical-impact tags (HITL #3 cross-reference).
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


@app.route("/api/hitl/<sha>/pending", methods=["GET"])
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
        _base = case_dir(sha, _m)
        for _rel in (_base / "deep-dive.json", _base / "deep_dive" / "05-deep-dive.json"):
            if _rel.exists():
                dd_path = _rel
                break
        if dd_path is not None:
            break
    if dd_path is None:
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


@app.route("/api/hitl/<sha>/approve", methods=["POST"])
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


@app.route("/api/hitl/<sha>/reject", methods=["POST"])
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


# --- Orchestration Cockpit (LangGraph stage_orchestrator) ---

ORCH_TOOL_TO_STAGE = {
    "run_intake": "intake",
    "run_quick_scan": "quick_scan",
    "run_winre_dynamic": "winre_dynamic",
    "run_deep_dive_agentic": "deep_dive",
    "run_function_recovery": "function_recovery",
    "run_artifact_gen": "artifact_gen",
    "run_behavioural_model": "behavioural_model",
    "behavioural_model": "behavioural_model",
    "run_yara_gen": "yara_gen",
    "run_publish": "publish",
    "run_section_publish": "correlate",
    "run_audit": "audit",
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
    root = case_dir(sha, mode)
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
    if not progress.get("tools") and isinstance(trace.get("events"), list):
        rebuilt: list[dict] = []
        for ev in trace["events"]:
            if not isinstance(ev, dict):
                continue
            name = ev.get("tool")
            if not name:
                continue
            ok_ev = ev.get("ok")
            rc_ev = ev.get("rc")
            rebuilt.append({
                "tool": name,
                "stage": ORCH_TOOL_TO_STAGE.get(name),
                "status": "done" if (ok_ev is True or rc_ev == 0) else "error",
                "rc": rc_ev,
                "duration_s": ev.get("elapsed_s"),
            })
        if rebuilt:
            progress["tools"] = rebuilt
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
        ps = subprocess.run(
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
        "artifacts": {
            "orchestrator_log": log_path.is_file(),
            "orchestrator_trace": (root / "orchestrator_trace.json").is_file(),
            "quality_gate": (root / "quality-gate.json").is_file(),
            "pipeline_audit": (root / "pipeline-audit.json").is_file(),
        },
    }


def start_orchestrator(sha: str | None, sample_path: str | None) -> dict:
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
    # Per-run semantics: one run-config snapshot for the whole orchestrated run
    rc_snapshot = snapshot_run_config()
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
            popen_kw = {"start_new_session": True} if os.name == "posix" else {}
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


@app.route("/api/orch/start", methods=["POST"])
def api_orch_start():
    data = request.get_json(force=True, silent=True) or {}
    sha = (data.get("sha") or "").strip() or None
    sample_path = (data.get("sample_path") or "").strip() or None
    if sha and (SESSIONS_DIR / f"{sha}.json").exists() and not data.get("force_intake"):
        # Resume existing session via --sha
        result = start_orchestrator(sha, None)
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
        result = start_orchestrator(sha, sample_path)
    return jsonify(result) if result.get("ok") else (jsonify(result), 400)


@app.route("/api/orch/<sha>/stop", methods=["POST"])
def api_orch_stop(sha):
    sha = require_sha(sha)
    if not sha:
        return jsonify({"ok": False, "error": "invalid sha"}), 400
    killed = []
    with _orch_procs_lock:
        proc = _orch_procs.get(sha)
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
                    killed.append("flask_child")
            except Exception as e:
                return jsonify({"ok": False, "error": str(e)}), 500
    # Best-effort sweep for any remaining stage / SQL / WinRE descendant
    # holding the exact sample SHA (e.g. tools launched in their own session).
    try:
        self_pid = os.getpid()
        ps = subprocess.run(["pgrep", "-af", sha], capture_output=True, text=True, timeout=5)
        for line in (ps.stdout or "").splitlines():
            parts = line.strip().split(None, 1)
            if not parts or not parts[0].isdigit():
                continue
            pid = int(parts[0])
            if pid == self_pid or pid == 1 or "pgrep" in (parts[1] if len(parts) > 1 else ""):
                continue
            try:
                os.kill(pid, signal.SIGKILL)
                killed.append(str(pid))
            except OSError:
                pass
    except Exception:
        pass
    return jsonify({"ok": True, "killed": killed, "sha": sha})


@app.route("/api/orch/<sha>/live")
def api_orch_live(sha):
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    mode = _mode_from_request()
    return jsonify(orch_live_payload(sha, mode))


@app.route("/api/winre/status/<sha>")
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


@app.route("/api/winre/attest", methods=["POST"])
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


@app.route("/api/winre/test", methods=["POST"])
def api_winre_test():
    """Test the FlareVM connection with the configured settings (no detonation)."""
    try:
        from winre_runner import probe

        return jsonify(probe())
    except Exception as e:
        return jsonify({"ok": False, "error": f"{type(e).__name__}: {e}"})


@app.route("/api/winre/run/<sha>", methods=["POST"])
def api_winre_run(sha):
    """Start an optional WinRE detonation for this case (background).

    Refuses when the switch is off / WinRE is unavailable, and when a run is
    already in flight. Status is read back from the case's winre-run.json.
    """
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    try:
        from winre_runner import availability, read_run_status, run_dynamic
    except Exception as e:
        return jsonify({"ok": False, "error": f"winre_runner unavailable: {e}"}), 500
    case_mode = _mode_from_request() or run_mode_for(None)
    status = read_run_status(sha, mode=case_mode) or {}
    if status.get("state") == "running":
        return jsonify({"ok": False, "error": "winre_run_already_running", "status": status}), 409
    ok, reason = availability()
    if not ok:
        return jsonify({"ok": False, "error": reason}), 400

    def _run() -> None:
        try:
            run_dynamic(sha, case_mode=case_mode)
        except Exception as e:  # recorded in winre-run.json by the runner
            print(f"[winre] run failed: {type(e).__name__}: {e}", flush=True)

    threading.Thread(target=_run, daemon=True).start()
    return jsonify({"ok": True, "started": True, "sha": sha, "mode": case_mode}), 202


@app.route("/api/graph")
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


@app.route("/api/orch/<sha>/trace")
def api_orch_trace(sha):
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    raw_mode = (request.args.get("mode") or "").strip()
    mode = _mode_from_request()
    p = case_dir(sha, mode) / "orchestrator_trace.json"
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


@app.route("/api/orch/<sha>/progress/stream")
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
    progress_path = case_dir(sha, mode) / "deep_dive" / "deep-dive-progress.jsonl"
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


@app.route("/api/quality/<sha>")
def api_quality(sha):
    sha = require_sha(sha)
    if not sha:
        return jsonify({"error": "invalid sha"}), 400
    mode = _mode_from_request()
    sys.path.insert(0, str(SCRIPTS_DIR))
    try:
        from report_quality import evaluate_sha_publish_quality
        q = evaluate_sha_publish_quality(LOGS_DIR, sha)
    except Exception as e:
        q = {"ok": False, "error": str(e)}
    deep = _load_json_safe(case_dir(sha, mode) / "deep_dive" / "agentic_deep_dive.json")
    q["deep_checklist_ok"] = deep.get("checklist_ok")
    q["deep_sql_deep_ok"] = deep.get("sql_deep_ok")
    q["deep_tool_calls"] = deep.get("successful_tool_calls")
    try:
        from closure_review import build_closure_review
        q["closure_review"] = build_closure_review(case_dir(sha, mode))
    except Exception as e:
        q["closure_review"] = {"schema": "revai-closure-review/v1", "error": str(e)}
    return jsonify(q)


@app.route("/api/orch/active")
def api_orch_active():
    """List running orchestrators (Flask-managed or CLI)."""
    active = []
    with _orch_procs_lock:
        for sha, proc in list(_orch_procs.items()):
            if proc.poll() is None and require_sha(sha):
                active.append({"sha": sha, "pid": proc.pid, "source": "flask"})
    try:
        ps = subprocess.run(["pgrep", "-af", "stage_orchestrator"], capture_output=True, text=True, timeout=5)
        for line in (ps.stdout or "").splitlines():
            if "python" not in line:
                continue
            m = re.search(r"--sha\s+([a-fA-F0-9]{64})", line)
            if not m:
                continue
            sha = m.group(1).lower()
            pid = line.strip().split()[0]
            if pid.isdigit():
                active.append({"sha": sha, "pid": int(pid), "source": "cli", "cmd": line[:200]})
    except Exception:
        pass
    return jsonify({"active": active})


# --- HITL #3 (critical findings) ---

@app.route("/api/hitl/<sha>/critical", methods=["GET"])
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


@app.route("/favicon.svg")
@app.route("/favicon.ico")
def spa_favicon():
    for name in ("favicon.svg", "favicon.ico"):
        p = UI_DIST / name
        if p.is_file():
            return send_from_directory(UI_DIST, name)
    return ("", 204)


@app.route("/<path:path>")
def spa_catch_all(path: str):
    """Client-side routes → index.html. Never shadow /api/*."""
    if path.startswith("api/") or path == "api":
        return jsonify({"error": "not found"}), 404
    if path == "legacy":
        return legacy_ui()
    # Prefer real files from dist (e.g. vite.svg)
    candidate = (UI_DIST / path).resolve()
    try:
        candidate.relative_to(UI_DIST.resolve())
    except ValueError:
        return _spa_index()
    if candidate.is_file():
        return send_from_directory(UI_DIST, path)
    return _spa_index()


if __name__ == "__main__":
    import socket
    _hostname = socket.gethostname()
    _local_ip = socket.gethostbyname(_hostname)
    print("=== RevAI Pipeline UI ===")
    print("  Listening on 0.0.0.0:5000")
    print(f"  SPA dist: {UI_DIST} (exists={ (UI_DIST / 'index.html').is_file() })")
    print(f"  Open http://{_local_ip}:5000 in browser")
    print(f"  Legacy Jinja: http://{_local_ip}:5000/legacy")
    app.run(host="0.0.0.0", port=5000, debug=False, threaded=True)
