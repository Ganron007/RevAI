#!/usr/bin/env python3
"""winre_runner.py — optional WinRE (FlareVM) dynamic detonation driver for RevAI.

RevAI is static-first. This module runs ONLY when the operator opts in (the
Console's "Dynamic analysis (WinRE)" panel / `REVAI_WINRE_ENABLED=1`) and WinRE
is installed at ``/opt/winre`` (see docs/WINRE-REMOTE.md). It builds the WinRE
remote-driver command, exports the FlareVM settings WinRE reads (`FLARE_*`),
streams the run to a log, then verifies the detonation pack so publish can
attach the presence-gated dynamic-corroboration block.

Settings resolution — non-secret values live in the Console config
(``/opt/samples/pipeline-config.json``) and are overridable by env / CLI:

  winre_enabled        REVAI_WINRE_ENABLED        0         master switch
  flare_host           FLARE_HOST                 ""        FlareVM IP/host
  flare_user           FLARE_USER                 FLARE-VM
  flare_ssh_port       FLARE_SSH_PORT             22
  flare_ssh_key        FLARE_SSH_KEY              ~/.ssh/winre-flare (path only)
  winre_logs           REVAI_WINRE_LOGS           /opt/winre/logs
  winre_mode           REVAI_WINRE_MODE           agentic   static|agentic
  winre_window         REVAI_WINRE_WINDOW         150       --max-seconds
  winre_adaptive       REVAI_WINRE_ADAPTIVE       0/unset  --adaptive (opt-in)
  winre_pesieve        REVAI_WINRE_PESIEVE        1         --pesieve
  winre_agentic_dbg    REVAI_WINRE_AGENTIC_DBG    0         --agentic-dbg
  winre_snapshot_gate  REVAI_WINRE_SNAPSHOT_GATE  enforce   observe|enforce|off
                       REVAI_WINRE_ROOT           /opt/winre
                       REVAI_WINRE_PY             <root>/venv/bin/python
                       REVAI_WINRE_TIMEOUT        3600      subprocess seconds

Every failure is recorded (``winre-run.json``), never raised into the pipeline:
a missing FlareVM or key leaves the static run untouched — reports stay
presence-gated and byte-identical to a WinRE-less install.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from revai.core.process_util import run_process_group
except ImportError:
    from core.process_util import run_process_group

CONFIG_PATH = Path(os.environ.get("REVAI_PIPELINE_CONFIG", "/opt/samples/pipeline-config.json"))
DEFAULT_ROOT = Path("/opt/winre")
DEFAULT_LOGS = Path("/opt/winre/logs")

# Config JSON keys (non-secret; the Console Settings panel writes these).
_CONFIG_KEYS = {
    "enabled": "winre_enabled",
    "flare_host": "flare_host",
    "flare_user": "flare_user",
    "flare_ssh_port": "flare_ssh_port",
    "flare_ssh_key": "flare_ssh_key",
    "logs_root": "winre_logs",
    "mode": "winre_mode",
    "window": "winre_window",
    "adaptive": "winre_adaptive",
    "pesieve": "winre_pesieve",
    "agentic_dbg": "winre_agentic_dbg",
    "snapshot_gate": "winre_snapshot_gate",
    "llm_source": "winre_llm_source",
    "timeout": "winre_timeout",
}

# Environment overrides (CLI / per-run).
_ENV_KEYS = {
    "enabled": "REVAI_WINRE_ENABLED",
    "flare_host": "FLARE_HOST",
    "flare_user": "FLARE_USER",
    "flare_ssh_port": "FLARE_SSH_PORT",
    "flare_ssh_key": "FLARE_SSH_KEY",
    "logs_root": "REVAI_WINRE_LOGS",
    "mode": "REVAI_WINRE_MODE",
    "window": "REVAI_WINRE_WINDOW",
    "adaptive": "REVAI_WINRE_ADAPTIVE",
    "pesieve": "REVAI_WINRE_PESIEVE",
    "agentic_dbg": "REVAI_WINRE_AGENTIC_DBG",
    "snapshot_gate": "REVAI_WINRE_SNAPSHOT_GATE",
    "llm_source": "REVAI_WINRE_LLM_SOURCE",
    "timeout": "REVAI_WINRE_TIMEOUT",
}

_BOOL_TRUE = ("1", "true", "yes", "on")
_BOOL_FALSE = ("0", "false", "no", "off")

#: Control-plane vs FlareVM clock tolerance (seconds). Beyond this, WinRE's
#: dynamic freshness check can reject a good detonation as stale.
CLOCK_SKEW_WARN_S = 120.0


def _as_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    s = str(value if value is not None else "").strip().lower()
    if s in _BOOL_TRUE:
        return True
    if s in _BOOL_FALSE:
        return False
    return default


def _as_int(value: Any, default: int) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _load_config() -> dict:
    try:
        return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _load_winre_lab_env(root: Path) -> dict[str, str]:
    """Read non-secret lab settings from WinRE config/lab.env (fallback: legacy .env).

    Honors WINRE_LAB_ENV / WINRE_ENV overrides when set, matching
    `_winre_env_files`. Never leaks or requires LLM credentials.
    """
    candidates: list[Path] = []
    override = os.environ.get("WINRE_ENV", "").strip()
    lab_override = os.environ.get("WINRE_LAB_ENV", "").strip()
    if override:
        candidates.append(Path(override))
    else:
        candidates.append(Path(lab_override) if lab_override else (root / "config" / "lab.env"))
        candidates.append(root / ".env")
    out: dict[str, str] = {}
    for path in candidates:
        if not path.is_file():
            continue
        for k, v in _read_env_file(path).items():
            if v != "":
                out.setdefault(k, v)
    return out


def settings() -> dict:
    """Resolved WinRE settings: process env > Console JSON > lab.env > legacy .env > default."""
    cfg = _load_config()
    root = Path(str(os.environ.get("REVAI_WINRE_ROOT") or DEFAULT_ROOT))
    lab_env = _load_winre_lab_env(root)

    _LAB_ENV_KEYS: dict[str, tuple[str, ...]] = {
        "flare_host": ("FLARE_HOST",),
        "flare_user": ("FLARE_USER",),
        "flare_ssh_port": ("FLARE_SSH_PORT",),
        "flare_ssh_key": ("FLARE_SSH_KEY",),
        "logs_root": ("WINRE_PIPELINE_LOGS", "REVAI_WINRE_LOGS"),
        "snapshot_gate": ("WINRE_SNAPSHOT_GATE",),
    }

    def pick(name: str, default: Any) -> Any:
        env = os.environ.get(_ENV_KEYS[name])
        if env is not None and str(env).strip() != "":
            return env
        val = cfg.get(_CONFIG_KEYS[name])
        if val is not None and not (isinstance(val, str) and not val.strip()):
            return val
        for lk in _LAB_ENV_KEYS.get(name, ()):
            lv = lab_env.get(lk)
            if lv is not None and str(lv).strip() != "":
                return lv
        return default

    py = Path(str(os.environ.get("REVAI_WINRE_PY") or (root / "venv" / "bin" / "python")))
    key = str(pick("flare_ssh_key", "~/.ssh/winre-flare"))
    llm_source = str(pick("llm_source", "winre_env")).strip().lower() or "winre_env"
    return {
        "enabled": _as_bool(pick("enabled", "0")),
        "flare_host": str(pick("flare_host", "")).strip(),
        "flare_user": str(pick("flare_user", "FLARE-VM")).strip() or "FLARE-VM",
        "flare_ssh_port": _as_int(pick("flare_ssh_port", 22), 22),
        "flare_ssh_key": str(Path(key).expanduser()),
        "root": root,
        "python": py,
        "logs_root": Path(str(pick("logs_root", str(DEFAULT_LOGS)))),
        "mode": (str(pick("mode", "agentic")).strip().lower() or "agentic"),
        "window": _as_int(pick("window", 150), 150),
        # None means UNSET, and unset must reach WinRE as unset (see below).
        "adaptive": _as_bool(pick("adaptive", None), None),
        "pesieve": _as_bool(pick("pesieve", "1"), True),
        "agentic_dbg": _as_bool(pick("agentic_dbg", "0"), False),
        # WinRE's own default is `enforce`; the bridge used to hard-default this
        # to `observe` and export it, so simply opting into RevAI-driven dynamic
        # analysis silently DISABLED the restore gate. Process env beats WinRE's
        # env file, so WinRE's default could never reassert. Unset stays unset.
        "snapshot_gate": (str(pick("snapshot_gate", "")).strip().lower()
                          or None),
        # Retain the setting for old configs, but legacy `inherit` no longer
        # permits cross-project credential/model inheritance.
        "llm_source": "winre_env" if llm_source == "inherit" else llm_source,
        "timeout": _as_int(pick("timeout", 3600), 3600),
    }


def _read_env_file(path: Path) -> dict:
    """Parse a KEY=VALUE env file (no expansion, no execution). Fail-open."""
    out: dict[str, str] = {}
    try:
        for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            key, _, val = s.partition("=")
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key:
                out[key] = val
    except Exception:
        pass
    return out


def _is_loopback_url(url: str) -> bool:
    """True when URL points to a local loopback endpoint (Ollama/vLLM/LM Studio)."""
    try:
        from urllib.parse import urlsplit
        host = (urlsplit(str(url or "").strip()).hostname or "").lower()
        return host in ("127.0.0.1", "localhost", "::1")
    except ValueError:
        return False


def _winre_env_files(cfg: dict) -> list[tuple[str, Path]]:
    """Ordered WinRE env files: explicit override > config/{llm,lab}.env > legacy .env."""
    override = os.environ.get("WINRE_ENV", "").strip()
    if override:
        return [("explicit", Path(override))]
    root = Path(str(cfg.get("root") or DEFAULT_ROOT))
    llm_override = os.environ.get("WINRE_LLM_ENV", "").strip()
    lab_override = os.environ.get("WINRE_LAB_ENV", "").strip()
    files: list[tuple[str, Path]] = []
    files.append(("llm", Path(llm_override) if llm_override else (root / "config" / "llm.env")))
    files.append(("lab", Path(lab_override) if lab_override else (root / "config" / "lab.env")))
    files.append(("legacy", root / ".env"))
    return files


def _winre_env_path(cfg: dict) -> Path:
    """Primary WinRE env path (config/llm.env when present, else legacy .env)."""
    for _kind, path in _winre_env_files(cfg):
        if path.is_file():
            return path
    override = os.environ.get("WINRE_ENV", "").strip()
    if override:
        return Path(override)
    return Path(str(cfg.get("root") or DEFAULT_ROOT)) / "config" / "llm.env"


_LEGACY_WINRE_ENV_WARNED = False


def resolve_winre_llm(cfg: dict) -> tuple[dict, dict]:
    """Resolve only WinRE-owned LLM settings for a spawned process.

    Precedence: process `WINRE_LLM_*` > `config/llm.env` (+ `config/lab.env`)
    > legacy `<root>/.env` (with one-line deprecation notice). RevAI's
    `REVAI_LLM_*` variables and llm.env never supply WinRE defaults.

    Loopback endpoints (127.0.0.1 / localhost / ::1) allow a blank API key to
    match WinRE standalone Ollama/vLLM behavior.
    """
    global _LEGACY_WINRE_ENV_WARNED
    meta: dict = {"source": "none", "configured": False, "model": None,
                  "mode": cfg.get("mode"), "policy": "separate_winre_config"}
    winre_env: dict[str, str] = {}
    for kind, path in _winre_env_files(cfg):
        if not path.is_file():
            continue
        if kind == "legacy" and not _LEGACY_WINRE_ENV_WARNED:
            _LEGACY_WINRE_ENV_WARNED = True
            print(
                f"[winre_runner] deprecation notice: loaded legacy {path}; "
                "prefer config/llm.env and config/lab.env (v3.1.0+).",
                file=sys.stderr,
                flush=True,
            )
        for k, v in _read_env_file(path).items():
            winre_env.setdefault(k, v)
    values: dict[str, str] = {}
    sources = {}
    keys = {key for key in (*winre_env, *os.environ)
            if key.startswith("WINRE_LLM_")}
    for winre_key in sorted(keys):
        val = os.environ.get(winre_key) or winre_env.get(winre_key)
        if val:
            values[winre_key] = val
            sources[winre_key] = "process" if os.environ.get(winre_key) else "winre_env"
    distinct_sources = set(sources.values())
    meta["source"] = (next(iter(distinct_sources)) if len(distinct_sources) == 1
                      else "mixed" if distinct_sources else "none")
    meta["sources"] = sources
    meta["model"] = values.get("WINRE_LLM_MODEL")
    base_url = values.get("WINRE_LLM_BASE_URL") or ""
    has_key_or_loopback = bool(values.get("WINRE_LLM_API_KEY")) or _is_loopback_url(base_url)
    meta["configured"] = bool(base_url and values.get("WINRE_LLM_MODEL") and has_key_or_loopback)
    return values, meta


def availability(s: dict | None = None) -> tuple[bool, str]:
    """(ok, reason) — can a detonation be started right now?"""
    cfg = s or settings()
    if not cfg["enabled"]:
        return False, "winre_disabled: enable Dynamic analysis (WinRE) in Settings or set REVAI_WINRE_ENABLED=1"
    if not Path(cfg["root"]).is_dir():
        return False, f"winre_not_installed: {cfg['root']} missing (optional setup step, see docs/WINRE-REMOTE.md)"
    if not (Path(cfg["root"]) / "winre" / "pipeline.py").is_file():
        return False, f"winre_package_missing: {cfg['root']}/winre/pipeline.py not found"
    if not Path(cfg["python"]).is_file():
        return False, f"winre_venv_missing: {cfg['python']} not found (python3 -m venv {cfg['root']}/venv)"
    if not cfg["flare_host"]:
        return False, "flare_host_unset: set the FlareVM address in Settings or FLARE_HOST"
    if not Path(cfg["flare_ssh_key"]).is_file():
        return False, f"flare_key_missing: {cfg['flare_ssh_key']} not found (path only; key stays on disk)"
    if cfg["mode"] not in ("agentic", "static"):
        return False, f"winre_mode_invalid: {cfg['mode']}"
    # None = unset = WinRE applies its own default (enforce). Only an explicit
    # operator choice is validated.
    if cfg["snapshot_gate"] not in (None, "observe", "enforce", "off"):
        return False, f"winre_snapshot_gate_invalid: {cfg['snapshot_gate']}"
    if cfg.get("llm_source", "winre_env") not in ("inherit", "winre_env"):
        return False, f"winre_llm_source_invalid: {cfg['llm_source']}"
    if cfg["mode"] == "agentic":
        # An agentic pass without an LLM dies minutes in; refuse it now, with a
        # reason that identifies WinRE's independent config.
        _values, meta = resolve_winre_llm(cfg)
        if not meta.get("configured"):
            return False, (
                "winre_llm_unset: agentic mode needs WINRE_LLM_BASE_URL/MODEL/API_KEY "
                "in WinRE's own env file or WINRE_LLM_* process exports; "
                "RevAI LLM configuration is separate"
            )
    return True, "ok"


def _ssh_base(cfg: dict) -> list[str]:
    return [
        "ssh", "-i", cfg["flare_ssh_key"], "-p", str(cfg["flare_ssh_port"]),
        "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ConnectTimeout=6",
        f"{cfg['flare_user']}@{cfg['flare_host']}",
    ]


def remote_clock_skew(cfg: dict, timeout: int = 20) -> dict:
    """Control-plane clock vs the FlareVM clock, over the same SSH we detonate on.

    WinRE's dynamic freshness check compares its META timestamps (FlareVM clock)
    with the control plane's clock; a skewed control plane therefore makes a good
    detonation read as `dynamic=not-run` (observed 2026-09-24 after a reverted VM
    booted with NTP off and ~5h forward). This makes the skew visible up-front.
    Fail-open: any error reports ok=False and never blocks a run.
    """
    out: dict[str, Any] = {"ok": False, "skew_s": None, "warn": False}
    cmd = _ssh_base(cfg) + [
        "powershell -NoProfile -Command \"[DateTime]::UtcNow.ToString('o')\"",
    ]
    try:
        r = run_process_group(cmd, timeout=timeout, capture_output=True, text=True)
        raw = (r.stdout or "").strip().splitlines()
        if r.returncode != 0 or not raw:
            out["detail"] = (r.stderr or r.stdout or f"rc={r.returncode}").strip()[:160]
            return out
        stamp = raw[-1].strip()
        # PowerShell 'o' has 7 fractional digits; fromisoformat wants <=6.
        if "." in stamp:
            head, _, frac = stamp.partition(".")
            digits = "".join(c for c in frac if c.isdigit())[:6].ljust(6, "0")
            tail = frac[len("".join(c for c in frac if c.isdigit())):]
            stamp = f"{head}.{digits}{tail}"
        remote = datetime.fromisoformat(stamp)
        if remote.tzinfo is None:
            remote = remote.replace(tzinfo=timezone.utc)
        skew = round((remote - datetime.now(timezone.utc)).total_seconds(), 1)
        out.update({
            "ok": True,
            "skew_s": skew,
            "remote_utc": remote.astimezone(timezone.utc).isoformat(),
            "control_plane_utc": datetime.now(timezone.utc).isoformat(),
            "warn": abs(skew) > CLOCK_SKEW_WARN_S,
        })
    except Exception as e:
        out["detail"] = f"{type(e).__name__}: {e}"[:160]
    return out


def probe(timeout: int = 15, s: dict | None = None) -> dict:
    """Test the FlareVM connection (no detonation). Used by the Console button."""
    cfg = s or settings()
    out: dict[str, Any] = {
        "ok": False,
        "host": cfg["flare_host"],
        "user": cfg["flare_user"],
        "port": cfg["flare_ssh_port"],
        "key": cfg["flare_ssh_key"],
        "root": str(cfg["root"]),
        "logs_root": str(cfg["logs_root"]),
        "enabled": cfg["enabled"],
    }
    if not cfg["flare_host"]:
        out["error"] = "flare_host_unset"
        return out
    if not Path(cfg["flare_ssh_key"]).is_file():
        out["error"] = f"flare_key_missing: {cfg['flare_ssh_key']}"
        return out
    try:
        r = run_process_group(
            _ssh_base(cfg) + ["echo WINRE_SSH_OK"],
            timeout=timeout, capture_output=True, text=True,
        )
        detail = (r.stdout or "").strip() or (r.stderr or "").strip()
        out["ssh_ok"] = r.returncode == 0 and "WINRE_SSH_OK" in (r.stdout or "")
        out["detail"] = detail[:400]
        out["rc"] = r.returncode
        if not out["ssh_ok"]:
            out["error"] = f"ssh_failed: rc={r.returncode} {detail[:200]}"
        else:
            out["ok"] = True
    except Exception as e:
        out["error"] = f"ssh_error: {type(e).__name__}: {e}"
    # Clock agreement (advisory): a skewed control plane makes WinRE reject a
    # good detonation as stale, so surface it on the Test connection dialog.
    try:
        out["clock"] = remote_clock_skew(cfg)
    except Exception as e:
        out["clock"] = {"ok": False, "skew_s": None, "warn": False,
                        "detail": f"{type(e).__name__}: {e}"[:160]}
    # LLM resolution (redacted - the key is never returned): shows whether an
    # agentic pass can run and where the configuration came from.
    try:
        _values, meta = resolve_winre_llm(cfg)
        out["llm"] = meta
    except Exception as e:
        out["llm"] = {"source": "none", "configured": False, "model": None,
                      "error": f"{type(e).__name__}: {e}"[:160]}
    return out


def build_command(sample_path: str | Path, cfg: dict, *,
                  run_id: str | None = None) -> list[str]:
    """The WinRE CLI invocation (remote driver) for this configuration."""
    cmd = [
        str(cfg["python"]), "-m", "winre.pipeline", str(sample_path),
        "--driver", "remote",
        "--mode", cfg["mode"],
        "--dynamic",
        # RevAI integration promises a paired passive packet capture. WinRE's
        # standalone dynamic path keeps capture optional; this explicit flag
        # makes a missing/unhealthy REMnux sensor fail before guest execution.
        "--require-external-capture",
        "--max-seconds", str(cfg["window"]),
    ]
    if cfg["adaptive"] is True:
        # --adaptive makes flare_dynamic_job.ps1 rewrite a zero adaptive idle
        # interval to the historical 10s cutoff, which is the early-stop policy
        # WinRE deliberately disabled for sleeping samples. A 150s window is then
        # not 150s of observation. Unset must not opt in.
        cmd.append("--adaptive")
    if cfg["pesieve"]:
        cmd.append("--pesieve")
    if cfg["agentic_dbg"]:
        cmd.append("--agentic-dbg")
    if run_id:
        cmd.extend(["--run-id", run_id])
    return cmd


def _child_env(cfg: dict) -> dict:
    env = {key: value for key, value in os.environ.items()
           if not key.startswith("REVAI_LLM_")}
    # WinRE's envfile.py gives process env precedence over /opt/winre/.env.
    env["FLARE_HOST"] = cfg["flare_host"]
    env["FLARE_USER"] = cfg["flare_user"]
    env["FLARE_SSH_PORT"] = str(cfg["flare_ssh_port"])
    env["FLARE_SSH_KEY"] = cfg["flare_ssh_key"]
    if cfg["snapshot_gate"]:
        env["WINRE_SNAPSHOT_GATE"] = cfg["snapshot_gate"]
    else:
        # Deliberately absent: WinRE reads its own default (enforce).
        env.pop("WINRE_SNAPSHOT_GATE", None)
    # Keep WinRE's evidence root in sync with the root RevAI reads packs from
    # (default /opt/winre/logs); a Console override must land where we look.
    env["WINRE_PIPELINE_LOGS"] = str(cfg["logs_root"])
    values, _meta = resolve_winre_llm(cfg)
    env.update(values)
    return env


def _case_dir(sha: str) -> Path:
    try:
        from v2_lib import case_dir  # flat runtime / repo sibling

        return case_dir(sha)
    except Exception:
        return Path("/opt/samples/logs") / sha


def _case_dir_for(sha: str, mode: str | None = None) -> Path:
    if mode:
        try:
            from v2_lib import case_dir

            return case_dir(sha, mode)
        except Exception:
            return Path("/opt/samples/logs") / sha / mode
    return _case_dir(sha)


def run_status_path(sha: str, mode: str | None = None) -> Path:
    return _case_dir_for(sha, mode) / "winre-run.json"


def _status_candidates(sha: str, mode: str | None = None) -> list[Path]:
    """Where a run status may live: this run's case dir, then the other mode
    dirs, then the flat case dir.

    Pipeline/CLI runs write into their mode-keyed dir (REVAI_RUN_MODE), while the
    Console service has no run mode set - so both locations are legitimate.
    """
    primary = _case_dir_for(sha, mode)
    out = [primary / "winre-run.json"]
    try:
        from v2_lib import LOGS_DIR
    except Exception:
        return out
    base = Path(LOGS_DIR) / sha
    for m in ("scripted", "agentic", "ui"):
        p = base / m / "winre-run.json"
        if p not in out:
            out.append(p)
    flat = base / "winre-run.json"
    if flat not in out:
        out.append(flat)
    return out


def read_run_status(sha: str, mode: str | None = None) -> dict | None:
    """The most recent recorded detonation for a case, whichever mode wrote it.

    Status timestamps are all UTC isoformat strings (same shape), so the newest
    wins; a pipeline-triggered run is therefore visible from the Console, and a
    Console-triggered run stays visible from a later pipeline run.
    """
    best: dict | None = None
    best_ts = ""
    for p in _status_candidates(sha, mode=mode):
        if not p.is_file():
            continue
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(d, dict):
            continue
        ts = str(d.get("finished_at") or d.get("started_at") or d.get("ts") or "")
        if best is None or ts >= best_ts:
            best, best_ts = d, ts
    return best


def _write_status(sha: str, payload: dict, *, mode: str | None = None) -> None:
    p = run_status_path(sha, mode=mode)
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    except Exception:
        pass


def sample_path_for(sha: str) -> str | None:
    try:
        from v2_lib import load_session

        sp = (load_session(sha) or {}).get("sample_path")
        return str(sp) if sp else None
    except Exception:
        return None


def summarize_pack(sha: str, logs_root: Path | str, *,
                   expected_run_id: str | None = None) -> dict:
    """What the pack for this case contributes (counts mirror the report block).

    Uses v2_lib's shared counter so winre-run.json, the Console chip and the
    published corroboration block can never disagree. Fail-open.
    """
    try:
        from v2_lib import dynamic_pack_counts, load_dynamic_pack

        pack = load_dynamic_pack(
            sha, winre_root=Path(logs_root),
            expected_run_id=expected_run_id)
        if not pack:
            return {"pack_present": False, "pack": {}}
        meta = pack.get("meta") or {}
        job_meta = pack.get("job_meta") or {}
        pack_run_id = job_meta.get("run_id") or meta.get("run_id")
        correlated = not expected_run_id or pack_run_id == expected_run_id
        if not correlated:
            return {
                "pack_present": False,
                "pack": {},
                "correlation": {
                    "ok": False,
                    "expected_run_id": expected_run_id,
                    "pack_run_id": pack_run_id,
                    "reason": "WinRE pack does not belong to this RevAI execution",
                },
            }
        counts = dynamic_pack_counts(pack)
        return {
            "pack_present": True,
            "run_id": pack_run_id,
            "correlation": {"ok": True, "expected_run_id": expected_run_id,
                            "pack_run_id": pack_run_id} if expected_run_id else None,
            "pack": {
                "window": pack.get("window"),
                "dns": counts["dns"],
                "http": counts["http"],
                "sni": counts["sni"],
                "dropped": counts["dropped"],
                "files_created_written": counts["files_created_written"],
                "frida_decoded_paths": counts["frida_decoded_paths"],
                "dumps": counts["dumps"],
                "unpack_artifact": counts["unpack_artifact"],
            },
        }
    except Exception as e:
        return {"pack_present": False, "pack": {"pack_error": f"{type(e).__name__}: {e}"}}


RUNTIME_LEADS_ARTIFACT = "winre_runtime_leads.json"
RUNTIME_LEADS_DOMAINS = frozenset({
    "c2_network",
    "persistence",
    "execution_injection",
    "credential_access",
    "exfiltration",
    "crypto",
})

# Windows OS DLL stems: never stage as unpacked payloads (Frida/Malcat/pe-sieve
# memory captures routinely contain loaded system DLLs). Rejected by basename
# before any copy/Ghidra indexing.
_OS_DLL_STEMS = frozenset({
    "ntdll", "kernel32", "kernelbase", "user32", "gdi32", "advapi32",
    "ws2_32", "wsock32", "ole32", "oleaut32", "shell32", "shlwapi", "msvcrt",
    "ucrtbase", "rpcrt4", "sechost", "bcrypt", "bcryptprimitives", "crypt32",
    "wininet", "winhttp", "nsi", "combase", "clbcatq", "msctf", "imm32",
    "version", "psapi", "dbghelp", "setupapi", "cfgmgr32", "netapi32",
    "wtsapi32", "userenv", "profapi", "sspicli", "mswsock", "dnsapi",
    "iphlpapi", "winmm", "uxtheme", "dwmapi", "comctl32", "comdlg32", "mpr",
    "winspool", "odbc32", "cryptsp", "secur32", "schannel", "ncrypt",
    "wldp", "iertutil", "urlmon", "cscapi", "ntmarta", "samcli", "netutils",
    "wkscli", "wkstapi", "winsta", "wtsapi32", "sxs", "actxprxy", "propsys",
})


def _winre_max_dump_bytes() -> int:
    raw = os.environ.get("REVAI_WINRE_MAX_DUMP_MB", "").strip()
    try:
        mb = float(raw) if raw else 25.0
    except ValueError:
        mb = 25.0
    if mb <= 0:
        mb = 25.0
    return int(mb * 1024 * 1024)


def _winre_max_pe_dumps() -> int:
    raw = os.environ.get("REVAI_WINRE_MAX_PE_DUMPS", "").strip()
    try:
        val = int(raw) if raw else 8
    except ValueError:
        val = 8
    return max(1, val)


def _winre_index_budget_s() -> float:
    raw = os.environ.get("REVAI_WINRE_INDEX_BUDGET_S", "").strip()
    try:
        val = float(raw) if raw else 900.0
    except ValueError:
        val = 900.0
    return max(1.0, val)


def _reject_os_dll_or_harness(name: str) -> bool:
    low = Path(str(name or "")).name.lower()
    if not low:
        return True
    if "frida-agent" in low or "frida_agent" in low:
        return True
    # pe-sieve prefixes dumped module filenames with a hex base address
    # (e.g. "75b40000.ws2_32.dll", "77c80000.ntdll.dll"). Check both the raw
    # name and the address-stripped name so OS DLLs never slip into Ghidra.
    candidates = [low]
    m_hex = re.match(r"^[0-9a-f]{4,16}[._-](.+)$", low)
    if m_hex:
        candidates.append(m_hex.group(1))
    for cand in candidates:
        if cand.startswith(("api-ms-win-", "ext-ms-win-")):
            return True
        stem = cand.split(".", 1)[0]
        if stem in _OS_DLL_STEMS:
            return True
    return False


def _validate_winre_pe(path: Path) -> bool:
    """Strict PE check shared with intake_v2 (optional header + sections)."""
    try:
        from intake_v2 import is_pe_binary
        return bool(is_pe_binary(path))
    except Exception:
        return False


def index_winre_pe_dumps(
    sha: str,
    stage_result: dict,
    *,
    budget_s: float | None = None,
    per_dump_timeout_s: int = 300,
) -> list[dict]:
    """Ghidra-index staged PE dumps inside a wall-clock budget.

    Never indexes shellcode blobs or minidumps; stops cleanly when the total
    budget is exhausted and records a skipped entry for the remainder.
    """
    dumps = [
        d for d in (stage_result.get("staged_dumps") or [])
        if isinstance(d, dict) and d.get("path")
    ]
    if not dumps:
        return []
    total_budget = float(budget_s) if budget_s is not None else _winre_index_budget_s()
    started = time.monotonic()
    results: list[dict] = []
    try:
        from intake_v2 import index_unpacked_dump_with_ghidra, is_pe_binary
    except Exception as exc:
        return [{"ok": False, "reason": f"intake_unavailable: {exc}",
                 "staged": len(dumps)}]
    for entry in dumps:
        p = Path(str(entry.get("path") or ""))
        if not p.is_file() or not is_pe_binary(p):
            results.append({
                "ok": False, "skipped": True, "reason": "not_pe_binary",
                "dump_path": str(p),
                "relative_path": entry.get("relative_path"),
            })
            continue
        remaining = total_budget - (time.monotonic() - started)
        if remaining <= 0:
            results.append({
                "ok": False, "skipped": True,
                "reason": f"winre_index_budget_exhausted:{total_budget:g}s",
                "dump_path": str(p),
                "relative_path": entry.get("relative_path"),
            })
            continue
        timeout_s = int(max(1, min(per_dump_timeout_s, remaining)))
        res = index_unpacked_dump_with_ghidra(sha, p, timeout_s=timeout_s)
        res["relative_path"] = entry.get("relative_path")
        results.append(res)
    return results


def ingest_winre_feedback(
    sha: str,
    logs_root: Path | str,
    *,
    expected_run_id: str | None = None,
    target_case_dir: Path | None = None,
) -> dict:
    """Ingest run-ID-correlated WinRE unpacked dumps + `revai_leads` (RE-4).

    Fails closed on run-ID mismatch: never stages dumps or writes leads from
    an unrelated WinRE execution.
    """
    import hashlib
    import shutil

    pack_root = Path(logs_root) / sha / "dynamic"
    if not pack_root.is_dir():
        return {"ok": False, "skipped": True, "reason": "no_winre_dynamic_pack", "staged_dumps": [], "leads": {}}
    def _read_json_dict(path: Path) -> dict:
        if not path.is_file():
            return {}
        try:
            parsed = json.loads(path.read_text(encoding="utf-8-sig"))
            return parsed if isinstance(parsed, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    meta = _read_json_dict(pack_root / "META.json")
    nested_dyn = pack_root / "dynamic"
    nested_meta = _read_json_dict(nested_dyn / "META.json")
    # META.job.json is the job-identity authority when present (check both flat
    # pack_root and live WinRE nested pack_root/dynamic/ layout).
    job_meta = _read_json_dict(pack_root / "META.job.json")
    if not job_meta:
        job_meta = _read_json_dict(nested_dyn / "META.job.json")
    stage_meta = _read_json_dict(nested_dyn / "STAGE.json")
    pack_run_id = (
        job_meta.get("run_id")
        or nested_meta.get("run_id")
        or stage_meta.get("run_id")
        or meta.get("run_id")
    )
    if expected_run_id and pack_run_id != expected_run_id:
        return {
            "ok": False,
            "error": "run_id_mismatch",
            "expected_run_id": expected_run_id,
            "pack_run_id": pack_run_id,
            "staged_dumps": [],
            "leads": {},
        }

    corr_path = pack_root / "correlation.json"
    findings_path = pack_root / "findings.json"
    leads: dict = {}
    if corr_path.is_file():
        try:
            corr = json.loads(corr_path.read_text(encoding="utf-8-sig"))
            if expected_run_id and corr.get("run_id") and corr.get("run_id") != expected_run_id:
                return {
                    "ok": False,
                    "error": "run_id_mismatch",
                    "expected_run_id": expected_run_id,
                    "pack_run_id": corr.get("run_id"),
                    "staged_dumps": [],
                    "leads": {},
                }
            cand = corr.get("revai_leads")
            if isinstance(cand, dict):
                leads = dict(cand)
        except (OSError, json.JSONDecodeError):
            leads = {}
    if not leads and findings_path.is_file():
        # Live WinRE packs embed correlation (and revai_leads) inside findings.json.
        try:
            fdoc = json.loads(findings_path.read_text(encoding="utf-8-sig"))
            f_run_id = fdoc.get("run_id") if isinstance(fdoc, dict) else None
            if expected_run_id and f_run_id and f_run_id != expected_run_id:
                return {
                    "ok": False,
                    "error": "run_id_mismatch",
                    "expected_run_id": expected_run_id,
                    "pack_run_id": f_run_id,
                    "staged_dumps": [],
                    "leads": {},
                }
            corr = fdoc.get("correlation") if isinstance(fdoc, dict) else None
            if isinstance(corr, dict):
                if expected_run_id and corr.get("run_id") and corr.get("run_id") != expected_run_id:
                    return {
                        "ok": False,
                        "error": "run_id_mismatch",
                        "expected_run_id": expected_run_id,
                        "pack_run_id": corr.get("run_id"),
                        "staged_dumps": [],
                        "leads": {},
                    }
                cand = corr.get("revai_leads")
                if isinstance(cand, dict):
                    leads = dict(cand)
        except (OSError, json.JSONDecodeError):
            leads = {}
    if not leads:
        leads = {
            "schema": "winre-revai-leads/v1",
            "run_id": pack_run_id,
            "sha256": sha,
            "unpacked_dumps": [],
            "frida_decoded_strings": [],
            "c2_endpoints": [],
            "runtime_apis": [],
            "dropped_files": [],
            "attributed_writes": [],
        }

    # Validate the leads identity before staging anything. A leads block from
    # another sample/run must never contaminate this case.
    leads_sha = str(leads.get("sha256") or "").strip().lower()
    if leads_sha and leads_sha != str(sha).strip().lower():
        return {
            "ok": False,
            "error": "leads_sha_mismatch",
            "expected_sha256": sha,
            "leads_sha256": leads_sha,
            "staged_dumps": [],
            "leads": {},
        }
    leads_run_id = str(leads.get("run_id") or "").strip()
    if expected_run_id and leads_run_id and leads_run_id != expected_run_id:
        return {
            "ok": False,
            "error": "run_id_mismatch",
            "expected_run_id": expected_run_id,
            "leads_run_id": leads_run_id,
            "staged_dumps": [],
            "leads": {},
        }

    # Filter reverse-DNS / multicast / PKI CRL / OS harness noise out of c2_endpoints.
    _noise_exact = {
        "ecs.office.com", "ctldl.windowsupdate.com", "dns.msftncsi.com",
        "g.live.com", "mobile.events.data.microsoft.com",
        "clients.config.office.net", "officeclient.microsoft.com",
        "slscr.update.microsoft.com",
    }
    _noise_suffixes = (
        ".in-addr.arpa", ".ip6.arpa", ".local",
        ".c.lencr.org", ".lencr.org", ".digicert.com",
        ".sectigo.com", ".globalsign.com", ".verisign.com", ".letsencrypt.org",
    )
    def _is_noise_endpoint(ep: str) -> bool:
        low = str(ep or "").strip().lower()
        if not low:
            return True
        host = low.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
        if host in _noise_exact:
            return True
        if host.startswith(("ocsp.", "crl.", "224.", "239.", "ff02::", "127.")):
            return True
        if host.endswith(_noise_suffixes):
            return True
        return False

    def _is_noise_path(val: str) -> bool:
        low = str(val or "").strip().lower()
        return (
            not low
            or ("\\temp\\frida-" in low and "symsrv.dll" in low)
            or low.endswith("\\tzres.dll")
            or "winsock2\\parameters" in low
            or "frida-agent" in low
        )

    if isinstance(leads.get("c2_endpoints"), list):
        leads["c2_endpoints"] = [
            e for e in leads["c2_endpoints"] if not _is_noise_endpoint(e)
        ]
    for _pk in ("dropped_files", "frida_decoded_strings"):
        if isinstance(leads.get(_pk), list):
            leads[_pk] = [p for p in leads[_pk] if not _is_noise_path(p)]

    # Harvest pe-sieve process_<pid>/ scan & dump reports when correlation.json
    # did not already populate pe_sieve_summary / unpacked_dumps.
    dyn_mem_root = pack_root / "dynamic" / "memory"
    pe_sieve_summary: dict = (
        dict(leads.get("pe_sieve_summary"))
        if isinstance(leads.get("pe_sieve_summary"), dict)
        else {"scanned": 0, "modified": 0, "patched": 0, "implanted_shc": 0, "scan_reports_count": 0, "dumped_files": []}
    )
    # Prefer winre-revai-leads/v2 separated buckets when present; fall back to
    # legacy unpacked_dumps list for v1 packs.
    if isinstance(leads.get("unpacked_pe_dumps"), list):
        unpacked_list: list[dict] = list(leads.get("unpacked_pe_dumps") or [])
    else:
        unpacked_list = list(leads.get("unpacked_dumps") or [])
    # Preserve v2 shellcode/minidump lead entries so they are classified cleanly
    # even when not duplicated inside unpacked_dumps.
    for _extra_bucket in ("shellcode_blobs", "memory_minidumps"):
        _extra_items = leads.get(_extra_bucket)
        if isinstance(_extra_items, list):
            for _ei in _extra_items:
                if isinstance(_ei, dict) and _ei.get("path"):
                    unpacked_list.append(dict(_ei))
    seen_rel = {str(x.get("path") or "").replace("\\", "/").lstrip("/") for x in unpacked_list if isinstance(x, dict)}
    if dyn_mem_root.is_dir():
        report_paths = list(sorted(dyn_mem_root.rglob("scan_report.json")))
        root_pe_sieve = dyn_mem_root / "pe_sieve_report.json"
        if root_pe_sieve.is_file():
            report_paths.append(root_pe_sieve)
        parsed_reports = 0
        for sr_path in report_paths:
            try:
                sr_raw = json.loads(sr_path.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                continue
            if not isinstance(sr_raw, dict) or not sr_raw:
                continue
            sr = sr_raw.get("scan_report") if isinstance(sr_raw.get("scan_report"), dict) else sr_raw
            scanned_blk = sr.get("scanned") if isinstance(sr.get("scanned"), dict) else {}
            if not scanned_blk:
                continue
            parsed_reports += 1
            pe_sieve_summary["scanned"] = max(
                int(pe_sieve_summary.get("scanned") or 0),
                int(scanned_blk.get("total") or 0),
            )
            mod = scanned_blk.get("modified") or {}
            if isinstance(mod, dict):
                pe_sieve_summary["modified"] = max(
                    int(pe_sieve_summary.get("modified") or 0),
                    int(mod.get("total") or 0),
                )
                pe_sieve_summary["patched"] = max(
                    int(pe_sieve_summary.get("patched") or 0),
                    int(mod.get("patched") or 0),
                )
                pe_sieve_summary["implanted_shc"] = max(
                    int(pe_sieve_summary.get("implanted_shc") or 0),
                    int(mod.get("implanted_shc") or 0),
                )
        pe_sieve_summary["scan_reports_count"] = max(
            int(pe_sieve_summary.get("scan_reports_count") or 0),
            parsed_reports,
        )
        for dr_path in sorted(dyn_mem_root.rglob("dump_report.json")):
            try:
                dr = json.loads(dr_path.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                continue
            _dr_inner = dr.get("dump_report") if isinstance(dr.get("dump_report"), dict) else dr
            _pack_resolved_scan = pack_root.resolve()
            for item in (_dr_inner.get("dumps") or []):
                if not isinstance(item, dict):
                    continue
                fname = str(item.get("dump_file") or "").strip()
                if not fname or "frida-agent" in fname.lower():
                    continue
                try:
                    fpath = (dr_path.parent / fname).resolve()
                except OSError:
                    continue
                if fpath != _pack_resolved_scan and _pack_resolved_scan not in fpath.parents:
                    continue
                if not fpath.is_file():
                    continue
                rel = fpath.relative_to(_pack_resolved_scan).as_posix()
                if rel in seen_rel:
                    continue
                seen_rel.add(rel)
                unpacked_list.append({
                    "path": rel,
                    "va": item.get("module"),
                    "source_tool": "pe_sieve",
                    "size_bytes": fpath.stat().st_size,
                    "is_shellcode": bool(item.get("is_shellcode")),
                })
        # Also pick up minidump (.dmp) metadata if present inside process_<pid>/
        for dmp_path in sorted(dyn_mem_root.rglob("*.dmp")):
            if not dmp_path.is_file():
                continue
            rel = dmp_path.relative_to(pack_root).as_posix()
            if rel in seen_rel:
                continue
            seen_rel.add(rel)
            unpacked_list.append({
                "path": rel,
                "va": None,
                "source_tool": "pe_sieve",
                "size_bytes": dmp_path.stat().st_size,
            })
    leads["unpacked_dumps"] = unpacked_list

    if target_case_dir is None:
        from v2_lib import case_dir as _cd
        target_case_dir = _cd(sha)
    case = Path(target_case_dir)
    unpack_dir = case / "unpack"
    shellcode_dir = case / "shellcode"
    max_dump_bytes = _winre_max_dump_bytes()
    max_pe_dumps = _winre_max_pe_dumps()
    pe_dumps: list[dict] = []
    shellcode_blobs: list[dict] = []
    memory_minidumps: list[dict] = []
    skipped_dumps: list[dict] = []
    dumped_files_meta: list[dict] = list(pe_sieve_summary.get("dumped_files") or [])
    seen_df = {str(x.get("relative_path") or x.get("path") or "") for x in dumped_files_meta if isinstance(x, dict)}
    staged_sha_seen: set[str] = set()
    used_unpack_names: dict[str, str] = {}
    pack_resolved = pack_root.resolve()
    input_sha = str(sha or "").strip().lower()

    def _skip(name: str, reason: str, **extra: Any) -> None:
        skipped_dumps.append({"name": name, "reason": reason, **extra})

    for item in leads.get("unpacked_dumps") or []:
        if not isinstance(item, dict) or not item.get("path"):
            continue
        rel = str(item["path"]).replace("\\", "/").lstrip("/")
        if _reject_os_dll_or_harness(rel):
            _skip(Path(rel).name, "os_dll_or_harness", relative_path=rel)
            continue
        try:
            src = (pack_root / rel).resolve()
        except OSError:
            _skip(Path(rel).name, "path_unresolvable", relative_path=rel)
            continue
        if src != pack_resolved and pack_resolved not in src.parents:
            _skip(Path(rel).name, "path_traversal", relative_path=rel)
            continue
        if not src.is_file():
            continue
        sz = src.stat().st_size
        if sz <= 0:
            continue
        h = hashlib.sha256()
        with src.open("rb") as _fh:
            for _chunk in iter(lambda: _fh.read(1 << 20), b""):
                h.update(_chunk)
        actual_sha = h.hexdigest()
        expected_sha = str(item.get("sha256") or "").strip().lower()
        if expected_sha and actual_sha != expected_sha:
            _skip(src.name, "sha_mismatch", relative_path=rel)
            continue
        if input_sha and actual_sha == input_sha:
            _skip(src.name, "input_sample_sha", relative_path=rel)
            continue
        is_shc = bool(item.get("is_shellcode")) or src.suffix.lower() == ".shc"
        # Minidumps are WinRE/WinDbg evidence, never unpacked payloads.
        if src.suffix.lower() == ".dmp":
            rel_out = rel
            if rel_out not in seen_df:
                seen_df.add(rel_out)
                md_meta = {
                    "name": src.name,
                    "relative_path": rel_out,
                    "size_bytes": sz,
                    "sha256": actual_sha,
                    "va": None,
                    "source_tool": item.get("source_tool") or "memory_dump",
                    "is_shellcode": False,
                    "dump_kind": "memory_minidump",
                }
                memory_minidumps.append(md_meta)
                dumped_files_meta.append(dict(md_meta))
            continue
        if sz > max_dump_bytes:
            _skip(src.name, "dump_too_large",
                  relative_path=rel, size_bytes=sz, limit_bytes=max_dump_bytes)
            continue
        # Same bytes can arrive from multiple pe-sieve process dirs
        # (process_<pid> and hollows_hunter/process_<pid>); stage once.
        if actual_sha in staged_sha_seen:
            continue
        if is_shc:
            staged_sha_seen.add(actual_sha)
            out_name = src.name
            if any(b.get("relative_path") == f"shellcode/{out_name}"
                   and b.get("sha256") != actual_sha for b in shellcode_blobs):
                out_name = f"{src.stem}-{actual_sha[:8]}{src.suffix}"
            shellcode_dir.mkdir(parents=True, exist_ok=True)
            dest = shellcode_dir / out_name
            shutil.copy2(src, dest)
            entry_meta = {
                "path": str(dest),
                "relative_path": f"shellcode/{out_name}",
                "sha256": actual_sha,
                "size_bytes": sz,
                "va": item.get("va"),
                "source_tool": item.get("source_tool") or "unpack_artifact",
                "is_shellcode": True,
                "dump_kind": "shellcode",
            }
            shellcode_blobs.append(entry_meta)
            if entry_meta["relative_path"] not in seen_df:
                seen_df.add(entry_meta["relative_path"])
                dumped_files_meta.append({
                    "name": dest.name,
                    "relative_path": entry_meta["relative_path"],
                    "size_bytes": sz,
                    "sha256": actual_sha,
                    "va": item.get("va"),
                    "source_tool": entry_meta["source_tool"],
                    "is_shellcode": True,
                    "dump_kind": "shellcode",
                })
            continue
        if len(pe_dumps) >= max_pe_dumps:
            _skip(src.name, "max_pe_dumps_reached",
                  relative_path=rel, limit=max_pe_dumps)
            continue
        if not _validate_winre_pe(src):
            _skip(src.name, "not_pe_binary", relative_path=rel)
            continue
        staged_sha_seen.add(actual_sha)
        out_name = src.name
        prior_sha = used_unpack_names.get(out_name)
        if prior_sha is not None and prior_sha != actual_sha:
            out_name = f"{src.stem}-{actual_sha[:8]}{src.suffix}"
            if out_name in used_unpack_names and used_unpack_names[out_name] != actual_sha:
                out_name = f"{src.stem}-{actual_sha[:16]}{src.suffix}"
        used_unpack_names[out_name] = actual_sha
        rel_out = f"unpack/{out_name}"
        unpack_dir.mkdir(parents=True, exist_ok=True)
        dest = unpack_dir / out_name
        shutil.copy2(src, dest)
        entry_meta = {
            "path": str(dest),
            "relative_path": rel_out,
            "sha256": actual_sha,
            "size_bytes": sz,
            "va": item.get("va"),
            "source_tool": item.get("source_tool") or "unpack_artifact",
            "is_shellcode": False,
            "dump_kind": item.get("dump_kind") or "pe",
        }
        pe_dumps.append(entry_meta)
        if rel_out not in seen_df:
            seen_df.add(rel_out)
            dumped_files_meta.append({
                "name": out_name,
                "relative_path": rel_out,
                "size_bytes": sz,
                "sha256": actual_sha,
                "va": item.get("va"),
                "source_tool": entry_meta["source_tool"],
                "is_shellcode": False,
                "dump_kind": entry_meta["dump_kind"],
            })
    pe_sieve_summary["dumped_files"] = dumped_files_meta
    staged_dumps = pe_dumps

    out_doc = {
        **leads,
        "pe_sieve_summary": pe_sieve_summary,
        "staged_dumps": staged_dumps,
        "unpacked_pe_dumps": pe_dumps,
        "shellcode_blobs": shellcode_blobs,
        "memory_minidumps": memory_minidumps,
        "skipped_dumps": skipped_dumps,
        "ingested_at": datetime.now(timezone.utc).isoformat(),
    }
    if os.environ.get("REVAI_RUN_ID"):
        try:
            from v2_lib import stamp_case_artifact
            out_doc = stamp_case_artifact(out_doc, sha, RUNTIME_LEADS_ARTIFACT)
        except Exception:
            pass
    case.mkdir(parents=True, exist_ok=True)
    (case / RUNTIME_LEADS_ARTIFACT).write_text(
        json.dumps(out_doc, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    # Surface pe_sieve_summary in dynamic-analysis-status.json so both
    # REPORT-MASTER-v3.md and REPORT-TECHNICAL-v3.md cite pe-sieve findings.
    das_path = case / "dynamic-analysis-status.json"
    if das_path.is_file():
        try:
            das = json.loads(das_path.read_text(encoding="utf-8", errors="replace"))
            if isinstance(das, dict):
                das["pe_sieve_summary"] = pe_sieve_summary
                das["staged_dumps_count"] = len(staged_dumps)
                das["shellcode_blobs_count"] = len(shellcode_blobs)
                das_path.write_text(json.dumps(das, indent=2, ensure_ascii=False), encoding="utf-8")
        except Exception:
            pass
    return {
        "ok": True,
        "run_id": pack_run_id,
        "staged_dumps": staged_dumps,
        "unpacked_pe_dumps": pe_dumps,
        "shellcode_blobs": shellcode_blobs,
        "memory_minidumps": memory_minidumps,
        "skipped_dumps": skipped_dumps,
        "pe_sieve_summary": pe_sieve_summary,
        "leads": out_doc,
        "leads_path": str(case / RUNTIME_LEADS_ARTIFACT),
    }


def format_runtime_leads_prompt_block(leads: dict | None, *, domain: str | None = None) -> str:
    """Format WinRE runtime leads into a domain-prompt block for static hunting (RE-4)."""
    if not isinstance(leads, dict):
        return ""
    if domain and domain not in RUNTIME_LEADS_DOMAINS:
        return ""
    sections = []
    ps = leads.get("pe_sieve_summary")
    if isinstance(ps, dict) and (ps.get("modified") or ps.get("dumped_files") or ps.get("scan_reports_count")):
        sections.append(
            f"pe-sieve memory scan: scanned={ps.get('scanned', 0)}, "
            f"modified={ps.get('modified', 0)} "
            f"(patched={ps.get('patched', 0)}, implanted_shc={ps.get('implanted_shc', 0)}), "
            f"dumped_files={len(ps.get('dumped_files') or [])}"
        )
    def _is_pe_candidate(d: Any) -> bool:
        if not isinstance(d, dict):
            return False
        rel = str(d.get("relative_path") or d.get("path") or "").lower()
        if d.get("is_shellcode") or str(d.get("dump_kind") or "") in {
                "shellcode", "memory_minidump"}:
            return False
        if rel.endswith((".dmp", ".shc")):
            return False
        if _reject_os_dll_or_harness(rel):
            return False
        return True

    pe_source = (
        leads.get("unpacked_pe_dumps")
        if isinstance(leads.get("unpacked_pe_dumps"), list)
        else (leads.get("staged_dumps") or leads.get("unpacked_dumps") or [])
    )
    dumps = [d for d in pe_source if _is_pe_candidate(d)]
    if dumps:
        sections.append("Unpacked PE dumps (treat as primary image): " + ", ".join(
            f"{d.get('source_tool')}:{d.get('relative_path') or d.get('path')} (VA={d.get('va') or '?'})"
            for d in dumps[:6]
        ))
    shellcodes = [
        d for d in (leads.get("shellcode_blobs") or [])
        if isinstance(d, dict)
        and (d.get("is_shellcode") or str(d.get("dump_kind") or "") == "shellcode"
             or str(d.get("relative_path") or d.get("path") or "").lower().endswith(".shc"))
    ]
    if shellcodes:
        sections.append("Shellcode blobs (raw code, NOT a PE image): " + ", ".join(
            f"{d.get('source_tool')}:{d.get('relative_path') or d.get('path')} (VA={d.get('va') or '?'})"
            for d in shellcodes[:6]
        ))
    for key, label in (
        ("c2_endpoints", "Observed C2/network endpoints"),
        ("frida_decoded_strings", "Frida decoded strings/buffers"),
        ("runtime_apis", "Runtime-resolved/invoked APIs"),
        ("dropped_files", "Dropped file paths"),
        ("attributed_writes", "Attributed Procmon/Frida writes"),
        ("network_callers", "Network callers (runtime APIs/stack)"),
    ):
        vals = [str(v) for v in (leads.get(key) or []) if str(v).strip()]
        if vals:
            sections.append(f"{label}: " + ", ".join(vals[:15]))
    if not sections:
        return ""
    return (
        "## WINRE RUNTIME LEADS (hunt the static functions behind every item)\n"
        + "\n".join(f"- {s}" for s in sections)
    )


def snapshot_state(cfg: dict | None = None) -> dict:
    """The WinRE snapshot-gate state, read from the control plane.

    RevAI IS the control plane (snapshot_gate runs on this host), so the
    runner can pre-flight the gate before spending an SSH round trip and the
    Console can show the operator exactly what to do. Returns {} when the
    gate tooling cannot be reached at all.
    """
    cfg = cfg or settings()
    try:
        r = run_process_group(
            [str(cfg["python"]), "-m", "winre.snapshot_gate", "status"],
            timeout=60, cwd=str(cfg["root"]), capture_output=True, text=True)
    except Exception as e:  # noqa: BLE001
        return {"error": f"{type(e).__name__}: {e}"}
    try:
        return json.loads(r.stdout)
    except (json.JSONDecodeError, TypeError):
        return {"error": (r.stderr or r.stdout or "no output")[:300]}


def attest_clean(cfg: dict | None = None) -> dict:
    """Attest `verified_clean` from this control plane (operator action).

    The hypervisor restore itself is deliberately an operator action (WinRE
    never reverts the VM); this only records the attestation after the
    operator has reverted and the marker is verified.
    """
    cfg = cfg or settings()
    try:
        r = run_process_group(
            [str(cfg["python"]), "-m", "winre.snapshot_gate", "attest",
             "--action", "verified_clean"],
            timeout=120, cwd=str(cfg["root"]), capture_output=True, text=True)
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}
    out = (r.stdout or "").strip()
    try:
        parsed = json.loads(out)
    except (json.JSONDecodeError, TypeError):
        parsed = {"raw": out[-300:], "stderr": (r.stderr or "")[-300:]}
    return {"ok": r.returncode == 0, "rc": r.returncode, **(
        parsed if isinstance(parsed, dict) else {"raw": out[-300:]})}


#: RC-68 (2026-11-11): the restore hint the Console renders when the gate is
#: dirty or a run was refused. Reverts are manual by design (WinRE never
#: reverts the VM itself); the hint names the snapshot and the attest step.
_RESTORE_HINT = ("revert the FlareVM to the GOLD snapshot in the hypervisor, "
                 "then run Attest (snapshot_gate attest --action verified_clean) "
                 "from this control plane")

#: Log signatures WinRE's gate refusal leaves behind (vm_gate.dirty_blocker's
#: printed record) — matched case-insensitively when a run still fails.
_GATE_REFUSAL_SIGNATURES = (
    "how_to_clear", "no verifiable clean marker",
    "restore the snapshot and attest", "not attested clean",
)


def _restore_required_payload(sha: str, cfg: dict, run_id: str,
                              gate: dict, *,
                              case_mode: str | None = None) -> dict:
    payload = {
        "state": "restore_required",
        "error": "snapshot gate dirty: detonation refused before guest execution",
        "restore_required": True,
        "restore_hint": _RESTORE_HINT,
        "gate": {k: gate.get(k) for k in
                 ("mode", "marker", "ledger_clean", "last_action")
                 if k in gate},
        "run_id": run_id,
        "host": cfg["flare_host"],
        "ts": datetime.now(timezone.utc).isoformat(),
    }
    _write_status(sha, payload, mode=case_mode)
    print(f"[winre_runner] restore_required: revert the FlareVM, then attest "
          f"(gate={payload['gate']})", flush=True)
    return {"ok": False, "restore_required": True, **payload}


def run_dynamic(
    sha: str,
    *,
    sample_path: str | None = None,
    s: dict | None = None,
    timeout: int | None = None,
    force: bool = False,
    run_id: str | None = None,
    case_mode: str | None = None,
) -> dict:
    """Fail-safe wrapper: any runner failure is persisted as state=failed.

    A Console or scripted caller must never be left reading state=running
    forever after an unexpected exception.
    """
    try:
        return _run_dynamic_impl(
            sha, sample_path=sample_path, s=s, timeout=timeout,
            force=force, run_id=run_id, case_mode=case_mode)
    except Exception as exc:
        err = f"{type(exc).__name__}: {exc}"
        payload = {
            "state": "failed",
            "ok": False,
            "sha256": sha,
            "mode": case_mode,
            "run_id": run_id,
            "error": err,
            "finished_at": datetime.now(timezone.utc).isoformat(),
        }
        try:
            _write_status(sha, payload, mode=case_mode)
        except Exception:
            pass
        return payload


def _run_dynamic_impl(
    sha: str,
    *,
    sample_path: str | None = None,
    s: dict | None = None,
    timeout: int | None = None,
    force: bool = False,
    run_id: str | None = None,
    case_mode: str | None = None,
) -> dict:
    """Run the WinRE remote detonation under the parent execution identity."""
    if run_id is None:
        run_id = os.environ.get("REVAI_RUN_ID", "").strip() or None
    if run_id is None:
        try:
            from v2_lib import new_run_id
            run_id = new_run_id()
        except Exception:
            import uuid
            run_id = uuid.uuid4().hex
    cfg = s or settings()
    # RC-70 (2026-11-11): detonation and debugger work are separate gated
    # executions — under the enforce snapshot gate ONE invocation asking for
    # both is refused before anything runs (one execution per verified
    # restore). Refuse it here with the documented path instead of launching
    # a command the gate will kill.
    if cfg.get("agentic_dbg"):
        payload = {
            "state": "failed",
            "error": ("agentic_dbg is a separate gated execution: restore and "
                      "attest a clean snapshot, then run the standalone WinRE "
                      "--agentic-dbg pass (--dynamic and --agentic-dbg cannot "
                      "share one execution)"),
            "run_id": run_id,
            "ts": datetime.now(timezone.utc).isoformat(),
        }
        _write_status(sha, payload, mode=case_mode)
        print(f"[winre_runner] failed: {payload['error']}", flush=True)
        return {"ok": False, **payload}
    ok, reason = availability(cfg)
    if not ok and not force:
        payload = {
            "state": "skipped",
            "reason": reason,
            "host": cfg["flare_host"],
            "mode": cfg["mode"],
            "run_id": run_id,
            "ts": datetime.now(timezone.utc).isoformat(),
        }
        _write_status(sha, payload, mode=case_mode)
        print(f"[winre_runner] skipped: {reason}", flush=True)
        return {"ok": True, "skipped": True, "reason": reason, **payload}

    # RC-68 (2026-11-11): pre-flight the snapshot gate from the control plane
    # so a dirty VM produces a clear restore_required state with the revert +
    # attest hint BEFORE an SSH round trip — not a bare rc=1 with the reason
    # buried in winre-run.log.
    gate = snapshot_state(cfg)
    if gate and not gate.get("error"):
        ledger_clean = gate.get("ledger_clean") is True
        marker = gate.get("marker") is True
        if not (marker and ledger_clean):
            return _restore_required_payload(sha, cfg, run_id, gate, case_mode=case_mode)

    sp = sample_path or sample_path_for(sha)
    if not sp or not Path(sp).is_file():
        payload = {
            "state": "failed",
            "error": f"sample_missing: {sp}",
            "run_id": run_id,
            "ts": datetime.now(timezone.utc).isoformat(),
        }
        _write_status(sha, payload, mode=case_mode)
        print(f"[winre_runner] failed: {payload['error']}", flush=True)
        return {"ok": False, "error": payload["error"], **payload}

    cmd = build_command(sp, cfg, run_id=run_id)
    case = _case_dir_for(sha, case_mode)
    log_path = case / "winre-run.log"
    limit = int(timeout or cfg["timeout"])
    started = datetime.now(timezone.utc)
    clock = remote_clock_skew(cfg)
    _llm_values, llm_meta = resolve_winre_llm(cfg)
    _write_status(sha, {
        "state": "running",
        "host": cfg["flare_host"],
        "user": cfg["flare_user"],
        "key": cfg["flare_ssh_key"],
        "mode": cfg["mode"],
        "window": cfg["window"],
        "adaptive": cfg["adaptive"],
        "agentic_dbg": cfg["agentic_dbg"],
        "run_id": run_id,
        "started_at": started.isoformat(),
        "log": str(log_path),
        "sample": sp,
        "clock": clock,
        "llm": llm_meta,
    }, mode=case_mode)
    if clock.get("warn"):
        print(f"[winre_runner] WARNING clock skew vs {cfg['flare_host']}: "
              f"{clock.get('skew_s')}s (WinRE freshness may reject the pack)",
              flush=True)
    print(f"[winre_runner] detonation -> {' '.join(cmd)}", flush=True)
    t0 = time.time()
    rc: int | None = None
    error = ""
    try:
        case.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8") as lf:
            lf.write(f"\n===== {started.isoformat()} CMD {' '.join(cmd)}\n")
            lf.flush()
            p = run_process_group(
                cmd, timeout=limit, cwd=str(cfg["root"]), env=_child_env(cfg),
                capture_output=False, text=False, stdin=subprocess.DEVNULL,
                stdout=lf, stderr=subprocess.STDOUT,
            )
            rc = int(p.returncode)
            lf.write(f"===== rc={rc}\n")
        if rc != 0:
            error = f"winre_rc={rc} (see {log_path})"
    except subprocess.TimeoutExpired:
        rc = 124
        error = f"winre_timeout after {limit}s (see {log_path})"
    except Exception as e:
        rc = -1
        error = f"winre_error: {type(e).__name__}: {e}"

    duration = round(time.time() - t0, 1)
    summary = summarize_pack(sha, cfg["logs_root"], expected_run_id=run_id)
    pack_present = bool(summary["pack_present"])
    pack_info: dict[str, Any] = summary["pack"] or {}

    # RC-68 fallback: a mid-run gate refusal (marker consumed between the
    # pre-flight and the guest execution) shows up as a failed rc with the
    # refusal record in winre-run.log. Surface it with the same restore hint.
    restore_required = False
    if rc != 0:
        try:
            log_tail = Path(log_path).read_text(
                encoding="utf-8", errors="replace").lower()[-8000:]
            restore_required = any(
                sig in log_tail for sig in _GATE_REFUSAL_SIGNATURES)
        except OSError:
            restore_required = False

    payload = {
        "state": ("restore_required" if restore_required else
                  "ok" if pack_present else
                  ("ok_no_pack" if rc == 0 else "failed")),
        "rc": rc,
        "duration_s": duration,
        "host": cfg["flare_host"],
        "mode": cfg["mode"],
        "window": cfg["window"],
        "adaptive": cfg["adaptive"],
        "agentic_dbg": cfg["agentic_dbg"],
        "run_id": run_id,
        "log": str(log_path),
        "pack_present": pack_present,
        "pack_correlation": summary.get("correlation"),
        "pack": pack_info,
        "clock": clock,
        "llm": llm_meta,
        "error": error,
        "restore_required": restore_required,
        **({"restore_hint": _RESTORE_HINT} if restore_required else {}),
        "finished_at": datetime.now(timezone.utc).isoformat(),
    }
    _write_status(sha, payload, mode=case_mode)
    print(
        f"[winre_runner] state={payload['state']} rc={rc} {duration}s "
        f"pack={pack_present} {error}",
        flush=True,
    )
    # Stage OK contract: a correlated, complete dynamic pack is the stage's
    # product even when WinRE's driver exits rc=1 on its own report claim-review
    # tail (observed on every live run of the arc). Offline/unavailable runs
    # (no pack) remain red.
    return {"ok": bool(pack_present), **payload}


def main() -> int:
    import argparse

    ap = argparse.ArgumentParser(description="Run the optional WinRE detonation for a sample")
    ap.add_argument("sha", help="sample sha256 (session must exist)")
    ap.add_argument("--sample", default=None, help="sample path (defaults to the session's)")
    ap.add_argument("--mode", default=None, choices=["agentic", "static"])
    ap.add_argument("--window", type=int, default=None, help="--max-seconds")
    ap.add_argument("--timeout", type=int, default=None, help="subprocess timeout seconds")
    ap.add_argument("--force", action="store_true", help="run even when the availability check fails")
    ap.add_argument("--run-id", default=None,
                    help="parent RevAI execution ID shared with WinRE")
    args = ap.parse_args()

    cfg = settings()
    if args.mode:
        cfg["mode"] = args.mode
    if args.window:
        cfg["window"] = args.window
    out = run_dynamic(
        args.sha, sample_path=args.sample, s=cfg, timeout=args.timeout, force=args.force,
        run_id=args.run_id,
    )
    # RE-4: scripted runs get the same feedback ingestion + bounded Ghidra
    # indexing as the agentic orchestrator (previously only run_winre_dynamic
    # in stage_orchestrator did this, so scripted runs had leads on disk but
    # never ingested/staged/indexed).
    pack_corr = out.get("pack_correlation")
    if out.get("pack_present") and not (
            isinstance(pack_corr, dict) and pack_corr.get("ok") is False):
        try:
            from v2_lib import case_dir as _case_dir
            fb = ingest_winre_feedback(
                args.sha,
                cfg["logs_root"],
                expected_run_id=str(out.get("run_id") or args.run_id or ""),
                target_case_dir=_case_dir(args.sha),
            )
            out["feedback_ingestion"] = {
                "ok": bool(fb.get("ok")),
                "error": fb.get("error"),
                "staged_dumps": len(fb.get("staged_dumps") or []),
                "shellcode_blobs": len(fb.get("shellcode_blobs") or []),
                "memory_minidumps": len(fb.get("memory_minidumps") or []),
                "skipped_dumps": len(fb.get("skipped_dumps") or []),
            }
            if fb.get("ok") and fb.get("staged_dumps"):
                idx_results = index_winre_pe_dumps(args.sha, fb)
                out["ghidra_dump_indexing"] = idx_results
                leads_path = Path(str(fb.get("leads_path") or ""))
                if leads_path.is_file():
                    _ld = json.loads(leads_path.read_text(encoding="utf-8"))
                    _ld["ghidra_dump_indexing"] = idx_results
                    leads_path.write_text(
                        json.dumps(_ld, indent=2, ensure_ascii=False), encoding="utf-8")
        except Exception as exc:
            out["feedback_ingestion"] = {
                "ok": False, "error": f"{type(exc).__name__}: {exc}",
            }
    print(json.dumps(out, indent=2, default=str))
    return 0 if out.get("ok") or out.get("skipped") else 1


if __name__ == "__main__":
    raise SystemExit(main())
