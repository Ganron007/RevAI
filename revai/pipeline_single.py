#!/usr/bin/env python3
"""
pipeline_single.py — deterministic single-mode spine (no Flare).

  intake → quick_scan → deep_dive_agentic → yara → publish → section → audit

Prefer stage_orchestrator.py for LangGraph plan/act/observe + HITL.
This script remains the non-agent fallback (same artifacts).

Usage:
  python3 /opt/scripts/pipeline_single.py /path/to/sample.exe
  python3 /opt/scripts/pipeline_single.py --sha <sha256>
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, "/opt/scripts")
from v2_lib import (  # noqa: E402
    LOGS_DIR,
    SESSIONS_DIR,
    case_dir,
    begin_execution,
    ensure_pipeline_runtime_env,
    load_session,
    revai_provenance,
    update_session,
)
from depth_agent import ceiling_seconds as depth_ceiling_seconds
from depth_agent import depth_requested
try:
    from revai.core.process_util import run_process_group
except ImportError:
    from core.process_util import run_process_group  # noqa: E402

SCRIPTS = Path("/opt/scripts")


def _utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha_of(path: Path) -> str:
    import hashlib
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _run(cmd: list[str], log_path: Path, timeout: int) -> int:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    print(f"[pipeline_single] exec: {' '.join(cmd)}", flush=True)
    with log_path.open("a", encoding="utf-8") as lf:
        lf.write(f"\n===== {_utc()} CMD {' '.join(cmd)}\n")
        lf.flush()
        try:
            p = run_process_group(
                cmd,
                timeout=timeout,
                capture_output=False,
                text=False,
                stdin=subprocess.DEVNULL,
                stdout=lf,
                stderr=subprocess.STDOUT,
                env=os.environ.copy(),
            )
            lf.write(f"===== rc={p.returncode}\n")
            return int(p.returncode)
        except subprocess.TimeoutExpired:
            lf.write("===== TIMEOUT\n")
            return 124


def _quick_verdict(sha: str) -> str:
    p = case_dir(sha) / "verdict.json"
    if not p.exists():
        return ""
    try:
        return str(json.loads(p.read_text()).get("verdict") or "").lower()
    except Exception:
        return ""


def _deep_verdict(sha: str) -> str:
    p = case_dir(sha) / "deep_dive" / "05-deep-dive.json"
    if not p.exists():
        return ""
    try:
        return str(json.loads(p.read_text()).get("verdict") or "").lower()
    except Exception:
        return ""


def run_single(sample: Path | None, sha: str | None, mode: str = "standard") -> dict:
    ensure_pipeline_runtime_env()
    # CLI default = scripted; an explicit REVAI_RUN_MODE from the caller wins
    # (mode-keyed storage contract — see v2_lib.case_dir).
    os.environ.setdefault("REVAI_RUN_MODE", "scripted")
    # Scripted spine is deterministic: zero retries everywhere (stage + tool
    # level). Explicit user env (REVAI_STAGE_RETRIES=..., REVAI_TOOL_RETRIES=...)
    # still wins.
    os.environ.setdefault("REVAI_STAGE_RETRIES", "0")
    os.environ.setdefault("REVAI_TOOL_RETRIES", "0")
    if sample is None and not sha:
        raise SystemExit("need sample path or --sha")

    if sample is not None:
        sample = sample.resolve()
        if not sample.is_file():
            raise SystemExit(f"sample not found: {sample}")
        sha = _sha_of(sample)
        project = sample.parent.parent.name if sample.parent.parent else "single"
        intake_cmd = [
            sys.executable, str(SCRIPTS / "intake_v2.py"), str(sample),
            "--project-name", project[:64], "--mode", mode,
        ]
    else:
        assert sha
        sess = load_session(sha)
        sample_path = sess.get("sample_path")
        if not sample_path:
            raise SystemExit("session missing sample_path")
        sample = Path(sample_path)
        project = sample.parent.parent.name if sample.parent.parent else "single"
        intake_cmd = [
            sys.executable, str(SCRIPTS / "intake_v2.py"), str(sample),
            "--project-name", project[:64], "--mode", mode,
        ]

    execution = begin_execution(
        sha,
        mode=os.environ.get("REVAI_RUN_MODE", "scripted").strip() or "scripted",
        engine="scripted",
        started_at=_utc(),
    )

    run_log = case_dir(sha) / "pipeline_single.log"
    # Run boundary (2026-10-03, hollow-success stale-artifact finding): the
    # stage log is append-only and case dirs are reused, so hollow_success
    # otherwise mixed the PREVIOUS run's exhausted-call records and sidecars
    # into this run's verdict. The banner timestamp is what it slices on.
    run_log.parent.mkdir(parents=True, exist_ok=True)
    with run_log.open("a", encoding="utf-8") as _lf:
        _lf.write(f"\n===== RUN START {_utc()} =====\n")
    trace_path = case_dir(sha) / "stage_trace.json"
    stages = build_stages(sha, intake_cmd)

    trace = {
        "schema": "v6.3.single",
        "sha256": sha,
        "run_id": execution["run_id"],
        "started_at": _utc(),
        "pipeline_mode": "single",
        "with_dynamic": False,
        "provenance": revai_provenance(),
        "stages": [],
    }
    abort_on = {"intake", "quick_scan", "deep_dive"}
    t0 = time.time()
    for name, cmd, timeout in stages:
        if name.startswith("publish") and os.environ.get("REVAI_HITL_VERDICT", "").strip().lower() in ("1", "true", "yes", "on"):
            qv, dv = _quick_verdict(sha), _deep_verdict(sha)
            if qv and dv and qv != dv:
                entry = {
                    "stage": name,
                    "ok": False,
                    "skipped": True,
                    "reason": f"HITL: quick_verdict={qv} deep_verdict={dv}",
                    "ts": _utc(),
                }
                trace["stages"].append(entry)
                trace["hitl_stop"] = entry
                print(f"[pipeline_single] HITL stop before {name}: {entry['reason']}", flush=True)
                break

        if name == "publish_v3" and os.environ.get(
                "REVAI_HITL_VERDICT", "").strip().lower() not in (
                "1", "true", "yes", "on"):
            # Scripted parity with the agentic pre-publish verdict
            # reconciliation (mutates deep/quick artifacts before the publisher
            # binds its input manifest).
            try:
                try:
                    from revai.core.verdict_reconcile import reconcile_deep_verdict
                except ImportError:
                    from core.verdict_reconcile import reconcile_deep_verdict
                _recon = reconcile_deep_verdict(sha, hitl_enabled=False)
            except Exception as _recon_exc:  # noqa: BLE001
                _recon = {"ok": False,
                          "reason": f"{type(_recon_exc).__name__}: {_recon_exc}"}
            trace["stages"].append({
                "stage": "reconcile_verdict",
                "ok": bool(_recon.get("ok")),
                "changed": bool(_recon.get("changed")),
                "reason": _recon.get("reason"),
                "ts": _utc(),
            })
            print(
                f"[pipeline_single] reconcile_verdict ok={_recon.get('ok')} "
                f"changed={_recon.get('changed')}",
                flush=True,
            )

        st = time.time()
        rc = _run(cmd, run_log, timeout)
        entry = {
            "stage": name,
            "cmd": cmd,
            "rc": rc,
            "ok": rc == 0,
            "elapsed_s": round(time.time() - st, 1),
            "ts": _utc(),
        }
        trace["stages"].append(entry)
        print(f"[pipeline_single] {name} rc={rc} {entry['elapsed_s']}s", flush=True)

        if name == "intake" and rc == 0:
            try:
                update_session(sha, {
                    "pipeline_mode": "single",
                    "pipeline_mode_source": "pipeline_single",
                    "pipeline_mode_reasons": ["v6.3_single_mode"],
                })
            except Exception as e:
                print(f"[pipeline_single] session update warn: {e}", flush=True)

        if rc != 0 and name in abort_on:
            print(f"[pipeline_single] ABORT remaining (failed={name})", flush=True)
            break

    try:
        if (SESSIONS_DIR / f"{sha}.json").exists():
            update_session(sha, {
                "pipeline_mode": "single",
                "pipeline_mode_source": "pipeline_single",
            })
    except Exception:
        pass

    trace["finished_at"] = _utc()
    trace["elapsed_s"] = round(time.time() - t0, 1)
    trace = finalize_trace(trace)
    case_dir(sha).mkdir(parents=True, exist_ok=True)
    trace_path.write_text(json.dumps(trace, indent=2, default=str))
    print(f"[pipeline_single] trace -> {trace_path} all_green={trace['all_green']}", flush=True)
    return trace


def finalize_trace(trace: dict, audit_path: Path | None = None) -> dict:
    """Set all_green/stage_ok from THIS run's audit stage only.

    Never trust artifacts left by a previous run: a run that aborts before its
    audit stage must be reported red even when a stale pipeline-audit.json
    exists on disk (rehearsal 2026-09-22: an aborted run reported
    all_green=True and exited 0 while reading the previous run's audit).
    """
    audit_entry = next(
        (s for s in trace.get("stages", []) if s.get("stage") == "audit"), None
    )
    audit_ok = audit_entry is not None and audit_entry.get("ok")
    audit: dict = {}
    if audit_ok:
        if audit_path is None:
            sha = trace.get("sha256") or ""
            audit_path = case_dir(sha) / "pipeline-audit.json"
        try:
            if audit_path.exists():
                audit = json.loads(audit_path.read_text())
        except Exception:
            audit = {}
    if audit_ok and audit:
        trace["all_green"] = bool(audit.get("all_green"))
        # 2026-11-07 review (B15): the documented trace carries
        # quality_green/truly_green (OPERATE.md trace section) but the
        # scripted spine set only all_green — parity with the agentic trace.
        quality = {}
        try:
            sha = trace.get("sha256") or ""
            qpath = case_dir(sha) / "quality-gate.json"
            if qpath.exists():
                quality = json.loads(qpath.read_text())
        except Exception:
            quality = {}
        # The scripted spine breaks on the first failed stage, so reaching
        # the audit means no stage failed; the tool-fail term the agentic
        # trace adds has no scripted equivalent beyond that.
        quality_green = bool(quality.get("quality_green"))
        trace["quality_green"] = quality_green
        trace["truly_green"] = bool(audit.get("all_green")) and quality_green
        trace["stage_ok"] = audit.get("stage_ok")
        return trace
    trace["all_green"] = False
    trace["quality_green"] = False
    trace["truly_green"] = False
    trace["stage_ok"] = {
        s.get("stage"): bool(s.get("ok")) for s in trace.get("stages", [])
    }
    if audit_entry is None:
        failed = [
            s.get("stage") for s in trace.get("stages", []) if not s.get("ok")
        ]
        trace["aborted"] = True
        trace["aborted_reason"] = (
            f"stage failed: {failed[0]}" if failed else "audit stage did not run"
        )
    else:
        trace["aborted"] = True
        trace["aborted_reason"] = f"audit stage rc={audit_entry.get('rc')}"
    return trace


def _stage_timeout(env: str, default: int) -> int:
    """Per-stage timeout in seconds, overridable by env.

    The publish stages are the ones that scale with sample size: 104 KB took
    1422s, 2 MB took 2122s, and a 3.5 MB sample projects past the 3600s default.
    Hardcoding a larger number only moves the wall, so it becomes a knob --
    REVAI_STAGE_TIMEOUT_<NAME> wins, the historical default otherwise.

    publish_v2 alone now makes 26 large LLM calls -- 17 master sections (4-29 KB
    each) plus a 9-part technical body -- and on packed_rook_native the last of
    those completed at ~925s for the technical body alone, then the stage was
    killed at 3600s on the wrap and ALL of that work was discarded. The default
    is therefore sized for the work the stage actually does, not for the
    smallest sample it has seen.
    """
    raw = os.environ.get(env, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
    except ValueError:
        print(f"[pipeline_single] {env}={raw!r} is not a number; "
              f"using {default}", file=sys.stderr, flush=True)
        return default
    return val if val > 0 else default


def build_stages(sha: str, intake_cmd: list[str] | None) -> list[tuple[str, list[str], int]]:
    """The scripted stage spine, in execution order, as (name, cmd, timeout).

    Extracted from `main()` so the ORDER is a value a test can assert instead
    of prose. While it was inline, a stage inserted at the wrong index was
    invisible: a test could only check where a literal *appears in the file*,
    and `stages.insert(1, ...)` leaves the source in exactly the same place.
    Stage order is load-bearing, so it has to be a readable value.

    Stage 3 (winre_dynamic) and the final depth_understanding are env-gated and
    self-skip, so with no flags the list is exactly the static-only spine.
    """
    stages: list[tuple[str, list[str], int]] = []
    if intake_cmd:
        stages.append(("intake", intake_cmd, 7200))
    stages.append(
        ("quick_scan", [sys.executable, str(SCRIPTS / "quick_scan_v2.py"), sha], 7200),
    )
    # Optional WinRE detonation stage. Order matters (R1, operator-approved
    # 2026-10-05): triage -> dynamic -> deep_dive.
    #
    # The dynamic pack used to run AFTER deep_dive and be attached to the
    # technical evidence pack at publish time. That put it in the report the
    # human reads while the one agent that could have used it -- deep_dive --
    # never saw it. In a real IR flow the detonation is the *preceding*
    # investigators' context; the RE is what completes the picture.
    #
    # Gated by REVAI_WINRE_RUN=1; the runner self-skips when WinRE is not
    # installed/configured. A Flare-side failure is recorded and never blocks
    # the static run. With the flag off the stage list is byte-identical to the
    # old order, so a static-only deployment is unchanged by this.
    if os.environ.get("REVAI_WINRE_RUN", "").strip().lower() in ("1", "true", "yes"):
        stages.append((
            "winre_dynamic",
            [sys.executable, str(SCRIPTS / "winre_runner.py"), sha],
            7200,
        ))
    stages.append(("deep_dive", [sys.executable, str(SCRIPTS / "deep_dive_agentic.py"), sha],
                   _stage_timeout("REVAI_STAGE_TIMEOUT_DEEP_DIVE", 14400)))
    # Decoder verification (RE-3): immediately after deep dive, before
    # function_recovery/artifact_gen/behavioural_model (parity with orchestrator).
    # Enabled by default like decoder_verify.decoder_verify_enabled(); set
    # REVAI_ENABLE_DECODER_VERIFY=0 to opt out.
    if os.environ.get("REVAI_ENABLE_DECODER_VERIFY", "1").strip().lower() not in (
            "0", "false", "no", "off"):
        stages.append((
            "decoder_verify",
            [sys.executable, str(SCRIPTS / "decoder_verify.py"), sha],
            1800,
        ))
    # Optional v4 function-recovery stage (opt-in, between deep dive and yara).
    # Gated by REVAI_ENABLE_AGENTIC_RECOVERY=1.
    _rec_enabled = os.environ.get("REVAI_ENABLE_AGENTIC_RECOVERY", "0").strip().lower() in ("1", "true", "yes")
    if _rec_enabled:
        stages.append((
            "function_recovery",
            [sys.executable, str(SCRIPTS / "agentic_recover_v4.py"), sha],
            3600,
        ))
    # Optional artifact-generation stage (opt-in, after deep dive, before YARA).
    # Gated by REVAI_ENABLE_ARTIFACT_GEN=1. The stage self-skips with rc=0 when
    # the flag is off and never gates the verdict: it generates an extraction
    # script, runs it sandboxed, and the code re-derives every claimed value from
    # the sample bytes. Plan #11.
    if os.environ.get("REVAI_ENABLE_ARTIFACT_GEN", "").strip().lower() in ("1", "true", "yes", "on"):
        stages.append((
            "artifact_gen",
            [sys.executable, str(SCRIPTS / "artifact_gen.py"), sha],
            1800,
        ))
    stages.extend([
        # Optional behavioural-model stage (#8): what the sample DOES, assembled
        # from the capability ledger, the IoCs and the observations. It runs
        # after the analysis that feeds it and before the stages that consume
        # it -- yara rules derive from the model, and the report cites it as an
        # artifact. Gated like the other opt-in stages; with the flag off the
        # list is byte-identical to the previous spine.
        *([("behavioural_model",
            [sys.executable, str(SCRIPTS / "behavioural_model.py"), sha], 1800)]
          if os.environ.get("REVAI_ENABLE_BEHAVIOURAL_MODEL", "").strip().lower()
          in ("1", "true", "yes", "on") else []),
        ("yara_gen", [sys.executable, str(SCRIPTS / "yara_gen_v2.py"), sha], 1800),
        ("publish_v3", [sys.executable, str(SCRIPTS / "section_publisher.py"), sha],
         _stage_timeout("REVAI_STAGE_TIMEOUT_PUBLISH", 14400)),
        ("audit", [sys.executable, str(SCRIPTS / "audit_pipeline.py"), sha, "--mode", "single"],
         # 2026-11-07 review: 7200 contradicted the documented default
         # (OPERATE.md: 10800, matching the agentic spine) — a scripted audit
         # got a 1-hour-smaller claim-review budget than every other mode.
         _stage_timeout("REVAI_STAGE_TIMEOUT_AUDIT", 10800)),
    ])
    # D0 depth mode, strictly LAST. It is NOT a pipeline stage: it runs after the
    # reports and the audit exist, because everything it reads as starting
    # context (deep-dive output, iocs.json, both reports, the audit) must be
    # there first, and nothing downstream depends on it. Its objective is
    # UNDERSTANDING, not a verdict, so its output is a function map
    # (understanding.json) rather than a judgment.
    #
    # Ordering was wrong in the first cut: appending it after deep_dive put a
    # stage whose ceiling is REVAI_DEPTH_CEILING_SECONDS (default 2h) in front of
    # yara_gen, publish_v2, publish_v3 and audit. That delayed the reports a
    # human is waiting for, started the loop from a context that does not yet
    # include iocs.json or the reports it advertises reading, and -- with
    # REVAI_HITL_VERDICT=1 -- let it run before any human had seen a verdict.
    #
    # The ceiling is read through depth_agent.ceiling_seconds(), whose fallback
    # on a non-numeric value the inline `int(...)` this replaced did not have.
    # The stage is deliberately absent from `abort_on`, so a timeout it cannot
    # recover from does not fail the pipeline it follows.
    #
    # `depth_requested()`, not `depth_enabled()`: REVAI_DEPTH=full (#26) is a
    # PROFILE, not a truthy alias, and the full profile runs this same stage
    # with the domain-node substrate and the raised ceiling.
    if depth_requested():
        # --run drives the convergence loop (plan #26). Without it the stage
        # only reported state, which is the hollow shape #26 existed to remove:
        # the vocabulary, checkpointing and cost accounting were all built and
        # nothing ever called the loop.
        stages.append((
            "depth_understanding",
            [sys.executable, str(SCRIPTS / "depth_agent.py"), sha, "--run"],
            depth_ceiling_seconds() + 300,
        ))
    return stages


def _revai_version() -> str:
    try:
        from . import __version__
        return __version__
    except ImportError:
        try:
            from revai import __version__
            return __version__
        except ImportError:
            return "1.1.0"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", action="version", version=f"%(prog)s {_revai_version()}")
    ap.add_argument("sample", nargs="?", help="path to sample")
    ap.add_argument("--sha", default=None)
    ap.add_argument("--mode", default="standard",
                    help="intake mode: standard (auto-analysis) or large (import-only); default standard")
    args = ap.parse_args()
    sample = Path(args.sample) if args.sample else None
    trace = run_single(sample, args.sha, mode=args.mode)
    return 0 if trace.get("all_green") else 1


if __name__ == "__main__":
    raise SystemExit(main())
