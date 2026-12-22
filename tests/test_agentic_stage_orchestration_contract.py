"""Agentic planning must schedule every enabled product stage exactly once."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS))
from _layout import resolve  # noqa: E402

sys.path.insert(0, str(resolve("revai/stage_orchestrator.py").parent))
import stage_orchestrator as so  # noqa: E402

SHA = "a" * 64


@pytest.fixture(autouse=True)
def _enable_legacy_v2_for_contract_tests(monkeypatch):
    """RE-1 defaults legacy v2 publishing OFF; opt in to verify v2 contract."""
    monkeypatch.setenv("REVAI_LEGACY_PUBLISH_V2", "1")


def test_enabled_optional_stages_appear_in_policy_order():
    order = so._planner_stage_order(
        need_intake=True,
        winre=True,
        function_recovery=True,
        artifact_gen=True,
        behavioural_model=True,
        depth=True,
    )
    assert order.split(" → ") == [
        "run_intake",
        "run_quick_scan",
        "run_winre_dynamic",
        "run_deep_dive_agentic",
        "read_verdicts",
        "run_function_recovery",
        "run_artifact_gen",
        "run_behavioural_model",
        "run_yara_gen",
        "run_publish",
        "run_section_publish",
        "run_audit",
        "check_quality",
        "run_depth",
    ]


def test_disabled_optional_stages_are_absent_from_the_policy_order():
    order = so._planner_stage_order(
        need_intake=False,
        winre=False,
        function_recovery=False,
        artifact_gen=False,
        behavioural_model=False,
        depth=False,
    )
    assert order == (
        "run_quick_scan → run_deep_dive_agentic → read_verdicts → run_yara_gen → "
        "run_publish → run_section_publish → run_audit → "
        "check_quality"
    )










def test_non_resumable_publish_timeout_is_not_retried(monkeypatch, tmp_path):
    monkeypatch.setattr(so, "case_dir", lambda _sha: tmp_path)
    monkeypatch.setattr(
        so, "run_profile",
        lambda: {"stage_retries": 1, "retry_transient_only": True},
    )
    attempts = []

    def timed_out(cmd, **kwargs):
        attempts.append((cmd, kwargs["timeout"]))
        raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])

    monkeypatch.setattr(so.subprocess, "run", timed_out)
    runner = so.StageRunner(SHA, None, [])
    result = runner._run(
        "run_publish", ["publish_report_v2.py", SHA], 7200,
        retry_timeouts=False,
    )
    assert len(attempts) == 1
    assert result["rc"] == 124 and result["timed_out"] is True
    assert result["retry_suppressed"] == "timed_out_non_resumable_stage"
    tool_events = [e for e in runner.events if e.get("type") == "tool_result"]
    assert tool_events[-1]["timed_out"] is True
    assert runner.report_terminal["stage"] == "run_publish"


def test_depth_full_invokes_the_convergence_loop(monkeypatch, tmp_path):
    from types import SimpleNamespace

    monkeypatch.setitem(sys.modules, "depth_agent", SimpleNamespace(
        depth_requested=lambda: True,
        depth_profile=lambda: "full",
        ceiling_seconds=lambda: 30,
    ))
    monkeypatch.setattr(so, "case_dir", lambda _sha: tmp_path)
    monkeypatch.setattr(so, "SCRIPTS", tmp_path)
    captured = {}

    def completed(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["env"] = kwargs["env"]
        return subprocess.CompletedProcess(cmd, 0, stdout='{"regions": 1}', stderr="")

    monkeypatch.setattr(so.subprocess, "run", completed)
    runner = so.StageRunner(SHA, None, [])
    result = runner.run_depth()
    assert result["ok"] is True
    assert captured["cmd"][-1] == "--run"
    assert captured["env"]["REVAI_DEPTH"] == "full"
    assert captured["env"]["REVAI_CASE_DIR"] == str(tmp_path)


def test_winre_runs_before_deep_dive_even_if_planner_omits_tool(monkeypatch, tmp_path):
    monkeypatch.setenv("REVAI_WINRE_RUN", "1")
    monkeypatch.setattr(so, "case_dir", lambda _sha: tmp_path)
    monkeypatch.setattr(so, "SCRIPTS", tmp_path)
    calls = []

    def run_winre():
        calls.append("run_winre_dynamic")
        runner.events.append({"type": "tool_result", "tool": "run_winre_dynamic"})
        return {"ok": True, "rc": 0, "pack_present": True}

    def run_stage(self, name, cmd, timeout, *, retry_timeouts=True):
        calls.append(name)
        return {"ok": True, "rc": 0}

    runner = so.StageRunner(SHA, None, [])
    monkeypatch.setattr(runner, "run_winre_dynamic", run_winre)
    monkeypatch.setattr(so.StageRunner, "_run", run_stage)
    runner.run_deep_dive_agentic()
    assert calls == ["run_winre_dynamic", "run_deep_dive_agentic"]


def test_winre_driver_exception_is_a_failed_requested_tool(monkeypatch, tmp_path):
    from types import SimpleNamespace

    monkeypatch.setenv("REVAI_WINRE_RUN", "1")
    monkeypatch.setattr(so, "case_dir", lambda _sha: tmp_path)
    runner = so.StageRunner(SHA, None, [])
    fake_driver = SimpleNamespace(
        availability=lambda: (True, "ready"),
        run_dynamic=lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError("driver failed")),
    )
    monkeypatch.setitem(sys.modules, "winre_runner", fake_driver)
    out = runner.run_winre_dynamic()
    assert out["ok"] is False
    assert out["state"] == "error" and "driver failed" in out["error"]
    assert runner.events[-1]["tool"] == "run_winre_dynamic"
    assert runner.events[-1]["ok"] is False








def test_section_publish_failure_freezes_the_run(monkeypatch, tmp_path):
    monkeypatch.setattr(so, "case_dir", lambda _sha: tmp_path)
    monkeypatch.setattr(so.StageRunner, "_prepare_publish", lambda self, stage: None)

    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

    monkeypatch.setattr(so.subprocess, "run", fake_run)
    runner = so.StageRunner(SHA, None, [])

    assert runner.run_section_publish()["ok"] is False
    assert runner.report_terminal["stage"] == "run_section_publish"
    assert runner.run_quick_scan()["blocked"] is True



def test_planner_tool_results_are_capped_at_six_thousand_chars():
    payload = {"data": "x" * 10000}
    result = so._bounded_tool_payload(payload, 6000)
    assert len(result) > 6000
    assert result.endswith("chars)")


# --------------------------------------------------------------------------
# RC-83 (2026-11-19, S2 mode-a re-run 5): the planner called run_publish
# BEFORE run_yara_gen (and never ran yara_gen at all), so the full publish
# template hard-crashed on its missing required input `rule.yara.json` and
# the stop-guard froze the deterministic backstop (it is gated on
# report_terminal being None). The precondition below makes the publishers
# satisfy their own required inputs — deterministic, bounded, single-shot.
# --------------------------------------------------------------------------








# --------------------------------------------------------------------------
# RC-84 Fix 1 (2026-11-19, final review): the agentic spine is DETERMINISTIC.
# The LLM planner was the last non-deterministic layer and it emitted
# non-compliant stage orders (re-run 3: audit before publish + 3 skipped
# stages; re-run 5: publish before yara, yara never run → a ~1 s crash).
# The spine now runs the StageRunner methods in a fixed Python order; the
# LLM planner is opt-in behind REVAI_AGENTIC_PLANNER.
# --------------------------------------------------------------------------
def test_deterministic_spine_runs_every_stage_in_documented_order(monkeypatch, tmp_path):
    """The spine executes every enabled stage exactly once, in the documented
    order. Each stage is a StageRunner method, so `calls` records the exact
    sequence and count the spine drove."""
    monkeypatch.setattr(so, "case_dir", lambda _sha: tmp_path)
    monkeypatch.delenv("REVAI_AGENTIC_PLANNER", raising=False)
    calls = []

    def rec(name):
        def fn():
            calls.append(name)
            return {"ok": True, "rc": 0}
        return fn

    runner = so.StageRunner(SHA, None, [])
    for name in ("run_intake", "run_quick_scan", "run_winre_dynamic",
                 "run_deep_dive_agentic", "read_verdicts",
                 "run_function_recovery", "run_artifact_gen",
                 "run_behavioural_model", "run_yara_gen", "run_publish",
                 "run_section_publish", "run_audit", "check_quality"):
        monkeypatch.setattr(runner, name, rec(name))
    # Optional stage gates stay self-skipping; record the calls, not the work.

    order = so._planner_stage_order(
        need_intake=True, winre=True, function_recovery=True,
        artifact_gen=True, behavioural_model=True, depth=False)
    # Production shares ONE list between the runner and the trace; the spine
    # sees stage events (including any hitl_stop) there.
    final = so._run_deterministic_spine(runner, order, runner.events)
    expected = [s for s in order.split(" → ")]
    assert calls == expected, calls
    assert final["status"] == "ok"
    assert final["stages_run"] == expected




def test_planner_path_is_opt_in_behind_the_env_flag(monkeypatch):
    """The env flag is the ONLY gate on the legacy planner branch: when unset
    the deterministic spine is the default (the function under test here), and
    the branch predicate reads the flag. This pins that the spine is the
    default and the planner is deliberately opt-in, not deleted."""
    src = open(so.__file__, encoding="utf-8").read()
    # The branch gate is a single, exact comparison on REVAI_AGENTIC_PLANNER
    # against the four truthy spellings.
    assert 'os.environ.get("REVAI_AGENTIC_PLANNER", "")' in src
    assert '"1", "true", "yes", "on"' in src
    # The spine function is defined and is the else-branch target.
    assert "def _run_deterministic_spine" in src
    # The legacy planner invocation is preserved inside the gated branch.
    assert "agent.invoke" in src


# --------------------------------------------------------------------------
# RC-84 Fix 2 (2026-11-19, final review): an LLM section that is unrecoverable
# (empty content, or a schema reject that survives the bounded repair) is
# completed DETERMINISTICALLY from the evidence instead of being dropped. A
# provider flake therefore no longer costs a whole section -> the report is
# complete regardless -> the stop-guard no longer fires on a flake.
# --------------------------------------------------------------------------
def _import_publish_module():
    import publish_report_v2 as pub  # noqa: F401  (resolved via sys.path)
    return pub
