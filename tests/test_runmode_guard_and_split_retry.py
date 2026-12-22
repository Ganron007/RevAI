#!/usr/bin/env python3
"""Two guards, both learned from a real mistake.

REVAI_RUN_MODE guard (2026-09-30/10-01): running a mode-keyed stage by hand
without REVAI_RUN_MODE writes artifacts into the legacy flat directory
(logs/<sha>/) while the audit reads logs/<sha>/<mode>/. That happened three
times: two publish_report_v2 runs wrote 207K reports into the flat dir, and an
audit run read a stale pipeline-audit.json back and reported failures that were
not real. case_dir() fell back silently every time.

Per-chunk split retry: a failed report chunk is retried one section at a time
rather than dropped, because the provider serves the same content reliably when
asked for less at a time.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "revai"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _report_fixtures import structured_tool_response  # noqa: E402
import v2_lib  # noqa: E402


def _tool_report(markdown: str) -> dict:
    return structured_tool_response(markdown)


# ---------------------------------------------------------------- run-mode guard

def test_require_run_mode_rejects_unset(monkeypatch):
    monkeypatch.delenv("REVAI_RUN_MODE", raising=False)
    try:
        v2_lib.require_run_mode("publish_report_v2")
    except RuntimeError as exc:
        assert "REVAI_RUN_MODE is not set" in str(exc)
        assert "publish_report_v2" in str(exc), "the stage name must be in the error"
    else:
        raise AssertionError("an unset REVAI_RUN_MODE must raise")


def test_require_run_mode_accepts_the_three_modes(monkeypatch):
    for mode in ("scripted", "agentic", "ui"):
        monkeypatch.setenv("REVAI_RUN_MODE", mode)
        assert v2_lib.require_run_mode("stage") == mode


def test_require_run_mode_rejects_an_unknown_mode(monkeypatch):
    monkeypatch.setenv("REVAI_RUN_MODE", "typo")
    try:
        v2_lib.require_run_mode("audit_pipeline")
    except RuntimeError as exc:
        assert "not a known mode" in str(exc)
    else:
        raise AssertionError("an unknown mode must raise, not silently misfile")








# ------------------------------------------------------- per-chunk split retry

def _session() -> dict:
    return {"sha256": "e" * 64, "sample_path": "/x", "project_name": "p"}


def _substantive_body(title: str) -> str:
    name = title.split(". ", 1)[-1]
    return (f"Evidence-grounded analysis of {name} explains the observed "
            "artifact, its source, and the limits of the conclusion. " * 8)
