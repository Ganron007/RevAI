"""Offline regression tests for RevAI v3.1.2 unseen-generalization fixes."""
from __future__ import annotations

import inspect
import json
import shutil
import subprocess
import sys
import types
from pathlib import Path

import pytest

from _layout import resolve

REVAI_DIR = resolve("revai")
if str(REVAI_DIR) not in sys.path:
    sys.path.insert(0, str(REVAI_DIR))


def _find_bash() -> str | None:
    for cand in (
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files\Git\usr\bin\bash.exe",
        shutil.which("bash"),
    ):
        if cand and Path(cand).is_file() and "system32" not in cand.lower():
            return cand
    return None


def test_winre_runner_settings_reads_lab_env_with_precedence(monkeypatch, tmp_path):
    from revai import winre_runner as wr

    root = tmp_path / "winre"
    cfg_dir = root / "config"
    cfg_dir.mkdir(parents=True)
    (cfg_dir / "lab.env").write_text(
        "FLARE_HOST=198.51.100.42\n"
        "FLARE_USER=lab-user\n"
        "FLARE_SSH_PORT=2222\n"
        "FLARE_SSH_KEY=/tmp/lab_key\n"
        "WINRE_SNAPSHOT_GATE=observe\n"
        "WINRE_PIPELINE_LOGS=/tmp/winre-logs\n",
        encoding="utf-8",
    )
    (root / ".env").write_text(
        "FLARE_HOST=198.51.100.99\nFLARE_USER=legacy-user\n", encoding="utf-8"
    )
    monkeypatch.setenv("REVAI_WINRE_ROOT", str(root))
    for k in (
        "FLARE_HOST",
        "FLARE_USER",
        "FLARE_SSH_PORT",
        "FLARE_SSH_KEY",
        "REVAI_WINRE_SNAPSHOT_GATE",
        "REVAI_WINRE_LOGS",
        "WINRE_ENV",
        "WINRE_LAB_ENV",
    ):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(wr, "CONFIG_PATH", tmp_path / "missing-pipeline-config.json")

    s = wr.settings()
    assert s["flare_host"] == "198.51.100.42"
    assert s["flare_user"] == "lab-user"
    assert s["flare_ssh_port"] == 2222
    assert Path(s["flare_ssh_key"]) == Path("/tmp/lab_key")
    assert s["snapshot_gate"] == "observe"
    assert str(s["logs_root"]).endswith("winre-logs")

    # Console JSON overrides lab.env
    cj = tmp_path / "pipeline-config.json"
    cj.write_text(json.dumps({"flare_host": "198.51.100.55"}), encoding="utf-8")
    monkeypatch.setattr(wr, "CONFIG_PATH", cj)
    assert wr.settings()["flare_host"] == "198.51.100.55"

    # Process env overrides Console JSON and lab.env
    monkeypatch.setenv("FLARE_HOST", "198.51.100.77")
    assert wr.settings()["flare_host"] == "198.51.100.77"


def test_emulation_oracle_handles_speakeasy_v2_single_arg_and_report_object(
    monkeypatch, tmp_path
):
    from revai import emulation_oracle as eo

    class _FakeReport:
        def model_dump(self):
            return {"emulation_total_runtime": 1.25, "entry_points": [], "strings": ["a"]}

    class _FakeSpeakeasy:
        def __init__(self, config=None):
            self.config = config

        def load_module(self, path):
            return object()

        def run_module(self, module, *, entry_point=None):
            return None

        def add_code_hook(self, cb):
            return None

        def stop(self):
            return None

        def get_report(self):
            return _FakeReport()

        def get_dyn_imports(self):
            return [("kernel32", 0, "VirtualAlloc")]

        def get_memory_dumps(self):
            return [("main", "0x400000", 4096)]

    fake_mod = types.SimpleNamespace(Speakeasy=_FakeSpeakeasy)
    monkeypatch.setitem(sys.modules, "speakeasy", fake_mod)
    sample = tmp_path / "s.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 64)
    res = eo._collect(str(sample), wall_budget=5, emu_seconds=2)
    assert res["ok"] is True, res
    assert res["emu_runtime"] == 1.25
    assert res["dyn_imports"] == ["VirtualAlloc"]
    assert res["strings_seen"] == 1


def test_load_deobfuscation_module_registers_sys_modules_before_exec(monkeypatch):
    from revai import deep_dive_agentic as dda

    mod, err = dda._load_deobfuscation_module()
    assert err is None
    assert mod is not None
    assert hasattr(mod, "invoke_z3_or_angr")
    src = inspect.getsource(dda._load_deobfuscation_module)
    assert src.index("sys.modules[mod_name] = mod") < src.index("spec.loader.exec_module(mod)")


def test_archived_only_case_orch_live_and_hitl_pending_return_200(monkeypatch, tmp_path):
    from revai import app as app_mod
    from revai.routes import _ctx

    sha = "a" * 64
    archived_dir = tmp_path / sha / "agentic.a2-v311-unseen"
    archived_dir.mkdir(parents=True)
    monkeypatch.setattr(_ctx, "LOGS_DIR", tmp_path)
    monkeypatch.setattr(app_mod, "LOGS_DIR", tmp_path, raising=False)
    monkeypatch.delenv("REVAI_RUN_MODE", raising=False)

    # Also patch module-level LOGS_DIR inside blueprints and evidence_pack
    from revai.core import evidence_pack as ep
    from revai.routes import hitl as hitl_mod
    from revai.routes import orchestrator as orch_mod

    monkeypatch.setattr(ep, "LOGS_DIR", tmp_path)
    monkeypatch.setattr(orch_mod, "LOGS_DIR", tmp_path)
    monkeypatch.setattr(hitl_mod, "LOGS_DIR", tmp_path)

    client = app_mod.app.test_client()
    r_live = client.get(f"/api/orch/{sha}/live")
    assert r_live.status_code == 200, r_live.get_data(as_text=True)
    j_live = r_live.get_json()
    assert j_live["running"] is False
    assert j_live["archived"] is True

    r_hitl = client.get(f"/api/hitl/{sha}/pending")
    assert r_hitl.status_code == 200, r_hitl.get_data(as_text=True)
    j_hitl = r_hitl.get_json()
    assert j_hitl["pending"] == []
    assert j_hitl["pending_count"] == 0
    assert j_hitl["archived"] is True


def test_run_watched_strips_crlf_from_llm_env():
    path = resolve("scripts/run-watched.sh")
    raw = path.read_bytes()
    assert b"\r\n" not in raw
    text = raw.decode("utf-8")
    assert "tr -d '\\r'" in text
    bash = _find_bash()
    if bash is None:
        pytest.skip("bash unavailable")
    proc = subprocess.run(
        [bash, "-n", path.name],
        cwd=path.parent,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
