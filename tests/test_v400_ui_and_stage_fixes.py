"""Regression tests for RevAI v4.0.0 browser UI & mode=ui staging fixes."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace

from _layout import resolve  # noqa: E402

_CODE_DIR = resolve("revai/routes/samples.py").parent.parent
if str(_CODE_DIR) not in sys.path:
    sys.path.insert(0, str(_CODE_DIR))


def test_stage_sample_uses_ui_mode_and_sets_revai_run_mode(tmp_path: Path, monkeypatch) -> None:
    import routes.samples as samples_mod

    incoming = tmp_path / "incoming"
    incoming.mkdir()
    sample = incoming / "demo.exe"
    sample.write_bytes(b"MZdemo-binary")
    sha = hashlib.sha256(sample.read_bytes()).hexdigest()

    sessions = tmp_path / "sessions"
    sessions.mkdir()
    logs = tmp_path / "logs"
    logs.mkdir()

    monkeypatch.setattr(samples_mod, "stage_path_allowed", lambda _p: True)
    monkeypatch.setattr(samples_mod, "STAGE_ALLOWED_ROOTS", [incoming])
    monkeypatch.setattr(samples_mod, "SESSIONS_DIR", sessions)
    monkeypatch.setattr(samples_mod, "LOGS_DIR", logs)
    monkeypatch.setenv("REVAI_LOGS_DIR", str(logs))
    monkeypatch.delenv("REVAI_RUN_MODE", raising=False)

    seen_calls: list[dict] = []

    def _fake_case_dir(s: str, mode: str | None = None) -> Path:
        assert mode == "ui", f"stage_sample must pass mode='ui', got {mode!r}"
        return logs / s / mode

    def _fake_run(cmd, **kwargs):
        seen_calls.append({"cmd": cmd, "env": kwargs.get("env") or {}})
        (sessions / f"{sha}.json").write_text(json.dumps({"sample_path": str(sample), "session_id": f"s-{sha[:8]}"}))
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")

    monkeypatch.setattr(samples_mod, "case_dir", _fake_case_dir)
    monkeypatch.setattr(samples_mod, "run_process_group", _fake_run)

    res = samples_mod.stage_sample(str(sample), family="ui-test")
    assert res["ok"] is True
    assert res["sha256"] == sha
    assert len(seen_calls) == 1
    assert seen_calls[0]["env"].get("REVAI_RUN_MODE") == "ui"
    assert (logs / sha / "ui" / "intake-progress.json").is_file()


def test_upload_instructions_use_generic_ssh_key_placeholder() -> None:
    import routes.samples as samples_mod

    info = samples_mod.get_upload_instructions()
    blob = json.dumps(info)
    assert "remnux-lab-key" not in blob
    assert "<your-ssh-key>" in blob


def test_reviewer_test_inherits_main_llm_key_when_reviewer_blank(monkeypatch) -> None:
    import routes.settings as settings_mod
    from flask import Flask

    monkeypatch.setattr(settings_mod, "load_config", lambda: {
        "llm_model": "main-model",
        "llm_api_url": "https://example.test/v1",
        "llm_api_key": "sk-main",
        "reviewer_model": "",
        "reviewer_api_url": "",
        "reviewer_api_key": "",
    })
    monkeypatch.setattr(settings_mod, "_read_reviewer_key", lambda: "")
    monkeypatch.setattr(settings_mod, "_read_llm_key", lambda: "sk-main")

    captured: dict = {}

    def _fake_llm_judge(prompt, **kwargs):
        captured.update(kwargs)
        return {"choices": [{"message": {"content": "OK"}}]}

    import v2_lib
    monkeypatch.setattr(v2_lib, "llm_judge", _fake_llm_judge)

    app = Flask(__name__)
    app.register_blueprint(settings_mod.bp)
    client = app.test_client()
    resp = client.post("/api/settings/reviewer/test")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["ok"] is True
    assert data["model"] == "main-model"
    assert data["reviewer_is_independent"] is False
    assert captured["api_key_override"] == "sk-main"
    assert captured["api_url_override"] == "https://example.test/v1"
