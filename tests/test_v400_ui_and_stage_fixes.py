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


def test_api_modes_skips_empty_dirs_and_picks_newest_default(tmp_path: Path, monkeypatch) -> None:
    import routes.stages as stages_mod
    from flask import Flask

    sha = "a" * 64
    base = tmp_path / sha
    (base / "agentic").mkdir(parents=True)  # empty placeholder — must be skipped!
    ui_dir = base / "ui"
    ui_dir.mkdir(parents=True)
    (ui_dir / "orchestrator.log").write_text("ok", encoding="utf-8")

    monkeypatch.setattr(stages_mod, "LOGS_DIR", tmp_path)
    app = Flask(__name__)
    app.register_blueprint(stages_mod.bp)
    resp = app.test_client().get(f"/api/modes/{sha}")
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["modes"] == ["ui"]
    assert body["default"] == "ui"


def test_api_orch_active_dedupes_flask_and_cli_pids(monkeypatch) -> None:
    import routes.orchestrator as orch_mod
    from flask import Flask

    sha = "b" * 64
    fake_proc = SimpleNamespace(pid=4800, poll=lambda: None)
    monkeypatch.setattr(orch_mod, "_orch_procs", {sha: fake_proc})
    monkeypatch.setattr(
        orch_mod,
        "run_process_group",
        lambda *a, **k: SimpleNamespace(
            stdout=f"4800 python3 /opt/scripts/stage_orchestrator.py --sha {sha}\n"
        ),
    )
    app = Flask(__name__)
    app.register_blueprint(orch_mod.bp)
    resp = app.test_client().get("/api/orch/active")
    assert resp.status_code == 200
    active = resp.get_json()["active"]
    assert len(active) == 1
    assert active[0]["pid"] == 4800
    assert active[0]["source"] == "flask"


def test_hitl_pending_returns_200_ready_false_for_staged_case(tmp_path: Path, monkeypatch) -> None:
    import routes.hitl as hitl_mod
    from flask import Flask

    sha = "c" * 64
    sessions = tmp_path / "sessions"
    sessions.mkdir()
    (sessions / f"{sha}.json").write_text("{}", encoding="utf-8")
    logs = tmp_path / "logs"
    logs.mkdir()
    monkeypatch.setattr(hitl_mod, "SESSIONS_DIR", sessions)
    monkeypatch.setattr(hitl_mod, "LOGS_DIR", logs)
    monkeypatch.setattr(hitl_mod, "case_dir", lambda s, m=None: logs / s / (m or "ui"))

    app = Flask(__name__)
    app.register_blueprint(hitl_mod.bp)
    resp = app.test_client().get(f"/api/hitl/{sha}/pending?mode=ui")
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["ready"] is False
    assert body["pending_count"] == 0
    assert body["pending"] == []


def test_default_run_config_matches_get_stage_env_without_pipeline_config(tmp_path: Path, monkeypatch) -> None:
    import routes._ctx as ctx_mod
    import routes.settings as settings_mod
    from flask import Flask

    missing_cfg = tmp_path / "does-not-exist-pipeline-config.json"
    monkeypatch.setattr(ctx_mod, "CONFIG_PATH", missing_cfg)
    monkeypatch.setattr(settings_mod, "CONFIG_PATH", missing_cfg)
    monkeypatch.delenv("REVAI_ENABLE_BEHAVIOURAL_MODEL", raising=False)
    monkeypatch.delenv("REVAI_ENABLE_AGENTIC_RECOVERY", raising=False)
    monkeypatch.delenv("REVAI_ENABLE_ARTIFACT_GEN", raising=False)
    monkeypatch.delenv("REVAI_ENABLE_DECODER_VERIFY", raising=False)
    monkeypatch.delenv("REVAI_DEPTH", raising=False)

    app = Flask(__name__)
    app.register_blueprint(settings_mod.bp)
    resp = app.test_client().get("/api/settings")
    assert resp.status_code == 200
    rc = resp.get_json()["run_config"]
    assert rc["behavioural_model"] is True
    assert rc["decoder_verify"] is True
    assert rc["agentic_recovery"] is False
    assert rc["artifact_gen"] is False
    assert rc["depth"] is False

    env = ctx_mod.get_stage_env()
    assert env["REVAI_ENABLE_BEHAVIOURAL_MODEL"] == "1"
    assert env["REVAI_ENABLE_DECODER_VERIFY"] == "1"
    assert env["REVAI_ENABLE_AGENTIC_RECOVERY"] == "0"
    assert env["REVAI_ENABLE_ARTIFACT_GEN"] == "0"
    assert env["REVAI_DEPTH"] == ""


def test_settings_post_ignores_redacted_placeholder_and_preserves_key(tmp_path: Path, monkeypatch) -> None:
    import routes._ctx as ctx_mod
    import routes.settings as settings_mod
    from flask import Flask

    cfg_path = tmp_path / "pipeline-config.json"
    monkeypatch.setattr(ctx_mod, "CONFIG_PATH", cfg_path)
    monkeypatch.setattr(settings_mod, "CONFIG_PATH", cfg_path)
    monkeypatch.setattr(ctx_mod, "_read_llm_key", lambda: "sk-real-secret")
    monkeypatch.setattr(settings_mod, "_read_llm_key", lambda: "sk-real-secret")

    app = Flask(__name__)
    app.register_blueprint(settings_mod.bp)
    resp = app.test_client().post(
        "/api/settings",
        json={"llm_api_key": "[REDACTED]", "reviewer_api_key": "[REDACTED]", "run_config": {"agentic_recovery": True}},
    )
    assert resp.status_code == 200
    saved = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert saved["llm_api_key"] == ""
    assert saved["reviewer_api_key"] == ""
    assert saved["run_config"]["agentic_recovery"] is True
    assert ctx_mod._read_llm_key() == "sk-real-secret"


def test_read_only_routes_create_zero_dirs_and_status_handles_empty_modes(tmp_path: Path, monkeypatch) -> None:
    import core.evidence_pack as ep
    import routes._ctx as ctx_mod
    import routes.hitl as hitl_mod
    import routes.orchestrator as orch_mod
    import routes.stages as stages_mod
    from flask import Flask

    logs = tmp_path / "logs"
    logs.mkdir()
    sessions = tmp_path / "sessions"
    sessions.mkdir()
    monkeypatch.setattr(ep, "LOGS_DIR", logs)
    monkeypatch.setattr(ctx_mod, "LOGS_DIR", logs)
    monkeypatch.setattr(ctx_mod, "SESSIONS_DIR", sessions)
    monkeypatch.setattr(stages_mod, "LOGS_DIR", logs)
    monkeypatch.setattr(stages_mod, "SESSIONS_DIR", sessions)
    monkeypatch.setattr(orch_mod, "LOGS_DIR", logs)
    monkeypatch.setattr(hitl_mod, "LOGS_DIR", logs)
    monkeypatch.setattr(hitl_mod, "SESSIONS_DIR", sessions)
    monkeypatch.delenv("REVAI_RUN_MODE", raising=False)

    # Read-only case_dir(create=False) never creates directories.
    ghost = "0" * 64
    ep.case_dir(ghost, "ui", create=False)
    assert not (logs / ghost).exists()

    app = Flask(__name__)
    app.register_blueprint(stages_mod.bp)
    app.register_blueprint(orch_mod.bp)
    app.register_blueprint(hitl_mod.bp)
    client = app.test_client()

    assert client.get(f"/api/status/{ghost}").status_code == 404
    assert client.get(f"/api/modes/{ghost}").status_code == 200
    assert client.get(f"/api/orch/{ghost}/live").status_code == 200
    assert client.get(f"/api/hitl/{ghost}/pending").status_code == 404
    assert not (logs / ghost).exists()

    # Empty sibling mode dirs on a staged sample must return 200 (never 500!).
    sha = "d" * 64
    (sessions / f"{sha}.json").write_text("{}", encoding="utf-8")
    for m in ("agentic", "scripted", "ui"):
        (logs / sha / m).mkdir(parents=True)
    resp = client.get(f"/api/status/{sha}")
    assert resp.status_code == 200
    assert resp.get_json()["stages"]["intake"]["status"] == "pending"


def test_orch_start_merges_run_config_overrides(monkeypatch) -> None:
    import routes.orchestrator as orch_mod

    sha = "e" * 64
    captured_env: dict = {}

    class _FakeProc:
        pid = 9999
        stdout = None

        def poll(self):
            return 0

        def wait(self):
            return 0

    def _fake_popen(*a, **kw):
        captured_env.update(kw.get("env") or {})
        import io
        _FakeProc.stdout = io.BytesIO(b"")
        return _FakeProc()

    monkeypatch.setattr(orch_mod, "case_dir", lambda s, m=None, create=True: Path("."))
    monkeypatch.setattr(orch_mod, "persist_run_config_snapshot", lambda *a, **k: None)
    monkeypatch.setattr(orch_mod, "snapshot_run_config", lambda: {"behavioural_model": True, "agentic_recovery": False})
    monkeypatch.setattr(orch_mod.subprocess, "Popen", _fake_popen)
    monkeypatch.setattr(orch_mod.Path, "mkdir", lambda *a, **k: None)

    res = orch_mod.start_orchestrator(sha, None, run_config_override={"agentic_recovery": True, "behavioural_model": False})
    assert res["ok"] is True
    assert captured_env["REVAI_ENABLE_AGENTIC_RECOVERY"] == "1"
    assert captured_env["REVAI_ENABLE_BEHAVIOURAL_MODEL"] == "0"


def test_enforce_locked_triage_score_corrects_writer_typo() -> None:
    import section_publisher as sp

    md = (
        "# Master Report\n\n"
        "| Field | Value |\n"
        "| --- | --- |\n"
        "| Verdict | malicious |\n"
        "| Triage score | 120 |\n"
    )
    fixed = sp._enforce_locked_triage_score(md, 88)
    assert "| Triage score | 88 |" in fixed
    assert "| Triage score | 120 |" not in fixed
