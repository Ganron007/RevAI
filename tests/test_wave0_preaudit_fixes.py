"""Wave 0 pre-audit regression tests (layout-portable via tests/_layout.py)."""
from __future__ import annotations

import inspect
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS))
from _layout import resolve, source  # noqa: E402

sys.path.insert(0, str(resolve("revai/v2_lib.py").parent))

import core.tool_manifest as tm  # noqa: E402


def test_olevba_applies_to_ole_and_ooxml_and_manifest_size_is_28():
    assert len(tm.TOOL_MANIFEST) == 28
    assert tm.TOOL_MANIFEST["olevba"]["applies_to"] == ["ole", "ooxml"]


def test_pdfid_resolves_via_path_before_hardcoded_fallback(monkeypatch, tmp_path):
    sample = tmp_path / "doc.pdf"
    sample.write_bytes(b"%PDF-1.4\n%%EOF\n")
    captured: list[list[str]] = []

    def _fake_run(cmd, **_kw):
        captured.append(list(cmd))
        return SimpleNamespace(returncode=0, stdout="/JS 1\n", stderr="")

    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/pdfid" if name == "pdfid" else None)
    monkeypatch.setattr(tm, "run_process_group", _fake_run)
    res = tm.pdfid_analyze(str(sample))
    assert res["pdfid_ok"] is True
    assert captured == [["/usr/bin/pdfid", str(sample)]]

    captured.clear()
    monkeypatch.setattr("shutil.which", lambda name: "/opt/bin/pdfid.py" if name == "pdfid.py" else None)
    res_py = tm.pdfid_analyze(str(sample))
    assert res_py["pdfid_ok"] is True
    assert captured == [["python3", "/opt/bin/pdfid.py", str(sample)]]


def test_malcat_and_lief_expose_and_enforce_timeout(monkeypatch, tmp_path):
    assert "timeout" in inspect.signature(tm.malcat_analyze).parameters
    assert "timeout" in inspect.signature(tm.lief_analyze).parameters

    seen: list[float | None] = []

    def _fake_once(sample_path, views=None, profile="deep", limits=None, timeout=None):
        seen.append(timeout)
        return {"ok": True, "path": sample_path}

    monkeypatch.setattr(tm, "_malcat_analyze_once", _fake_once)
    out = tm.malcat_analyze(str(tmp_path / "x.exe"), timeout=15)
    assert out["ok"] is True
    assert seen and seen[0] is not None and 1.0 <= seen[0] <= 15.0

    def _slow_lief(_path):
        time.sleep(5)
        return {"lief_ok": True}

    monkeypatch.setattr(tm, "_lief_analyze_impl", _slow_lief)
    t0 = time.monotonic()
    lief_out = tm.lief_analyze(str(tmp_path / "x.exe"), timeout=1)
    assert time.monotonic() - t0 < 4.0
    assert lief_out["lief_ok"] is False
    assert "timed out" in lief_out["error"]


def test_scoped_process_cleanup_has_no_global_pkill_or_pgrep_sha():
    for rel in (
        "revai/ghidra_sql_client.py",
        "revai/ida_sql_client.py",
        "revai/v2_validate.py",
    ):
        txt = source(rel)
        assert '"pkill"' not in txt and "'pkill'" not in txt, rel
    orch = source("revai/routes/orchestrator.py")
    assert '["pgrep", "-af", sha]' not in orch


def test_api_orch_stop_only_kills_tracked_proc(monkeypatch):
    from flask import Flask
    import routes.orchestrator as orch_mod

    sha = "a" * 64
    killed: list[str] = []

    class _FakeProc:
        pid = 999999

        def poll(self):
            return None

        def kill(self):
            killed.append("kill")

    monkeypatch.setattr(orch_mod.os, "name", "nt")
    monkeypatch.setattr(
        orch_mod,
        "run_process_group",
        lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("must not call pgrep")),
    )
    with orch_mod._orch_procs_lock:
        orch_mod._orch_procs[sha] = _FakeProc()

    app = Flask(__name__)
    app.register_blueprint(orch_mod.bp)
    resp = app.test_client().post(f"/api/orch/{sha}/stop")
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["ok"] is True
    assert killed == ["kill"]
    assert sha not in orch_mod._orch_procs
    assert subprocess.CompletedProcess is not None
