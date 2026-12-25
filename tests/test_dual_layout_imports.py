"""Verify dual-layout imports (repo checkout AND flat /opt/scripts) & deploy-manifest.json."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

TESTS = Path(__file__).resolve().parent
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
import _layout  # noqa: E402


def test_repo_layout_imports_cleanly():
    """Modules under revai/{core,routes,quality}/ import under repo package layout."""
    if _layout.resolve("revai/__init__.py").parent.name != "revai":
        import pytest
        pytest.skip("flat deployed layout has no top-level revai/ package")
    code = (
        "import revai.v2_lib as v, revai.report_quality as rq, revai.app as a;"
        "assert hasattr(v, 'TOOL_MANIFEST') and hasattr(v, 'malcat_analyze');"
        "assert not hasattr(v, 'McpGhidraClient');"
        "assert hasattr(rq, 'evaluate_report_markdown') and hasattr(rq, 'verify_claimed_iocs');"
        "rules = [r.rule for r in a.app.url_map.iter_rules()];"
        "assert '/legacy' not in rules;"
        "assert '/api/artifacts/<sha>/reports' in rules;"
        "assert '/api/quality/<sha>' in rules;"
        "assert '/api/steer/<sha>' in rules;"
        "print('REPO_OK')"
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = str(_layout.ROOT)
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(_layout.ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    assert "REPO_OK" in proc.stdout


def test_simulated_flat_vm_layout_imports_cleanly(tmp_path: Path):
    """Simulated /opt/scripts flat deploy imports v2_lib, report_quality, section_publisher, app."""
    flat = tmp_path / "scripts"
    flat.mkdir()
    src_root = _layout.resolve("revai/v2_lib.py").parent
    for item in src_root.iterdir():
        if item.name in ("__pycache__", "ui", "hitl"):
            continue
        dst = flat / item.name
        if item.is_dir():
            shutil.copytree(
                item,
                dst,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
            )
        else:
            shutil.copy2(item, dst)

    code = (
        "import v2_lib as v, report_quality as rq, section_publisher as sp, app as a;"
        "assert hasattr(v, 'TOOL_MANIFEST') and hasattr(v, 'malcat_analyze');"
        "assert not hasattr(v, 'McpGhidraClient');"
        "assert hasattr(rq, 'evaluate_report_markdown') and hasattr(rq, 'verify_claimed_iocs');"
        "assert hasattr(sp, '_fix_orphan_tables') and hasattr(sp, '_strip_unverified_indicators');"
        "rules = [r.rule for r in a.app.url_map.iter_rules()];"
        "assert '/legacy' not in rules;"
        "assert '/api/artifacts/<sha>/reports' in rules;"
        "print('FLAT_OK')"
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = str(flat)
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(flat),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    assert "FLAT_OK" in proc.stdout


def test_deploy_manifest_covers_subpackages():
    """deploy-manifest.json is valid JSON and protects runtime data directories."""
    manifest_path = _layout.ROOT / "deploy-manifest.json"
    if not manifest_path.is_file():
        # Flat VM layout does not ship deploy-manifest.json itself
        return
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert data["receipt_path"] == "/opt/scripts/.deploy-receipt.json"
    srcs = {m["src"] for m in data["mappings"]}
    assert {"revai", "revai/hitl", "revai/ui/dist", "tests", "docs", "README.md"}.issubset(srcs)
    protected = set(data["protected_prefixes"])
    assert "/opt/revai/config/llm.env" in protected
    assert "/opt/samples/" in protected


def test_layout_code_files_includes_subpackages():
    """_layout.code_files() enumerates core/, routes/, and quality/ submodules."""
    rels = {p.as_posix() for p in _layout.code_files()}
    for required in (
        "core/tool_manifest.py",
        "core/llm_transport.py",
        "core/evidence_pack.py",
        "core/report_defs.py",
        "routes/samples.py",
        "routes/orchestrator.py",
        "quality/gates.py",
        "quality/ioc_verify.py",
        "quality/repairs.py",
    ):
        assert any(r.endswith(required) for r in rels), f"missing {required} from _layout.code_files()"
