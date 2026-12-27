"""Offline regression tests for RevAI v3.1.1 clean-VM deployment fixes."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from _layout import resolve


def _find_bash() -> str | None:
    for cand in (
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files\Git\usr\bin\bash.exe",
        shutil.which("bash"),
    ):
        if cand and Path(cand).is_file() and "system32" not in cand.lower():
            return cand
    return None


@pytest.mark.parametrize(
    "rel",
    [
        "install/install-ghidrasql.sh",
        "install/verify-remnux.sh",
        "install/setup-winre-capture.sh",
        "install/setup-remnux.sh",
    ],
)
def test_shell_scripts_lf_and_bash_syntax(rel: str):
    path = resolve(rel)
    assert b"\r\n" not in path.read_bytes(), f"{rel} contains CRLF"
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


def test_setup_winre_capture_help_exits_zero_without_root():
    path = resolve("install/setup-winre-capture.sh")
    bash = _find_bash()
    if bash is None:
        pytest.skip("bash unavailable")
    proc = subprocess.run(
        [bash, path.name, "--help"],
        cwd=path.parent,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr!r} stdout={proc.stdout!r}"
    assert "Usage:" in proc.stdout


def test_install_ghidrasql_prefers_prebuilt_and_pins_libxsql_fallback():
    text = resolve("install/install-ghidrasql.sh").read_text(encoding="utf-8")
    assert "_install_prebuilt_ghidrasql" in text
    assert 'releases/tags/${GHIDRASQL_REF}' in text
    assert 'LIBXSQL_REF="${REVAI_LIBXSQL_REF:-v1.0.20}"' in text
    assert '-DFETCHCONTENT_SOURCE_DIR_LIBXSQL="$BUILD_ROOT/libxsql"' in text
    assert "REVAI_GHIDRASQL_FROM_SOURCE" in text


def test_verify_remnux_checks_split_winre_config_before_legacy_dotenv():
    text = resolve("install/verify-remnux.sh").read_text(encoding="utf-8")
    idx_split = text.index("/opt/winre/config/llm.env")
    idx_lab = text.index("/opt/winre/config/lab.env")
    idx_legacy = text.index('elif [[ -f /opt/winre/.env ]]; then')
    assert idx_split < idx_legacy
    assert idx_lab > idx_split
    assert 'grep -qE "^FLARE_HOST=.+" /opt/winre/config/lab.env' in text
