"""Offline tests for RevAI v3.0.1 first-time onboarding wizards."""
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
        "install/setup-remnux.sh",
        "install/setup-winre-capture.sh",
    ],
)
def test_onboarding_shell_scripts_are_lf_and_bash_valid(rel: str):
    path = resolve(rel)
    raw = path.read_bytes()
    assert b"\r\n" not in raw, f"{rel} must use LF-only line endings"
    bash = _find_bash()
    if bash is None:
        pytest.skip("bash not installed on host")
    proc = subprocess.run([bash, "-n", path.name], cwd=path.parent, capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"bash -n failed for {rel}: {proc.stderr}"


def test_setup_remnux_exposes_modes_and_link_winre_without_hardcoded_lab_ips():
    text = resolve("install/setup-remnux.sh").read_text(encoding="utf-8")
    for flag in (
        "--mode",
        "--link-winre",
        "--flare-host",
        "--flare-user",
        "--flare-ssh-key",
        "--flare-ssh-port",
        "--non-interactive",
    ):
        assert flag in text, f"Missing flag {flag} in install/setup-remnux.sh"
    assert "192.168.77.42" not in text
    assert "192.168.77.43" not in text
    assert "Order A" in text
    assert "Order B" in text
    assert "REVAI_WINRE_REF" in text


def test_setup_winre_capture_has_no_hardcoded_lab_ips_and_uses_route_autodetect():
    text = resolve("install/setup-winre-capture.sh").read_text(encoding="utf-8")
    assert "192.168.77.42" not in text
    assert "192.168.77.43" not in text
    assert "--guest-ip" in text
    assert "ip -o route get" in text
    assert "FLARE_HOST" in text


def test_setup_remnux_help_flag_runs():
    bash = _find_bash()
    if bash is None:
        pytest.skip("bash not installed on host")
    script = resolve("install/setup-remnux.sh")
    proc = subprocess.run([bash, script.name, "--help"], cwd=script.parent, capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    assert "--mode revai-only|combined" in proc.stdout
    assert "--link-winre" in proc.stdout
