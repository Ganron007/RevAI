"""Offline tests for RevAI v3.1.0 release hardening & blind-test fixes."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from _layout import add_module_dir, resolve

add_module_dir("revai/v2_lib.py")

import winre_runner as WR  # noqa: E402
from core import llm_transport as LT  # noqa: E402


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
        "install/setup-remnux.sh",
        "install/setup-winre-capture.sh",
    ],
)
def test_shell_scripts_lf_and_bash_syntax(rel: str):
    path = resolve(rel)
    assert b"\r\n" not in path.read_bytes()
    bash = _find_bash()
    if bash is None:
        pytest.skip("bash unavailable")
    proc = subprocess.run([bash, "-n", path.name], cwd=path.parent, capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr


def test_install_ghidrasql_pins_refs_needrestart_and_retries():
    text = resolve("install/install-ghidrasql.sh").read_text(encoding="utf-8")
    assert 'LIBGHIDRA_REF="${REVAI_LIBGHIDRA_REF:-v0.0.8}"' in text
    assert 'GHIDRASQL_REF="${REVAI_GHIDRASQL_REF:-v0.0.7}"' in text
    assert "NEEDRESTART_MODE=l" in text
    assert "_retry_net" in text
    assert "_sync_repo_ref" in text


def test_setup_winre_capture_guards_update_rc_d_and_reads_lab_env():
    text = resolve("install/setup-winre-capture.sh").read_text(encoding="utf-8")
    assert "update-rc.d inetsim disable >/dev/null 2>&1 || true" in text
    assert "/opt/winre/config/lab.env" in text
    assert "/opt/winre/.env" in text


def test_setup_remnux_fixes_apt_home_cadre_env_and_winre_ref():
    text = resolve("install/setup-remnux.sh").read_text(encoding="utf-8")
    assert "python3-oletools" not in text
    assert "NEEDRESTART_MODE=l" in text
    assert "SUDO_USER" in text
    assert 'REVAI_WINRE_REF:-v3.1.' in text
    assert "config/llm.env" in text
    assert "config/lab.env" in text
    assert "What This Wizard Will Ask You" in text
    assert "Confirmation Summary" in text
    assert "Host-Only VMnet IP" in text
    assert "cat > \"$ENV_FILE\"" in text and "custom lines preserved" in text


def test_scripts_run_watched_executable_in_git_index():
    target = resolve("scripts/run-watched.sh")
    root = target.parents[1]
    if not (root / ".git").exists():
        pytest.skip("no git checkout in flat runtime layout")
    rel = target.relative_to(root).as_posix()
    proc = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-s", rel],
        capture_output=True, text=True, check=False,
    )
    assert proc.returncode == 0
    assert proc.stdout.startswith("100755 "), f"Expected 100755, got: {proc.stdout!r}"


def test_llm_reasoning_body_provider_matrix():
    # Generic OpenAI-compatible provider must NEVER receive non-standard `thinking`
    assert LT._build_reasoning_body("disabled", "https://api.openai.com/v1") == {}
    assert LT._build_reasoning_body("enabled", "https://api.openai.com/v1") == {}
    assert LT._build_reasoning_body("low", "https://api.openai.com/v1") == {"reasoning_effort": "low"}
    assert "thinking" not in LT._build_reasoning_body("high", "http://127.0.0.1:11434/v1")

    # Vendor-specific mappings preserved
    assert LT._build_reasoning_body("disabled", "https://apihub.agnes-ai.com/v1") == {
        "chat_template_kwargs": {"enable_thinking": False}
    }
    assert LT._build_reasoning_body("disabled", "https://api.meta.ai/v1") == {
        "reasoning_effort": "minimal"
    }
    assert LT._build_reasoning_body("minimal", "https://api.stepfun.ai/v1") == {
        "reasoning_effort": "low"
    }
    assert LT._build_reasoning_body("disabled", "https://api.deeprelay.ai/v1") == {
        "reasoning_effort": "none"
    }


def test_llm_url_and_context_tokens(monkeypatch):
    monkeypatch.setenv("REVAI_LLM_API_URL", "http://127.0.0.1:11434/v1")
    assert LT.get_llm_api_url() == "http://127.0.0.1:11434/v1/chat/completions"
    monkeypatch.setenv("REVAI_LLM_API_URL", "http://127.0.0.1:11434/v1/chat/completions")
    assert LT.get_llm_api_url() == "http://127.0.0.1:11434/v1/chat/completions"
    monkeypatch.setenv("REVAI_LLM_CONTEXT_TOKENS", "256000")
    assert LT.get_llm_context_tokens("https://api.openai.com/v1") == 256000
    monkeypatch.setenv("REVAI_LLM_CONTEXT_TOKENS", "1000000")
    assert LT.get_llm_context_tokens("https://apihub.agnes-ai.com/v1") == 512000


def test_winre_runner_dual_read_and_loopback_blank_key(monkeypatch, tmp_path: Path):
    for k in list(WR.os.environ):
        if k.startswith(("WINRE_LLM_", "WINRE_ENV", "WINRE_LAB_ENV")):
            monkeypatch.delenv(k, raising=False)
    root = tmp_path / "winre"
    (root / "config").mkdir(parents=True)
    (root / "config" / "llm.env").write_text(
        "WINRE_LLM_BASE_URL=http://127.0.0.1:11434/v1\nWINRE_LLM_MODEL=qwen2.5\nWINRE_LLM_API_KEY=\n",
        encoding="utf-8",
    )
    vals, meta = WR.resolve_winre_llm({"root": str(root), "mode": "agentic"})
    assert meta["configured"] is True
    assert vals["WINRE_LLM_MODEL"] == "qwen2.5"

    # Legacy fallback works with deprecation notice
    legacy_root = tmp_path / "winre_legacy"
    legacy_root.mkdir(parents=True)
    (legacy_root / ".env").write_text(
        "WINRE_LLM_BASE_URL=http://localhost:8000/v1\nWINRE_LLM_MODEL=local-m\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(WR, "_LEGACY_WINRE_ENV_WARNED", False)
    vals2, meta2 = WR.resolve_winre_llm({"root": str(legacy_root), "mode": "agentic"})
    assert meta2["configured"] is True
    assert vals2["WINRE_LLM_MODEL"] == "local-m"
