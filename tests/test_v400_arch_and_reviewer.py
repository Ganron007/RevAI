"""Regression & contract tests for RevAI v4.0.0 architectural fixes & reviewer role."""
from __future__ import annotations

import json
import sys
from pathlib import Path

from _layout import resolve  # noqa: E402

_CODE_DIR = resolve("revai/core/llm_transport.py").parent.parent
if str(_CODE_DIR) not in sys.path:
    sys.path.insert(0, str(_CODE_DIR))


def test_entailment_discovers_dynamic_artifacts_and_relocates_sibling_only(tmp_path: Path) -> None:
    import entailment

    rec_dir = tmp_path / "agentic_recovery"
    rec_dir.mkdir()
    rec_file = rec_dir / "recovered-symbols.json"
    rec_file.write_text(
        json.dumps({"symbols": [{"address": "0x4bc180", "name": "main.isSandbox"}]}),
        encoding="utf-8",
    )
    dd_dir = tmp_path / "deep_dive"
    dd_dir.mkdir()
    (dd_dir / "05-deep-dive.json").write_text(
        json.dumps({"verdict": "suspicious"}), encoding="utf-8"
    )
    # Prose reports (including numbered copies under correlate/ and publish/)
    # must never be treated as ground-truth evidence artifacts.
    (tmp_path / "REPORT-MASTER-v3.md").write_text(
        "Hallucinated symbol totally_fake_evil_func\n", encoding="utf-8"
    )
    corr_dir = tmp_path / "correlate"
    corr_dir.mkdir()
    (corr_dir / "02-REPORT-MASTER-v3.md").write_text(
        "Hallucinated symbol totally_fake_evil_func\n", encoding="utf-8"
    )
    (corr_dir / "03-REPORT-TECHNICAL-v3.md").write_text(
        "Hallucinated symbol totally_fake_evil_func\n", encoding="utf-8"
    )
    pub_dir = tmp_path / "publish"
    pub_dir.mkdir()
    (pub_dir / "claim-entailment.json").write_text(
        json.dumps({"leak": "totally_fake_evil_func"}), encoding="utf-8"
    )

    discovered = {
        str(p.relative_to(tmp_path)).replace("\\", "/")
        for p in entailment._discover_case_artifacts(tmp_path)
    }
    assert "agentic_recovery/recovered-symbols.json" in discovered
    assert "REPORT-MASTER-v3.md" not in discovered
    assert "correlate/02-REPORT-MASTER-v3.md" not in discovered
    assert "correlate/03-REPORT-TECHNICAL-v3.md" not in discovered
    assert "publish/claim-entailment.json" not in discovered

    # Real fact cited under the wrong sibling file -> relocated-citation (non-blocking).
    located, chk = entailment._cross_artifact_relocate(
        {"source": "deep_dive", "query": "05-deep-dive.json", "row": "main.isSandbox"},
        tmp_path,
        {dd_dir / "05-deep-dive.json"},
    )
    assert located is not None
    assert chk is not None
    assert chk["status"] == "relocated-citation"
    assert located["actual_artifact"] == "agentic_recovery/recovered-symbols.json"

    # Fabricated symbol (even if echoed in a report prose file) -> NOT relocated.
    located_fake, chk_fake = entailment._cross_artifact_relocate(
        {"source": "deep_dive", "query": "05-deep-dive.json", "row": "totally_fake_evil_func"},
        tmp_path,
        {dd_dir / "05-deep-dive.json"},
    )
    assert located_fake is None
    assert chk_fake is None


def test_section_publisher_enforce_locked_verdict_overrides_drifted_table() -> None:
    import section_publisher as sp

    drifted = (
        "# Master Report\n\n"
        "| Field | Value |\n"
        "| --- | --- |\n"
        "| Verdict | suspicious |\n"
        "| Final Verdict label of record | suspicious |\n\n"
        "Body text.\n"
    )
    locked = sp._enforce_locked_verdict(drifted, "malicious")
    assert "| Verdict | malicious |" in locked
    assert "| Final Verdict label of record | malicious |" in locked
    assert "suspicious" not in locked


def test_agentic_recover_skips_go_stdlib_and_preserves_user_funcs(monkeypatch) -> None:
    import agentic_recover_v4 as rv
    from recovery.signatures import SignatureDB

    sig_dir = resolve("revai/signatures/winapi.json").parent
    sig_db = SignatureDB(signature_dirs=[sig_dir], threshold=0.80)
    monkeypatch.setenv("REVAI_RECOVERY_SKIP_STDLIB", "1")
    funcs = [
        {"address": 0x401000, "name": "runtime.mallocgc", "size": 120},
        {"address": 0x401100, "name": "fmt.Sprintf", "size": 80},
        {"address": 0x401200, "name": "crypto/aes.NewCipher", "size": 90},
        {"address": 0x401300, "name": "main.isSandbox", "size": 64},
        {"address": 0x401400, "name": "FUN_00401400", "size": 64},
    ]
    metrics = {str(f["address"]): {"cyclomatic_complexity": 2, "call_in_count": 1, "call_out_count": 1} for f in funcs}
    to_analyze, sigs, _ = rv.triage_functions(funcs, metrics, sig_db=sig_db)
    queued_names = {f["name"] for f in to_analyze}
    assert "main.isSandbox" in queued_names
    assert "FUN_00401400" in queued_names
    assert "runtime.mallocgc" not in queued_names
    assert "fmt.Sprintf" not in queued_names
    assert "crypto/aes.NewCipher" not in queued_names

    for addr_hex in (0x401000, 0x401100, 0x401200):
        entry = sigs[str(addr_hex)]
        assert entry["source"] == "symbol_table"
        assert entry["skipped_reason"] == "stdlib_skipped"

    base = rv.build_base_resolved(funcs, sigs)
    assert base[str(0x401000)]["source"] == "symbol_table"
    assert base[str(0x401000)]["skipped_reason"] == "stdlib_skipped"

    # Opt-out restores stdlib into normal processing.
    monkeypatch.setenv("REVAI_RECOVERY_SKIP_STDLIB", "0")
    assert rv.is_boilerplate_function("runtime.mallocgc") is False


def test_independent_reviewer_config_and_settings_masking(monkeypatch) -> None:
    from core import llm_transport as lt

    monkeypatch.setenv("REVAI_LLM_MODEL", "main-model")
    monkeypatch.setenv("REVAI_LLM_API_URL", "https://main.example/v1")
    monkeypatch.setenv("REVAI_LLM_API_KEY", "sk-main-secret")
    monkeypatch.delenv("REVAI_LLM_REVIEWER_MODEL", raising=False)
    monkeypatch.delenv("REVAI_LLM_REVIEWER_API_URL", raising=False)
    monkeypatch.delenv("REVAI_LLM_REVIEWER_API_KEY", raising=False)

    cfg_shared = lt.get_reviewer_config()
    assert cfg_shared["model"] == "main-model"
    assert cfg_shared["is_independent"] is False
    assert cfg_shared["api_key"] == "sk-main-secret"

    # Same URL expressed with /chat/completions suffix is NOT independent.
    monkeypatch.setenv("REVAI_LLM_REVIEWER_API_URL", "https://main.example/v1/chat/completions")
    assert lt.reviewer_is_independent() is False

    # Distinct model/URL switches to independent mode.
    monkeypatch.setenv("REVAI_LLM_REVIEWER_MODEL", "judge-model-v2")
    monkeypatch.setenv("REVAI_LLM_REVIEWER_API_URL", "https://rev.example/v1")
    monkeypatch.setenv("REVAI_LLM_REVIEWER_API_KEY", "sk-rev-secret")
    cfg_indep = lt.get_reviewer_config()
    assert cfg_indep["model"] == "judge-model-v2"
    assert cfg_indep["api_url"] == "https://rev.example/v1/chat/completions"
    assert cfg_indep["api_key"] == "sk-rev-secret"
    assert cfg_indep["is_independent"] is True

    # Settings public serializer masks secret material completely.
    from routes import settings as settings_routes

    pub = settings_routes._settings_public({
        "llm_model": "main-model",
        "llm_api_url": "https://main.example/v1",
        "llm_api_key": "sk-main-secret",
        "reviewer_model": "judge-model-v2",
        "reviewer_api_url": "https://rev.example/v1",
        "reviewer_api_key": "sk-rev-secret",
    })
    assert pub["reviewer_api_key"] == ""
    assert pub["reviewer_api_key_set"] is True
    assert pub["llm_api_key"] == ""
    assert pub["llm_api_key_set"] is True
    assert pub["reviewer_is_independent"] is True
