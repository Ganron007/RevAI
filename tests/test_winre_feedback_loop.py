"""Unit tests for RE-4 closed static<->dynamic WinRE feedback loop."""
from __future__ import annotations

import hashlib
import json

from _layout import add_module_dir

add_module_dir("revai/winre_runner.py")
import agentic_langgraph as alg  # noqa: E402
import intake_v2  # noqa: E402
import winre_runner as wr  # noqa: E402


def _valid_pe_bytes() -> bytes:
    """Minimal valid PE32 header accepted by strict is_pe_binary()."""
    pe = bytearray(0x200)
    pe[0:2] = b"MZ"
    pe[0x3C:0x40] = (0x80).to_bytes(4, "little")
    pe[0x80:0x84] = b"PE\x00\x00"
    pe[0x84:0x86] = (0x014C).to_bytes(2, "little")  # machine
    # COFF header at 0x84: NumberOfSections=0, SizeOfOptionalHeader=0 keeps
    # the header-only synthetic PE accepted by the strict validator.
    return bytes(pe)


def _make_winre_pack(logs_root, sha: str, run_id: str, dump_bytes: bytes | None = None):
    if dump_bytes is None:
        dump_bytes = _valid_pe_bytes()
    dyn = logs_root / sha / "dynamic"
    mem = dyn / "dynamic" / "memory"
    mem.mkdir(parents=True)
    dump = mem / "unpacked_oep.bin"
    dump.write_bytes(dump_bytes)
    dump_sha = hashlib.sha256(dump_bytes).hexdigest()
    (dyn / "META.json").write_text(json.dumps({"run_id": run_id, "sha256": sha}), encoding="utf-8")
    (dyn / "correlation.json").write_text(json.dumps({
        "schema": "winre-correlation/v1",
        "run_id": run_id,
        "revai_leads": {
            "schema": "winre-revai-leads/v1",
            "run_id": run_id,
            "sha256": sha,
            "unpacked_dumps": [
                {"path": "dynamic/memory/unpacked_oep.bin", "sha256": dump_sha, "va": "0x401200", "source_tool": "x64dbg_oep"},
            ],
            "frida_decoded_strings": ["http://c2.example.invalid/gate"],
            "c2_endpoints": ["198.51.100.7:443"],
            "runtime_apis": ["connect", "CreateFileW"],
            "dropped_files": ["C:\\drop\\cfg.dat"],
            "attributed_writes": ["C:\\drop\\cfg.dat"],
        },
    }), encoding="utf-8")
    return dump_sha


def test_ingest_winre_feedback_stages_dump_and_leads(tmp_path):
    sha = "a" * 64
    logs = tmp_path / "winre_logs"
    case = tmp_path / "case"
    dump_sha = _make_winre_pack(logs, sha, "run-match")

    res = wr.ingest_winre_feedback(sha, logs, expected_run_id="run-match", target_case_dir=case)
    assert res["ok"] is True
    assert len(res["staged_dumps"]) == 1
    assert res["staged_dumps"][0]["sha256"] == dump_sha
    assert (case / "unpack" / "unpacked_oep.bin").is_file()
    leads_doc = json.loads((case / "winre_runtime_leads.json").read_text(encoding="utf-8"))
    assert leads_doc["c2_endpoints"] == ["198.51.100.7:443"]
    assert leads_doc["frida_decoded_strings"] == ["http://c2.example.invalid/gate"]


def test_ingest_winre_feedback_rejects_run_id_mismatch(tmp_path):
    sha = "b" * 64
    logs = tmp_path / "winre_logs"
    case = tmp_path / "case"
    _make_winre_pack(logs, sha, "other-run")

    res = wr.ingest_winre_feedback(sha, logs, expected_run_id="expected-run", target_case_dir=case)
    assert res["ok"] is False
    assert res["error"] == "run_id_mismatch"
    assert not (case / "unpack").exists()
    assert not (case / "winre_runtime_leads.json").exists()


def test_domain_prompt_injects_unpacked_dump_and_runtime_leads():
    findings = {
        "winre_unpacked_dumps": [{"source_tool": "x64dbg_oep", "relative_path": "unpack/unpacked_oep.bin", "va": "0x401200"}],
        "winre_runtime_leads": {
            "c2_endpoints": ["198.51.100.7:443"],
            "frida_decoded_strings": ["http://c2.example.invalid/gate"],
            "runtime_apis": ["connect"],
            "dropped_files": ["C:\\drop\\cfg.dat"],
            "attributed_writes": ["C:\\drop\\cfg.dat"],
        },
    }
    unpack_ctx = alg._unpacked_image_context(findings)
    assert "x64dbg_oep" in unpack_ctx
    assert "unpack/unpacked_oep.bin" in unpack_ctx
    assert "0x401200" in unpack_ctx

    c2_leads = wr.format_runtime_leads_prompt_block(findings["winre_runtime_leads"], domain="c2_network")
    assert "198.51.100.7:443" in c2_leads
    assert "http://c2.example.invalid/gate" in c2_leads
    assert wr.format_runtime_leads_prompt_block(findings["winre_runtime_leads"], domain="surface") == ""


def test_intake_index_unpacked_dump_handles_missing_binary(tmp_path):
    res = intake_v2.index_unpacked_dump_with_ghidra("c" * 64, tmp_path / "nope.bin")
    assert res["ok"] is False
    assert res["reason"] == "dump_missing"


def test_ingest_winre_feedback_reads_embedded_findings_correlation(tmp_path):
    """Regression: live WinRE packs embed correlation.revai_leads inside findings.json."""
    sha = "d" * 64
    logs = tmp_path / "winre_logs"
    case = tmp_path / "case"
    dyn = logs / sha / "dynamic"
    dyn.mkdir(parents=True)
    (dyn / "META.json").write_text(json.dumps({"run_id": "live-run-1", "sha256": sha}), encoding="utf-8")
    (dyn / "findings.json").write_text(json.dumps({
        "run_id": "live-run-1",
        "correlation": {
            "schema": "winre-correlation/v1",
            "run_id": "live-run-1",
            "revai_leads": {
                "schema": "winre-revai-leads/v1",
                "run_id": "live-run-1",
                "sha256": sha,
                "unpacked_dumps": [],
                "frida_decoded_strings": ["C:\\Windows\\system32\\lcss.exe"],
                "c2_endpoints": ["198.51.100.9:443"],
                "runtime_apis": ["CreateFileW"],
                "dropped_files": [],
                "attributed_writes": [],
            },
        },
    }), encoding="utf-8")
    res = wr.ingest_winre_feedback(sha, logs, expected_run_id="live-run-1", target_case_dir=case)
    assert res["ok"] is True
    assert res["leads"]["frida_decoded_strings"] == ["C:\\Windows\\system32\\lcss.exe"]
    assert res["leads"]["c2_endpoints"] == ["198.51.100.9:443"]


def test_stage_orchestrator_uses_winre_runner_settings_and_logs_feedback():
    """Regression: run_winre_dynamic must import settings (not load_config) and log feedback."""
    from _layout import source
    src = source("revai/stage_orchestrator.py")
    assert "load_config as _winre_cfg" not in src
    assert "settings as _winre_settings" in src
    assert '"feedback_ingestion": out.get("feedback_ingestion")' in src


def test_stage_orchestrator_ingests_correlated_pack_even_when_winre_rc_nonzero():
    """Regression: WinRE rc=1 from claim-review tail must not block RE-4 lead ingestion."""
    from _layout import source
    src = source("revai/stage_orchestrator.py")
    assert "out.get(\"pack_present\")" in src
    # Ensure the gate no longer requires out.get("ok") before ingesting a correlated pack.
    idx = src.index("# RE-4: ingest run-ID-correlated")
    block = src[idx:idx + 600]
    assert 'out.get("ok")' not in block
    assert 'pack_correlation' in block
