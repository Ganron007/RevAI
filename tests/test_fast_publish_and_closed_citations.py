"""Unit tests for RE-1 fast single-pass publishing, closed citations, RC-04b, and RC-38."""
from __future__ import annotations

import inspect
import json
from pathlib import Path

import pytest

from _layout import add_module_dir, source

add_module_dir("revai/section_publisher.py")
import audit_pipeline as ap  # noqa: E402
import pipeline_single as ps  # noqa: E402
import report_manifest as rm  # noqa: E402
import report_quality as rq  # noqa: E402
import section_publisher as sp  # noqa: E402
import stage_orchestrator as so  # noqa: E402
import v2_lib  # noqa: E402


def test_legacy_publish_v2_gated_by_env(monkeypatch):
    sha = "a" * 64
    monkeypatch.delenv("REVAI_LEGACY_PUBLISH_V2", raising=False)
    names_default = [n for n, _, _ in ps.build_stages(sha, None)]
    assert "publish_v2" not in names_default
    assert "publish_v3" in names_default

    monkeypatch.setenv("REVAI_LEGACY_PUBLISH_V2", "1")
    names_legacy = [n for n, _, _ in ps.build_stages(sha, None)]
    assert "publish_v2" in names_legacy
    assert "publish_v3" in names_legacy


def test_stage_orchestrator_skips_run_publish_by_default(monkeypatch, tmp_path):
    monkeypatch.delenv("REVAI_LEGACY_PUBLISH_V2", raising=False)
    runner = so.StageRunner.__new__(so.StageRunner)
    runner.sha = "b" * 64
    runner.events = []
    out = runner.run_publish()
    assert out["ok"] is True
    assert out["skipped"] is True
    assert out["rc"] == 0
    assert runner.events[-1]["tool"] == "run_publish"
    assert runner.events[-1]["skipped"] is True


def test_section_publisher_fast_defaults():
    sig_tech = inspect.signature(sp.generate_technical_sectionwise)
    assert sig_tech.parameters["parallel"].default is True

    sig_master = inspect.signature(sp.run_section_based_publish)
    assert sig_master.parameters["cross_refs"].default is None

    src_master = inspect.getsource(sp.run_section_based_publish)
    assert "REVAI_MASTER_CROSS_REVIEW" in src_master


def test_v3_only_case_passes_report_quality_and_audit_without_v2(monkeypatch, tmp_path):
    monkeypatch.delenv("REVAI_LEGACY_PUBLISH_V2", raising=False)
    sha = "c" * 64
    case_root = tmp_path / sha
    case_root.mkdir(parents=True)

    # Minimal raw evidence corpus
    dd = case_root / "deep_dive"
    dd.mkdir()
    (dd / "01-tools-raw.json").write_text(json.dumps({"malcat": {"file_summary": {"entropy": 6.1}}}))
    (dd / "00-sql-evidence.json").write_text(json.dumps({}))
    (dd / "05-deep-dive.json").write_text(json.dumps({"verdict": "suspicious", "summary": "stub"}))
    (case_root / "verdict.json").write_text(json.dumps({"verdict": "suspicious"}))
    (case_root / "iocs.json").write_text(json.dumps({"domains": []}))

    # v3 reports only
    master_v3 = "\n".join([
        "# RE Report",
        "RevAI provenance: smoke",
        "## Executive Summary",
        "Suspicious verdict (source: verdict, query_or_table: verdict.json, row_or_rule: $.verdict).",
        "## Sample Identification",
        "SHA256 " + sha + " (source: verdict, query_or_table: verdict.json, row_or_rule: $.verdict).",
        "## Classification",
        "Suspicious (source: verdict, query_or_table: verdict.json, row_or_rule: $.verdict).",
        "## Static Analysis",
        "Entropy 6.1 (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.entropy).",
        "## Indicators of Compromise",
        "No domains observed (source: iocs, query_or_table: iocs.json, row_or_rule: $.domains).",
        "## Author + Sign-off",
        "Signed off (source: verdict, query_or_table: verdict.json, row_or_rule: $.verdict).",
    ]) + ("\n\n" + ("Detail sentence (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.entropy)." * 25))
    tech_v3 = master_v3 + ("\n\n" + ("Technical detail (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.entropy)." * 70))

    (case_root / "REPORT-MASTER-v3.md").write_text(master_v3)
    (case_root / "REPORT-TECHNICAL-v3.md").write_text(tech_v3)
    (case_root / "section-results-v3.json").write_text(json.dumps({
        "master_v3_verdict_lock": {"ok": True, "conflict": False},
    }))
    (case_root / "report-technical-v3.json").write_text(json.dumps({"source": "llm_judge"}))

    q = rq.evaluate_sha_publish_quality(tmp_path, sha, case_root=case_root)
    assert q["checks"]["master_v2"].get("skipped") is True
    assert q["checks"]["technical_v2"].get("skipped") is True
    assert q["checks"]["master_v2"]["ok"] is True
    assert q["checks"]["technical_v2"]["ok"] is True

    aud = ap.audit_publish(case_root, deep_mtime=0.0)
    assert aud["checks"]["legacy_v2_required"] is False
    assert aud["checks"]["REPORT_MASTER_v3"] is True
    assert aud["checks"]["REPORT_TECHNICAL_v3"] is True
    assert aud["checks"]["v3_heads"] is True


def test_closed_citation_contract_rejects_invented_locators():
    manifest = (
        "Allowed rows:\n"
        "- query_or_table: deep_dive/01-tools-raw.json, row_or_rule: `$.malcat.file_summary.entropy`\n"
        "- query_or_table: verdict.json, row_or_rule: $.verdict\n"
    )
    allowed = rm.extract_manifest_locators(manifest)
    assert allowed == {"$.malcat.file_summary.entropy", "$.verdict"}

    good_md = "Entropy 6.1 (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.entropy)."
    assert rm.find_out_of_manifest_locators(good_md, allowed) == []

    bad_md = "Invented (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.fake_field[9])."
    assert rm.find_out_of_manifest_locators(bad_md, allowed) == ["$.malcat.fake_field[9]"]


def test_orchestrator_trace_records_re_share_pct():
    src = source("revai/stage_orchestrator.py")
    assert '"re_seconds": re_seconds' in src
    assert '"publish_seconds": publish_seconds' in src
    assert '"re_share_pct": re_share_pct' in src


def test_rc04b_calibrated_verdict_is_single_authority():
    lock = v2_lib.cross_stage_verdict_lock(
        "suspicious",
        quick_verdict="malicious",
        deep_verdict="malicious",
        calibrated_verdict="suspicious",
    )
    assert lock["ok"] is True
    assert lock["conflict"] is False
    assert lock["calibration_disagreement"]["upstream"] == "malicious"

    bad = v2_lib.cross_stage_verdict_lock(
        "malicious",
        quick_verdict="malicious",
        deep_verdict="malicious",
        calibrated_verdict="suspicious",
    )
    assert bad["ok"] is False
    assert bad["conflict"] is True


def test_rc38_iocs_provenance_fails_closed_on_ungrounded_ioc(tmp_path):
    dd = tmp_path / "deep_dive"
    dd.mkdir()
    (dd / "01-tools-raw.json").write_text(json.dumps({"strings": ["http://real.example/c2"]}))
    (tmp_path / "iocs.json").write_text(json.dumps({
        "domains": ["real.example", "invented-not-in-evidence.invalid"],
    }))
    res = rq.verify_iocs_provenance(tmp_path)
    assert res["ok"] is False
    assert res["checked"] == 2
    assert len(res["ungrounded"]) == 1
    assert res["ungrounded"][0]["value"] == "invented-not-in-evidence.invalid"


def test_v2_still_graded_when_present_or_opted_in(monkeypatch, tmp_path):
    sha = "d" * 64
    case_root = tmp_path / sha
    case_root.mkdir(parents=True)
    (case_root / "REPORT-MASTER-v2.md").write_text("# short\n")
    monkeypatch.delenv("REVAI_LEGACY_PUBLISH_V2", raising=False)
    q_present = rq.evaluate_sha_publish_quality(tmp_path, sha, case_root=case_root)
    assert q_present["checks"]["master_v2"].get("skipped") is not True
    assert q_present["checks"]["master_v2"]["ok"] is False

    case_empty = tmp_path / ("e" * 64)
    case_empty.mkdir(parents=True)
    monkeypatch.setenv("REVAI_LEGACY_PUBLISH_V2", "1")
    q_opt = rq.evaluate_sha_publish_quality(tmp_path, "e" * 64, case_root=case_empty)
    assert q_opt["checks"]["master_v2"].get("skipped") is not True
    assert q_opt["checks"]["master_v2"]["ok"] is False


def test_app_reports_endpoint_handles_v3_only_case(monkeypatch, tmp_path):
    add_module_dir("revai/app.py")
    import app as web_app  # noqa: E402

    sha = "f" * 64
    case_root = tmp_path / sha / "agentic"
    case_root.mkdir(parents=True)
    (case_root / "REPORT-MASTER-v3.md").write_text("# Master v3\n")
    (case_root / "REPORT-TECHNICAL-v3.md").write_text("# Tech v3\n")
    monkeypatch.setattr(web_app, "case_dir", lambda s, mode=None: case_root)
    monkeypatch.setattr(web_app, "LOGS_DIR", tmp_path)
    client = web_app.app.test_client()
    resp = client.get(f"/api/artifacts/{sha}/reports?mode=agentic")
    assert resp.status_code == 200
    data = resp.get_json()
    names = {f["canon_name"] for f in data["files"]}
    assert "REPORT-MASTER-v3.md" in names
    assert "REPORT-TECHNICAL-v3.md" in names


def test_section_publisher_builds_input_manifest_when_v2_skipped(monkeypatch, tmp_path):
    add_module_dir("revai/section_publisher.py")
    import section_publisher as sp  # noqa: E402

    sha = "a" * 64
    mode_dir = tmp_path / sha / "agentic"
    mode_dir.mkdir(parents=True)
    ctx = {"sha256": sha, "run_id": "run123", "mode": "agentic"}

    calls = []

    def _fake_persist(s):
        calls.append(("persist", s))
        (mode_dir / "dynamic-analysis-status.json").write_text(
            json.dumps({"schema_version": 1, "sha256": s, "run_id": "run123", "mode": "agentic"}),
            encoding="utf-8",
        )
        return {}

    monkeypatch.setattr(sp, "persist_dynamic_analysis_status", _fake_persist)
    monkeypatch.setattr(sp, "load_dynamic_pack", lambda s, expected_run_id=None: None)
    monkeypatch.setattr(sp, "stamp_case_artifact", lambda payload, s, rel: {**payload, "_cadre_provenance": {"sha256": s, "artifact": rel}})
    monkeypatch.setattr(
        sp,
        "report_input_manifest",
        lambda s, c, root, arts: {
            "schema": "revai-report-input-manifest/v1",
            "sha256": s,
            "run_id": c["run_id"],
            "mode": c["mode"],
            "artifacts": [],
        },
    )

    m = sp.ensure_v3_input_manifest(sha, ctx, mode_dir)
    assert calls == [("persist", sha)]
    assert m["sha256"] == sha
    assert (mode_dir / "deep_dive" / "02-dynamic-pack.json").is_file()
    assert (mode_dir / "publish" / "report-input-manifest.json").is_file()

    # Subsequent call loads the persisted manifest without rebuilding.
    monkeypatch.setattr(sp, "persist_dynamic_analysis_status", lambda s: (_ for _ in ()).throw(AssertionError("should not rebuild")))
    m2 = sp.ensure_v3_input_manifest(sha, ctx, mode_dir)
    assert m2 == m


def test_optional_report_input_writers_stamp_provenance():
    for rel, marker in [
        ("revai/recovery/ghidra_writeback.py", '"agentic_recovery/recovered-symbols.json"'),
        ("revai/artifact_gen.py", 'f"{STAGE_DIRNAME}/{SUMMARY_NAME}"'),
        ("revai/behavioural_model.py", '"behavioural_model.json"'),
    ]:
        txt = source(rel)
        assert "stamp_case_artifact" in txt, f"{rel} missing stamp_case_artifact"
        assert marker in txt, f"{rel} missing artifact label {marker}"


def test_format_report_source_evidence_accounts_for_marker_overhead():
    src = source("revai/v2_lib.py")
    assert "_marker_overhead = 450" in src
    assert "if elided <= 0:" in src


def test_execution_identity_v3_only_and_meta_refutation(monkeypatch, tmp_path):
    sha = "d" * 64
    run_id = "run-v3-only"
    case_dir = tmp_path / sha / "agentic"
    case_dir.mkdir(parents=True)
    for fn in ("section-results-v3.json", "report-technical-v3.json"):
        (case_dir / fn).write_text(json.dumps({"run_id": run_id}), encoding="utf-8")
    monkeypatch.delenv("REVAI_LEGACY_PUBLISH_V2", raising=False)
    ei = ap.audit_execution_identity(case_dir, run_id, winre_requested=False)
    assert ei["ok"] is True
    assert set(ei["checks"].keys()) == {"section-results-v3.json", "report-technical-v3.json"}

    # Meta-refutation affirms dynamic analysis ran; bare denial still caught.
    dyn = {"winre": {"detonation_ran": True}}
    assert rq._dynamic_absence_claim(
        "Any statement that no dynamic analysis was performed for this run would be wrong.",
        dyn,
    ) is None
    assert rq._dynamic_absence_claim(
        "No dynamic analysis was performed for this run.",
        dyn,
    ) is not None
