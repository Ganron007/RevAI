"""v2.0.0 core pipeline hardening regression suite (R-P0-1..6, R-P1-1..10).

All tests resolve repo/VM paths through tests/_layout.py so they run in both
layouts. No live VM / sample detonation is required.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
import time
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
from _layout import add_module_dir, code_files, resolve, source  # noqa: E402

for _rel in (
    "revai/core/process_util.py",
    "revai/core/llm_transport.py",
    "revai/core/tool_manifest.py",
    "revai/core/evidence_pack.py",
    "revai/intake_v2.py",
    "revai/winre_runner.py",
    "revai/deep_dive_agentic.py",
    "revai/agentic_langgraph.py",
    "revai/agentic_recover_v4.py",
    "revai/entailment.py",
    "revai/yara_gen_v2.py",
    "revai/quick_scan_v2.py",
    "revai/decoder_verify.py",
    "revai/section_publisher.py",
    "revai/pipeline_single.py",
    "revai/stage_orchestrator.py",
    "revai/quality/gates.py",
    "revai/quality/ioc_verify.py",
):
    add_module_dir(_rel)


def _valid_pe_bytes() -> bytes:
    pe = bytearray(0x200)
    pe[0:2] = b"MZ"
    pe[0x3C:0x40] = (0x80).to_bytes(4, "little")
    pe[0x80:0x84] = b"PE\x00\x00"
    return bytes(pe)


def _pid_alive(pid: int) -> bool:
    if os.name == "nt":
        import subprocess
        p = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/NH"],
            capture_output=True, text=True, timeout=10,
        )
        return str(pid) in (p.stdout or "")
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


# --------------------------------------------------------------- R-P0-1
def test_process_group_timeout_kills_grandchild(tmp_path):
    from core.process_util import run_process_group
    pid_file = tmp_path / "grandchild.pid"
    code = (
        "import subprocess, sys, time\n"
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'])\n"
        f"open({str(pid_file)!r}, 'w').write(str(p.pid))\n"
        "time.sleep(120)\n"
    )
    with pytest.raises(Exception):
        run_process_group([sys.executable, "-c", code], timeout=1.0,
                          capture_output=True, text=True)
    pid = int(pid_file.read_text())
    deadline = time.time() + 3.0
    while time.time() < deadline and _pid_alive(pid):
        time.sleep(0.05)
    assert not _pid_alive(pid), f"grandchild {pid} survived process-group timeout"


def test_source_tripwire_no_bare_subprocess_run_and_process_groups():
    from _layout import ROOT
    for path in code_files():
        txt = path.read_text(encoding="utf-8", errors="replace")
        if path.name == "process_util.py":
            continue
        assert "subprocess.run(" not in txt, f"bare subprocess.run in {path}"
    assert "start_new_session" in source("revai/core/process_util.py")
    assert "start_new_session" in source("revai/routes/_ctx.py")
    assert "start_new_session" in source("revai/core/llm_transport.py")


# --------------------------------------------------------------- R-P0-2
def test_mcp_client_timeout_kills_server_and_raises(tmp_path):
    from core.llm_transport import McpJsonClient
    pid_file = tmp_path / "mcp.pid"
    server = tmp_path / "fake_mcp.py"
    server.write_text(
        "import subprocess, sys, time\n"
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'])\n"
        f"open({str(pid_file)!r}, 'w').write(str(p.pid))\n"
        "time.sleep(120)\n",
        encoding="utf-8",
    )
    t0 = time.monotonic()
    with pytest.raises(TimeoutError):
        McpJsonClient(str(server), name="fake", timeout=0.3)
    assert time.monotonic() - t0 < 8.0
    pid = int(pid_file.read_text())
    deadline = time.time() + 3.0
    while time.time() < deadline and _pid_alive(pid):
        time.sleep(0.05)
    assert not _pid_alive(pid), f"MCP fake server child {pid} survived"


def test_malcat_license_status_on_personal_use_error(monkeypatch):
    import core.llm_transport as lt
    import core.tool_manifest as tm

    def _raise(*_a, **_kw):
        raise RuntimeError("PERSONAL use only - license required")

    monkeypatch.setattr(lt, "McpJsonClient", _raise)
    out = tm._malcat_analyze_once("/no/such/sample.bin")
    assert out.get("license_limited") is True
    assert out.get("license_status") == "personal_use_only"


# --------------------------------------------------------------- R-P0-3
def test_decoder_ast_rejects_secret_open_and_dunder_escape():
    import decoder_verify as dv
    secret = "open('/opt/revai/config/llm.env').read()\n"
    safe, issues = dv.validate_decoder_source(secret)
    assert safe is False
    assert any("forbidden_call: open" in i for i in issues)
    escape = "x = ().__class__.__bases__[0].__subclasses__()\n"
    safe2, issues2 = dv.validate_decoder_source(escape)
    assert safe2 is False
    assert any("dunder" in i for i in issues2)
    getattr_src = "x = getattr(1, 'real')\n"
    assert dv.validate_decoder_source(getattr_src)[0] is False
    # legitimate generated XOR/RC4 decoders still validate
    assert dv.validate_decoder_source(dv.build_xor_decoder_script("41"))[0] is True
    assert dv.validate_decoder_source(dv.build_rc4_decoder_script("4142"))[0] is True


def test_decoder_malformed_hypothesis_does_not_crash(tmp_path):
    import decoder_verify as dv
    case = tmp_path / "case"
    (case / "decoder_verify").mkdir(parents=True)
    (case / "decoder_verify" / "hypothesis.json").write_text(
        "{not-json", encoding="utf-8")
    res = dv.run_for_case("a" * 64, case_dir=case)
    assert res["ok"] is False
    assert res["result"]["skipped"] is True
    assert "invalid_hypothesis" in res["result"]["error"]
    assert (case / "verified_decodings.json").is_file()


def test_deterministic_spine_catches_stage_exception():
    import stage_orchestrator as so

    class _Runner:
        sha = "a" * 64

        def __init__(self):
            self.events = []

        def run_intake(self):
            pass

        def run_quick_scan(self):
            pass

        def run_winre_dynamic(self):
            pass

        def run_deep_dive_agentic(self):
            raise RuntimeError("boom")

        def read_verdicts(self):
            pass

        def run_function_recovery(self):
            pass

        def run_artifact_gen(self):
            pass

        def run_behavioural_model(self):
            pass

        def run_decoder_verify(self):
            pass

        def run_yara_gen(self):
            pass

        def run_section_publish(self):
            pass

        def run_audit(self):
            pass

        def check_quality(self):
            pass

        def run_depth(self):
            pass

    r = _Runner()
    final = so._run_deterministic_spine(
        r, "run_deep_dive_agentic", r.events)
    assert final["status"] == "ok"
    failures = [e for e in r.events if e.get("tool") == "run_deep_dive_agentic"]
    assert failures and failures[0]["ok"] is False
    assert "unhandled stage exception" in failures[0]["failure_reason"]


# --------------------------------------------------------------- R-P0-4
def _make_case(tmp_path, reports, artifacts=None, sha="a" * 64):
    case = tmp_path / "logs" / sha / "scripted"
    (case / "deep_dive").mkdir(parents=True)
    for name, md in reports.items():
        (case / name).write_text(md, encoding="utf-8")
    for rel, txt in (artifacts or {}).items():
        p = case / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(txt, encoding="utf-8")
    for rel, fallback in (
        ("verdict.json", {"verdict": "unknown"}),
        ("quick_scan/00-tools-raw.json", {"fixture": True}),
    ):
        p = case / rel
        if not p.is_file():
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps(fallback), encoding="utf-8")
    run_id = "1" * 32
    for p in case.rglob("*.json"):
        if p.name in {"execution-context.json", "report-input-manifest.json",
                      "report-output-manifest.json"}:
            continue
        try:
            payload = json.loads(p.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict):
            payload["_cadre_provenance"] = {
                "schema": "revai-artifact-provenance/v1", "sha256": sha,
                "run_id": run_id, "mode": "scripted",
                "artifact": p.relative_to(case).as_posix(),
            }
            p.write_text(json.dumps(payload), encoding="utf-8")
    context = {
        "schema": "revai-execution-context/v1", "sha256": sha,
        "run_id": run_id, "mode": "scripted", "engine": "test",
        "started_at": "2026-10-18T00:00:00+00:00",
    }
    (case / "execution-context.json").write_text(json.dumps(context), encoding="utf-8")
    import v2_lib
    manifest = v2_lib.report_input_manifest(
        sha, context, case, list(v2_lib.REPORT_INPUT_ARTIFACTS))
    publish = case / "publish"
    publish.mkdir(exist_ok=True)
    (publish / "report-input-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    mdg = v2_lib.report_input_manifest_digest(manifest)
    comment = v2_lib.report_execution_comment(sha, context, mdg) + "\n\n"
    for report in case.glob("REPORT-*.md"):
        report.write_text(comment + report.read_text(encoding="utf-8"), encoding="utf-8")
    v2_lib.record_report_outputs(case, sha, context, mdg)
    return case


def _claims_report(n: int) -> str:
    lines = []
    for i in range(n):
        lines.append(
            f"The sample imports CreateRemoteThread variant{i} "
            f"(source: ghidra_query, query_or_table: imports, "
            f"row_or_rule: CreateRemoteThread)."
        )
    return "\n".join(lines)


def test_entailment_deadline_stops_and_marks_remaining_not_reviewed(tmp_path, monkeypatch):
    import entailment as E
    case = _make_case(tmp_path, {"REPORT-MASTER-v2.md": _claims_report(20)},
                      {"deep_dive/00-sql-evidence.json":
                       json.dumps({"ghidra": {"imports": "CreateRemoteThread"}})})
    clock = {"t": 0.0}
    monkeypatch.setattr(E.time, "monotonic", lambda: clock["t"])
    monkeypatch.setenv("REVAI_ENTAILMENT_DEADLINE_S", "1")
    calls = []

    def reviewer(batch, **_kwargs):
        calls.append(len(batch))
        clock["t"] += 5.0
        return {"reviews": [
            {"id": it["id"], "verdict": "supported",
             "evidence_ids": [r["evidence_id"] for r in it.get("evidence", [])]}
            for it in batch
        ]}

    res = E.check_report_entailment(
        "a" * 64, case_root=case, semantic_reviewer=reviewer, use_cache=False)
    assert calls == [12]
    assert res["ok"] is False
    assert res["by_status"].get("not-reviewed", 0) >= 8
    assert "deadline" in str(res.get("review_error"))


def test_entailment_cache_reuses_terminal_review_error(tmp_path, monkeypatch):
    import entailment as E
    case = _make_case(tmp_path, {
        "REPORT-MASTER-v2.md":
            "The sample imports CreateRemoteThread "
            "(source: ghidra_query, query_or_table: imports, "
            "row_or_rule: CreateRemoteThread).",
    }, {"deep_dive/00-sql-evidence.json":
        '{"ghidra": {"imports": "CreateRemoteThread"}}'})
    calls = []

    def unavailable(_batch, **_kwargs):
        calls.append(1)
        raise TimeoutError("provider down")

    monkeypatch.setattr(E, "_semantic_review_batch", unavailable)
    first = E.check_report_entailment("a" * 64, case_root=case)
    second = E.check_report_entailment("a" * 64, case_root=case)
    assert first["status"] == "verification-error"
    assert second["status"] == "verification-error"
    assert len(calls) == 1, "terminal review_error result was recomputed"


def test_entailment_in_progress_cache_resumes_and_cached_only_never_reviews(tmp_path, monkeypatch):
    import entailment as E
    case = _make_case(tmp_path, {"REPORT-MASTER-v2.md": _claims_report(20)},
                      {"deep_dive/00-sql-evidence.json":
                       json.dumps({"ghidra": {"imports": "CreateRemoteThread"}})})
    calls = []

    class _Stop(BaseException):
        pass

    def first_reviewer(batch, **_kwargs):
        calls.append([it["id"] for it in batch])
        if len(calls) >= 2:
            raise _Stop()
        return {"reviews": [
            {"id": it["id"], "verdict": "supported",
             "evidence_ids": [r["evidence_id"] for r in it.get("evidence", [])]}
            for it in batch
        ]}

    monkeypatch.setattr(E, "_semantic_review_batch", first_reviewer)
    with pytest.raises(_Stop):
        E.check_report_entailment("a" * 64, case_root=case)
    cache = json.loads((case / "publish" / "claim-entailment.json").read_text())
    assert cache["status"] == "in_progress"
    first_ids = set(calls[0])

    resumed = []

    def second_reviewer(batch, **_kwargs):
        resumed.append([it["id"] for it in batch])
        return {"reviews": [
            {"id": it["id"], "verdict": "supported",
             "evidence_ids": [r["evidence_id"] for r in it.get("evidence", [])]}
            for it in batch
        ]}

    monkeypatch.setattr(E, "_semantic_review_batch", second_reviewer)
    res = E.check_report_entailment("a" * 64, case_root=case)
    assert res["ok"] is True
    assert resumed and not (set(resumed[0]) & first_ids), "completed batch was re-reviewed"

    # Cached-only read returns the terminal cache without calling the reviewer.
    monkeypatch.setattr(E, "_semantic_review_batch",
                        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("LLM called")))
    cached = E.check_report_entailment("a" * 64, case_root=case, cached_only=True)
    assert cached["status"] in {"complete", "verification-error", "failed", "no-cited-claims"}
    assert cached.get("ok") is True


def test_cached_only_quality_read_without_cache_does_not_call_llm(tmp_path, monkeypatch):
    import entailment as E
    case = _make_case(tmp_path, {"REPORT-MASTER-v2.md": _claims_report(1)},
                      {"deep_dive/00-sql-evidence.json":
                       '{"ghidra": {"imports": "CreateRemoteThread"}}'})
    monkeypatch.setattr(E, "_semantic_review_batch",
                        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("LLM called")))
    res = E.check_report_entailment("a" * 64, case_root=case, cached_only=True)
    assert res["status"] == "not-cached"
    assert res["ok"] is True and res["applicable"] is False


def test_cache_file_guard_serializes(tmp_path):
    import entailment as E
    p = tmp_path / "claim-entailment.json"
    order = []
    entered = threading.Event()

    def worker(tag):
        with E._cache_file_guard(p):
            order.append((tag, "in"))
            if tag == "a":
                entered.set()
                time.sleep(0.15)
            order.append((tag, "out"))

    t1 = threading.Thread(target=worker, args=("a",))
    t1.start()
    entered.wait(timeout=2)
    t2 = threading.Thread(target=worker, args=("b",))
    t2.start()
    t1.join(timeout=5)
    t2.join(timeout=5)
    assert order[0] == ("a", "in") and order[1] == ("a", "out")
    assert not Path(str(p) + ".lock").exists()


# --------------------------------------------------------------- R-P0-5/P1-7
def _winre_pack(tmp_path, sha, *, run_id="r1", job_run_id=None, leads=None,
                dump_files=None):
    logs = tmp_path / "winre_logs"
    dyn = logs / sha / "dynamic"
    dyn.mkdir(parents=True)
    (dyn / "META.json").write_text(json.dumps({"run_id": run_id, "sha256": sha}),
                                   encoding="utf-8")
    if job_run_id is not None:
        (dyn / "META.job.json").write_text(
            json.dumps({"run_id": job_run_id, "sha256": sha}), encoding="utf-8")
    for rel, data in (dump_files or {}).items():
        p = dyn / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    if leads is None:
        leads = {"run_id": run_id, "sha256": sha, "unpacked_dumps": []}
    (dyn / "correlation.json").write_text(json.dumps({
        "run_id": run_id, "revai_leads": leads}), encoding="utf-8")
    return logs, dyn


def test_winre_rejects_os_dll_input_sha_and_path_traversal(tmp_path):
    import winre_runner as wr
    sha = "a" * 64
    pe = _valid_pe_bytes()
    logs, dyn = _winre_pack(
        tmp_path, sha,
        dump_files={
            "dynamic/memory/ntdll.dll": pe,
            "dynamic/memory/same.bin": pe,
            "outside.bin": pe,
        },
        leads={
            "run_id": "r1", "sha256": sha,
            "unpacked_dumps": [
                {"path": "dynamic/memory/ntdll.dll", "sha256": hashlib.sha256(pe).hexdigest()},
                {"path": "../outside.bin", "sha256": hashlib.sha256(pe).hexdigest()},
            ],
        },
    )
    res = wr.ingest_winre_feedback(sha, logs, expected_run_id="r1",
                                   target_case_dir=tmp_path / "case")
    assert res["staged_dumps"] == []
    reasons = {d["reason"] for d in res["skipped_dumps"]}
    assert "os_dll_or_harness" in reasons
    # sha equal to input sample rejected
    sample_sha = hashlib.sha256(pe).hexdigest()
    logs2, _ = _winre_pack(
        tmp_path / "t2", sample_sha,
        dump_files={"dynamic/memory/copy.bin": pe},
        leads={"run_id": "r1", "sha256": sample_sha,
               "unpacked_dumps": [{"path": "dynamic/memory/copy.bin"}]},
    )
    res2 = wr.ingest_winre_feedback(sample_sha, logs2, expected_run_id="r1",
                                    target_case_dir=tmp_path / "case2")
    assert res2["staged_dumps"] == []
    assert any(d["reason"] == "input_sample_sha" for d in res2["skipped_dumps"])


def test_winre_shc_staged_as_shellcode_never_pe_or_prompt(tmp_path):
    import winre_runner as wr
    import deep_dive_agentic as dda
    sha = "b" * 64
    shc = b"\x90" * 64
    logs, _ = _winre_pack(
        tmp_path, sha,
        dump_files={"dynamic/memory/proc/1000.shc": shc},
        leads={"run_id": "r1", "sha256": sha,
               "unpacked_dumps": [{"path": "dynamic/memory/proc/1000.shc",
                                   "is_shellcode": 1}]},
    )
    res = wr.ingest_winre_feedback(sha, logs, expected_run_id="r1",
                                   target_case_dir=tmp_path / "case")
    assert res["staged_dumps"] == []
    assert len(res["shellcode_blobs"]) == 1
    blob = res["shellcode_blobs"][0]
    assert blob["is_shellcode"] is True and blob["dump_kind"] == "shellcode"
    assert blob["relative_path"].startswith("shellcode/")
    assert not (tmp_path / "case" / "unpack" / "1000.shc").exists()
    block = wr.format_runtime_leads_prompt_block(res["leads"])
    assert "Shellcode blobs" in block
    assert "Unpacked PE dumps" not in block
    assert dda._extract_winre_pe_dumps({
        "present": True, "path": str(tmp_path / "case"),
        "unpacked_pe_dumps": res["shellcode_blobs"],
    }) == []
    assert wr.index_winre_pe_dumps(sha, res) == []


def test_winre_caps_count_size_collision_and_job_run_id(tmp_path, monkeypatch):
    import winre_runner as wr
    sha = "c" * 64
    pe = _valid_pe_bytes()
    logs, _ = _winre_pack(
        tmp_path, sha,
        dump_files={
            "dynamic/memory/p1/unpacked_oep.bin": pe,
            "dynamic/memory/p2/unpacked_oep.bin": pe,
        },
        leads={"run_id": "r1", "sha256": sha,
               "unpacked_dumps": [
                   {"path": "dynamic/memory/p1/unpacked_oep.bin"},
               ]},
    )
    res = wr.ingest_winre_feedback(sha, logs, expected_run_id="r1",
                                   target_case_dir=tmp_path / "case1")
    assert len(res["staged_dumps"]) == 1
    monkeypatch.setenv("REVAI_WINRE_MAX_PE_DUMPS", "1")
    # Two DIFFERENT PE files sharing a basename both stage via hash suffix.
    pe2 = bytearray(pe)
    pe2[0x100] = 0x11
    pe2 = bytes(pe2)
    logs2, _ = _winre_pack(
        tmp_path / "c2", sha,
        dump_files={
            "dynamic/memory/p1/unpacked_oep.bin": pe,
            "dynamic/memory/p2/unpacked_oep.bin": pe2,
        },
        leads={"run_id": "r1", "sha256": sha,
               "unpacked_dumps": [
                   {"path": "dynamic/memory/p1/unpacked_oep.bin"},
                   {"path": "dynamic/memory/p2/unpacked_oep.bin"},
               ]},
    )
    monkeypatch.setenv("REVAI_WINRE_MAX_PE_DUMPS", "8")
    res2 = wr.ingest_winre_feedback(sha, logs2, expected_run_id="r1",
                                    target_case_dir=tmp_path / "case2")
    names = [d["relative_path"] for d in res2["staged_dumps"]]
    assert len(names) == 2 and len(set(names)) == 2
    # Size cap skips oversized blobs.
    monkeypatch.setenv("REVAI_WINRE_MAX_DUMP_MB", "0.0001")
    res3 = wr.ingest_winre_feedback(sha, logs2, expected_run_id="r1",
                                    target_case_dir=tmp_path / "case3")
    assert res3["staged_dumps"] == []
    assert any(d["reason"] == "dump_too_large" for d in res3["skipped_dumps"])
    monkeypatch.delenv("REVAI_WINRE_MAX_DUMP_MB", raising=False)
    # Count cap skips the second PE.
    monkeypatch.setenv("REVAI_WINRE_MAX_PE_DUMPS", "1")
    res4 = wr.ingest_winre_feedback(sha, logs2, expected_run_id="r1",
                                    target_case_dir=tmp_path / "case4")
    assert len(res4["staged_dumps"]) == 1
    assert any(d["reason"] == "max_pe_dumps_reached" for d in res4["skipped_dumps"])
    monkeypatch.delenv("REVAI_WINRE_MAX_PE_DUMPS", raising=False)
    # META.json says r1 but META.job.json says other -> rejected.
    logs3, _ = _winre_pack(tmp_path / "c3", sha, run_id="r1", job_run_id="other",
                           leads={"run_id": "r1", "sha256": sha,
                                  "unpacked_dumps": []})
    res5 = wr.ingest_winre_feedback(sha, logs3, expected_run_id="r1",
                                    target_case_dir=tmp_path / "case5")
    assert res5["ok"] is False and res5["error"] == "run_id_mismatch"


def test_winre_index_budget_and_leads_identity(tmp_path, monkeypatch):
    import intake_v2
    import winre_runner as wr
    pe = tmp_path / "payload.bin"
    pe.write_bytes(_valid_pe_bytes())
    calls = []
    monkeypatch.setattr(intake_v2, "index_unpacked_dump_with_ghidra",
                        lambda *a, **k: calls.append(1) or {"ok": True})
    res = wr.index_winre_pe_dumps(
        "a" * 64,
        {"staged_dumps": [{"path": str(pe), "relative_path": "unpack/payload.bin"}]},
        budget_s=0,
    )
    assert calls == []
    assert res and res[0]["skipped"] is True
    sha = "d" * 64
    logs, _ = _winre_pack(tmp_path, sha,
                          leads={"run_id": "r1", "sha256": "e" * 64,
                                 "unpacked_dumps": []})
    bad = wr.ingest_winre_feedback(sha, logs, expected_run_id="r1",
                                   target_case_dir=tmp_path / "case")
    assert bad["ok"] is False and bad["error"] == "leads_sha_mismatch"


def test_is_pe_binary_rejects_truncated_oversized_malformed(tmp_path, monkeypatch):
    import intake_v2
    assert intake_v2.is_pe_binary(tmp_path / "missing.bin") is False
    truncated = tmp_path / "trunc.bin"
    truncated.write_bytes(b"MZ" + b"\x00" * 20)
    assert intake_v2.is_pe_binary(truncated) is False
    bad_elf = tmp_path / "bad_opt.bin"
    b = bytearray(_valid_pe_bytes())
    b[0x80:0x84] = b"NE\x00\x00"
    bad_elf.write_bytes(bytes(b))
    assert intake_v2.is_pe_binary(bad_elf) is False
    bad_sec = tmp_path / "bad_sec.bin"
    b2 = bytearray(_valid_pe_bytes())
    b2[0x86:0x88] = (1).to_bytes(2, "little")  # num sections=1
    b2[0x94:0x96] = (2).to_bytes(2, "little")   # opt size=2
    b2[0x96:0x98] = (0x10B).to_bytes(2, "little")  # PE32 magic
    bad_sec.write_bytes(bytes(b2))  # section table beyond file
    assert intake_v2.is_pe_binary(bad_sec) is False
    monkeypatch.setenv("REVAI_WINRE_MAX_DUMP_MB", "0.0001")
    big = tmp_path / "big.bin"
    big.write_bytes(_valid_pe_bytes())
    assert intake_v2.is_pe_binary(big) is False
    monkeypatch.delenv("REVAI_WINRE_MAX_DUMP_MB", raising=False)


def test_staged_pe_dump_feeds_payload_feedback_bounded(tmp_path, monkeypatch):
    import deep_dive_agentic as dda
    pe = tmp_path / "unpacked.bin"
    pe.write_bytes(_valid_pe_bytes())
    calls = []

    def fake_second(path, **_kw):
        calls.append(path)
        return {"ok": True, "tool_ok": True, "tools": {"malcat": {}}}

    monkeypatch.setattr(dda, "run_post_upx_second_pass", fake_second)
    monkeypatch.setattr(dda, "_decompile_payload", lambda *a, **k: None)
    monkeypatch.setattr(dda, "_run_payload_sql_pass", lambda *a, **k: None)
    findings = {"winre_unpacked_dumps": [{
        "path": str(pe), "relative_path": "unpack/unpacked.bin",
        "is_shellcode": False, "dump_kind": "pe",
    }]}
    history, tools_raw = [], {}
    dda._run_payload_feedback_pass(
        upx_r={}, findings=findings, tools_raw=tools_raw, history=history,
        sha="a" * 64, winre_pack=None)
    assert calls == [str(pe)]
    assert findings["payload_feedback"]["engine"] == "winre_staged_pe"


# --------------------------------------------------------------- R-P0-6
def test_frida_trace_requires_env_gate_and_js_escapes(monkeypatch):
    import core.tool_manifest as tm
    sample = tm.__file__  # any existing file
    monkeypatch.delenv("REVAI_ALLOW_LOCAL_EXECUTION", raising=False)
    called = []
    monkeypatch.setattr(tm, "run_process_group", lambda *a, **k: called.append(1))
    out = tm.frida_trace_runtime(sample)
    assert out["frida_ok"] is False
    assert out["skipped"] == "not_applicable:local_execution_disabled"
    assert called == []

    monkeypatch.setenv("REVAI_ALLOW_LOCAL_EXECUTION", "1")
    captured = {}

    def fake_run(cmd, **kw):
        captured["cmd"] = cmd
        captured["input"] = kw.get("input")
        return type("R", (), {"stdout": "ok\n", "stderr": "", "returncode": 0})()

    monkeypatch.setattr(tm, "run_process_group", fake_run)
    tm.frida_trace_runtime(sample, function_names=['bad"quote\\name'])
    assert "-f" in captured["cmd"]
    assert 'bad\\"quote\\\\name' in captured["input"]


# --------------------------------------------------------------- R-P1-1
def test_spine_parity_order_and_console_stages():
    import stage_orchestrator as so
    import pipeline_single as ps
    order = so._planner_stage_order(
        need_intake=False, winre=False, function_recovery=True,
        artifact_gen=True, behavioural_model=True, depth=False,
        decoder_verify=True)
    parts = order.split(" → ")
    assert "run_publish" not in parts
    assert parts.index("run_decoder_verify") < parts.index("run_function_recovery")
    ctx_src = source("revai/routes/_ctx.py")
    assert '("decoder_verify"' in ctx_src
    assert ctx_src.index('("decoder_verify"') > ctx_src.index('("deep_dive"')
    assert ctx_src.index('("decoder_verify"') < ctx_src.index('("function_recovery"')
    import os
    os.environ["REVAI_ENABLE_DECODER_VERIFY"] = "1"
    try:
        stages = [s[0] for s in ps.build_stages("a" * 64, None)]
    finally:
        os.environ.pop("REVAI_ENABLE_DECODER_VERIFY", None)
    assert "decoder_verify" in stages
    assert stages.index("decoder_verify") > stages.index("deep_dive")
    assert "verdict_reconcile" in source("revai/pipeline_single.py")
    assert "reconcile_deep_verdict" in source("revai/pipeline_single.py")


def test_scripted_winre_main_ingests_feedback(tmp_path, monkeypatch):
    import winre_runner as wr
    calls = {}
    monkeypatch.setenv("REVAI_RUN_MODE", "scripted")
    monkeypatch.setattr(wr, "settings", lambda: {"logs_root": tmp_path, "mode": "agentic"})
    monkeypatch.setattr(wr, "run_dynamic", lambda *a, **k: {
        "ok": True, "pack_present": True, "run_id": "r1", "pack_correlation": {"ok": True}})
    monkeypatch.setattr(wr, "ingest_winre_feedback",
                        lambda *a, **k: calls.setdefault("ingest", (a, k)) or {
                            "ok": True, "staged_dumps": [], "leads_path": ""})
    monkeypatch.setattr(sys, "argv", ["winre_runner.py", "a" * 64])
    try:
        wr.main()
    except SystemExit:
        pass
    assert "ingest" in calls


# --------------------------------------------------------------- R-P1-2
def test_deep_checklist_reuses_quick_scan_triage_cache(tmp_path, monkeypatch):
    import v2_lib
    import deep_dive_agentic as dda
    sha = "a" * 64
    monkeypatch.setattr(v2_lib, "LOGS_DIR", tmp_path)
    monkeypatch.setenv("REVAI_RUN_MODE", "scripted")
    (tmp_path / sha / "scripted" / "deep_dive").mkdir(parents=True)
    monkeypatch.setattr(dda, "stamp_case_artifact", lambda doc, *_a, **_k: doc)
    qs_dir = tmp_path / sha / "quick_scan"
    qs_dir.mkdir(parents=True)
    (qs_dir / "00-tools-raw.json").write_text(json.dumps({
        "malcat": {"file_summary": {"type": "PE32"}},
        "capa": {"rule_count": 1, "top_rules": [{"name": "x"}]},
        "floss": {"floss_ok": True, "string_count": 3, "strings": []},
        "yara": {"matches": [], "rule_count": 0},
        "pe_imports": {"import_count": 1, "signals": []},
    }), encoding="utf-8")
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ")
    called = []

    class _Reg:
        def call(self, tool, args, session):
            called.append(tool)
            return {"ok": True, "stub": True}

    session = {"sample_path": str(sample), "file_type": {"format": "pe"}}
    dda._run_standard_checklist(_Reg(), session, sha)
    for skipped in ("malcat_analyze", "capa_analyze", "floss_extract",
                    "yara_scan", "pe_import_signals"):
        assert skipped not in called, f"{skipped} re-ran despite quick cache"


def test_unpack_artifact_capa_cached_until_mtime_changes(tmp_path, monkeypatch):
    import core.evidence_pack as ep
    sample = tmp_path / "dump.bin"
    sample.write_bytes(_valid_pe_bytes())
    calls = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        return type("R", (), {"returncode": 0, "stdout": json.dumps({"rules": {"a": {}}}), "stderr": ""})()

    monkeypatch.setattr(ep, "run_process_group", fake_run)
    monkeypatch.setattr(ep.shutil, "which", lambda _n: "capa")
    first = ep.analyze_unpack_artifact(sample)
    second = ep.analyze_unpack_artifact(sample)
    assert first["capa"]["ok"] is True and second["capa"]["ok"] is True
    assert len(calls) == 1
    time.sleep(0.01)
    sample.write_bytes(_valid_pe_bytes() + b"\x00")
    os.utime(sample, None)
    ep.analyze_unpack_artifact(sample)
    assert len(calls) == 2, "mtime change did not invalidate the cache"


# --------------------------------------------------------------- R-P1-3
def test_deobfuscation_dir_candidates_and_env_override(tmp_path, monkeypatch):
    import deep_dive_agentic as dda
    cands = dda._deobfuscation_dir_candidates()
    assert any(str(c).replace("\\", "/").endswith("/opt/revai/deobfuscation") for c in cands)
    fake = tmp_path / "deob"
    fake.mkdir()
    (fake / "invoke_z3_or_angr.py").write_text("VALUE = 42\n", encoding="utf-8")
    monkeypatch.setenv("REVAI_DEOBFUSCATION_DIR", str(fake))
    mod, err = dda._load_deobfuscation_module()
    assert err is None and mod.VALUE == 42


# --------------------------------------------------------------- R-P1-4
def test_optional_tools_contract():
    import core.tool_manifest as tm
    required_pe = set(tm.required_deep_tools_for("pe"))
    for optional in ("malcat", "upx", "xor", "frida_probe"):
        assert optional not in required_pe
    ok, why = tm.tool_result_ok({"skipped": True, "reason": "not_applicable:missing"}, "upx")
    assert ok is True and why.startswith("skipped:")
    qs_src = source("revai/quick_scan_v2.py")
    assert 'triage_required = ["yara"]' in qs_src
    assert '--skip-malcat not allowed' not in qs_src


# --------------------------------------------------------------- R-P1-5
def test_yara_degraded_rule_never_universal_and_confidence_rules():
    import yara_gen_v2 as yg
    stub = yg.build_yara_rule("fam", "a" * 64, [], imphash=None)
    assert "uint16(0) == 0x5A4D and uint32(0) == 0x464C457F" in stub
    assert "or uint32(0) == 0x464C457F" not in stub
    assert 'confidence = "low"' in stub
    assert 'quality = "stub"' in stub
    # One distinctive string without imphash is not a medium-confidence rule.
    one = yg.build_yara_rule("fam", "a" * 64,
                             ["unique_beacon_string_123456"], imphash=None)
    assert 'confidence = "low"' in one and "$s0" not in one


def test_sigma_wildcard_escape_and_ioc_hygiene(tmp_path):
    import yara_gen_v2 as yg
    sig = yg.build_sigma_rule("fam", "a" * 64,
                              ['C:\\evil\\*cmd?beacon_458109'],
                              verdict_label="malicious")
    assert "\\*cmd\\?beacon" in sig
    sample = tmp_path / "s.bin"
    sample.write_bytes(b"MZ" + b"\x00" * 32)
    iocs = yg.extract_iocs("a" * 64, sample, {"verdict": "suspicious", "confidence": 55},
                           ["10.0.0.5", "192.168.1.9", "6.0.0.0", "1.2.3.4",
                            "198.51.100.7", r"HKLM\Software\Run was created"])
    assert iocs["confidence"] == 55
    assert iocs["ips"] == ["198.51.100.7"]
    assert iocs["registry_keys"] == [r"HKLM\Software\Run"]
    assert "confidence_annotation" in source("revai/yara_gen_v2.py")


def test_ioc_confidence_formatter_reads_annotation_scalar_preserved():
    import core.evidence_pack as ep
    md = ep.format_ioc_confidence_block({
        "confidence": 55,
        "confidence_annotation": {"items": [
            {"tier": "high", "score": 9, "value": "evil.example.com"}
        ], "counts": {"high": 1, "medium": 0, "low": 0}},
    })
    assert "Indicator confidence" in md and "evil.example.com" in md
    assert ep.format_ioc_confidence_block({"confidence": 55}) == ""


# --------------------------------------------------------------- R-P1-6
def test_pe_sieve_leads_stale_run_id_not_attached(tmp_path, monkeypatch):
    import section_publisher as sp
    case = tmp_path / "case"
    case.mkdir()
    ps = {"scan_reports_count": 1, "scanned": 3, "modified": 0,
          "patched": 0, "implanted_shc": 0, "dumped_files": []}
    monkeypatch.setattr(sp, "case_dir", lambda *_a, **_k: case)
    monkeypatch.setattr(sp, "require_execution_context",
                        lambda *_a, **_k: {"run_id": "cur-run"})
    (case / "winre_runtime_leads.json").write_text(json.dumps({
        "run_id": "old-run", "sha256": "a" * 64, "pe_sieve_summary": ps,
        "ingested_at": "2026-01-01T00:00:00+00:00"}))
    md = "## 5. Behavioral & Dynamic Analysis\n\nbody\n"
    stale = sp._attach_pe_sieve_summary(md, "a" * 64)
    assert "pe-sieve memory scan:" not in stale
    (case / "winre_runtime_leads.json").write_text(json.dumps({
        "run_id": "cur-run", "sha256": "a" * 64, "pe_sieve_summary": ps,
        "ingested_at": "2026-12-25T00:00:00+00:00"}))
    fresh = sp._attach_pe_sieve_summary(md, "a" * 64)
    assert "pe-sieve memory scan:" in fresh


def test_attach_dynamic_corroboration_called_once_in_publisher():
    src = source("revai/section_publisher.py")
    assert src.count("attach_dynamic_corroboration(") == 1


# --------------------------------------------------------------- R-P1-8
def test_synthesize_v1_requires_behavioral_intent():
    import core.tool_manifest as tm
    single = tm.synthesize_verdict_v1({
        "yara": {"rule_count": 1, "matches": [{"rule": "domain"}]},
        "capa": {"rule_count": 0, "top_rules": []},
    })
    assert single["verdict"] != "malicious"
    intent = tm.synthesize_verdict_v1({
        "pe_imports": {"signals": [
            {"api": "WriteProcessMemory", "label": "process injection"},
            {"api": "CreateRemoteThread", "label": "process injection"},
        ]},
        "capa": {"rule_count": 1, "top_rules": [{"name": "process injection"}]},
    })
    assert intent["verdict"] == "malicious"


def test_yara_family_gate_severity_and_generic_cadre():
    import core.evidence_pack as ep
    verdict = {"verdict": "benign", "score": 10, "confidence": 90}
    yara = {"matches": [{"rule": "win_rat_loader", "meta": {}}]}
    out = ep.apply_yara_family_verdict_gate(dict(verdict), yara)
    assert out["verdict"] == "suspicious"
    high = {"matches": [{"rule": "win_rat_loader",
                         "meta": {"severity": "high"}}]}
    out_high = ep.apply_yara_family_verdict_gate(dict(verdict), high)
    assert out_high["verdict"] == "malicious"
    generic = {"matches": [{"rule": "CADRE_v2_unknown_abc", "meta": {}}]}
    out_generic = ep.apply_yara_family_verdict_gate(dict(verdict), generic)
    # v3.0.0 Blocker 1: bare CADRE_v2_* lacking explicit family metadata,
    # family tag, or high severity must NOT override a benign verdict.
    assert out_generic["verdict"] == "benign"


# --------------------------------------------------------------- R-P1-9
def test_run_dynamic_wrapper_marks_failed_on_exception(monkeypatch):
    import winre_runner as wr
    captured = {}

    def boom(*_a, **_k):
        raise RuntimeError("kaboom")

    monkeypatch.setattr(wr, "_run_dynamic_impl", boom)
    monkeypatch.setattr(wr, "_write_status",
                        lambda sha, payload, mode=None: captured.update(payload))
    out = wr.run_dynamic("a" * 64)
    assert out["ok"] is False and out["state"] == "failed"
    assert captured["state"] == "failed" and "kaboom" in captured["error"]


def test_winre_console_lock_is_atomic_per_sha_mode():
    add_module_dir("revai/routes/winre.py")
    import winre as rw_route
    rw = rw_route
    lock = rw._winre_run_lock("a" * 64, "ui")
    assert lock.acquire(blocking=False) is True
    try:
        assert lock.acquire(blocking=False) is False
    finally:
        lock.release()
    assert rw._winre_run_lock("a" * 64, "ui") is lock
    assert rw._winre_run_lock("b" * 64, "ui") is not lock


# --------------------------------------------------------------- R-P1-10
def test_ioc_provenance_locator_does_not_bypass_and_is_fast(tmp_path):
    import gates
    case = tmp_path / "case"
    (case / "quick_scan").mkdir(parents=True)
    (case / "quick_scan" / "00-tools-raw.json").write_text(
        json.dumps({"strings": ["evil.example.com"] * 500}), encoding="utf-8")
    (case / "iocs.json").write_text(json.dumps({
        "domains": [
            {"value": "evil.example.com", "locator": "somewhere"},
            {"value": "absent.example.org", "locator": "invented-row"},
        ]}), encoding="utf-8")
    t0 = time.monotonic()
    res = gates.verify_iocs_provenance(case)
    assert time.monotonic() - t0 < 5.0
    assert res["ok"] is False
    assert any(u["value"] == "absent.example.org" for u in res["ungrounded"])
    assert not any(u["value"] == "evil.example.com" for u in res["ungrounded"])


def test_configured_model_names_env_override_repo_fallback(tmp_path, monkeypatch):
    import ioc_verify as iv
    calls = []

    def _model(*_a, **_k):
        calls.append(1)
        return ""

    import v2_lib
    monkeypatch.setattr(v2_lib, "get_default_model", _model)
    monkeypatch.setattr(v2_lib, "get_planner_model", _model)
    monkeypatch.setattr(v2_lib, "get_verdict_model", _model)
    for var in ("REVAI_LLM_MODEL", "REVAI_LLM_PLANNER_MODEL",
                "REVAI_LLM_VERDICT_MODEL", "REVAI_FORCE_MODEL"):
        monkeypatch.delenv(var, raising=False)
    envf = tmp_path / "llm.env"
    envf.write_text("REVAI_LLM_MODEL=fallback-model-x\n", encoding="utf-8")
    monkeypatch.setenv("REVAI_LLM_ENV", str(envf))
    names = iv.configured_model_names()
    assert "fallback-model-x" in names
    assert "parent.parent.parent" in source("revai/quality/ioc_verify.py")


def test_winre_ingest_nested_job_meta_v2_buckets_and_wrapped_dump_report(tmp_path):
    """Live WinRE packs place META.job.json under pack_root/dynamic/ and emit v2 buckets."""
    import hashlib
    import winre_runner as wr

    sha = "d" * 64
    logs = tmp_path / "winre_logs"
    pack = logs / sha / "dynamic"
    dyn = pack / "dynamic"
    mem = dyn / "memory"
    mem.mkdir(parents=True)
    run_id = "run-nested-v2"
    (dyn / "STAGE.json").write_text(
        json.dumps({"ran": True, "ok": True, "run_id": run_id}), encoding="utf-8")
    (dyn / "META.job.json").write_text(
        json.dumps({"run_id": run_id, "sha256": sha}), encoding="utf-8")
    pe = _valid_pe_bytes()
    pe_sha = hashlib.sha256(pe).hexdigest()
    (mem / "real_payload.exe").write_bytes(pe)
    (mem / "blob.shc").write_bytes(b"\x90" * 32)
    (mem / "proc.dmp").write_bytes(b"MDMP\x93\xa7\x00\x00" + b"\x00" * 64)
    (mem / "dump_report.json").write_text(json.dumps({
        "dump_report": {
            "dumps": [
                {"dump_file": "real_payload.exe", "module": "payload.exe"},
                {"dump_file": "../../escape.exe", "module": "evil.exe"},
            ]
        }
    }), encoding="utf-8")
    # Omit legacy unpacked_dumps key to prove v2 buckets stand on their own.
    (pack / "correlation.json").write_text(json.dumps({
        "schema": "winre-correlation/v1",
        "run_id": run_id,
        "revai_leads": {
            "schema": "winre-revai-leads/v2",
            "run_id": run_id,
            "sha256": sha,
            "unpacked_pe_dumps": [
                {"path": "dynamic/memory/real_payload.exe", "sha256": pe_sha,
                 "is_pe": True, "pe_valid": True, "source_tool": "pe_sieve"},
                {"path": "../../evil_outside.exe", "sha256": "0" * 64,
                 "is_pe": True, "pe_valid": True, "source_tool": "pe_sieve"},
            ],
            "shellcode_blobs": [
                {"path": "dynamic/memory/blob.shc", "is_shellcode": True,
                 "source_tool": "pe_sieve"},
            ],
            "memory_minidumps": [
                {"path": "dynamic/memory/proc.dmp", "source_tool": "procdump"},
            ],
        },
    }), encoding="utf-8")
    out_case = tmp_path / "case"
    res = wr.ingest_winre_feedback(
        sha, logs, expected_run_id=run_id, target_case_dir=out_case)
    assert res["ok"] is True
    assert res["run_id"] == run_id
    assert [x["relative_path"] for x in res["staged_dumps"]] == ["unpack/real_payload.exe"]
    assert [x["relative_path"] for x in res["shellcode_blobs"]] == ["shellcode/blob.shc"]
    assert [x["name"] for x in res["memory_minidumps"]] == ["proc.dmp"]
    assert any(x["reason"] == "path_traversal" for x in res["skipped_dumps"])


def test_winre_rejects_hex_va_prefixed_os_dlls():
    """pe-sieve prefixes OS DLL dumps with <hex_va>. (e.g. 75b40000.ws2_32.dll)."""
    import winre_runner as wr

    for name in (
        "75b40000.ws2_32.dll",
        "767f0000.advapi32.dll",
        "76be0000.KERNELBASE.dll",
        "778c0000.kernel32.dll",
        "77c80000.ntdll.dll",
        "72a10000.frida-agent.dll",
        "75000000.api-ms-win-core-file-l1-1-0.dll",
    ):
        assert wr._reject_os_dll_or_harness(name) is True, name
    for keep in ("400000.implant.exe", "10000000.payload.dll", "unpacked_real.exe"):
        assert wr._reject_os_dll_or_harness(keep) is False, keep
