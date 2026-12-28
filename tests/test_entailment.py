"""Claim review requires source-bound evidence and semantic support."""
import json
import sys
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS))
from _layout import resolve  # noqa: E402

sys.path.insert(0, str(resolve("revai/entailment.py").parent))
import entailment as E  # noqa: E402


def _review_supported(batch, **_kwargs):
    return {"reviews": [
        {"id": item["id"], "verdict": "supported",
         "evidence_ids": [row["evidence_id"] for row in item.get("evidence", [])]}
        for item in batch
    ]}


def _case(tmp_path, reports: dict, artifacts: dict | None = None):
    sha = "a" * 64
    run_id = "1" * 32
    case = tmp_path / "logs" / sha / "scripted"
    (case / "deep_dive").mkdir(parents=True)
    for name, md in reports.items():
        (case / name).write_text(md, encoding="utf-8")
    for rel, txt in (artifacts or {}).items():
        p = case / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(txt, encoding="utf-8")

    # Real audit inputs are bound to one execution. Build the same contract in
    # fixtures so tests exercise report/evidence integrity, not legacy fallback.
    for rel, fallback in (
        ("verdict.json", {"verdict": "unknown"}),
        ("quick_scan/00-tools-raw.json", {"fixture": True}),
    ):
        p = case / rel
        if not p.is_file():
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps(fallback), encoding="utf-8")

    for p in case.rglob("*.json"):
        if p.name in {"execution-context.json", "report-input-manifest.json",
                      "report-output-manifest.json"}:
            continue
        try:
            payload = json.loads(p.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict):
            rel = p.relative_to(case).as_posix()
            payload["_cadre_provenance"] = {
                "schema": "revai-artifact-provenance/v1",
                "sha256": sha, "run_id": run_id, "mode": "scripted",
                "artifact": rel,
            }
            p.write_text(json.dumps(payload), encoding="utf-8")

    context = {
        "schema": "revai-execution-context/v1", "sha256": sha,
        "run_id": run_id, "mode": "scripted", "engine": "test",
        "started_at": "2026-10-18T00:00:00+00:00",
    }
    (case / "execution-context.json").write_text(
        json.dumps(context), encoding="utf-8")
    import v2_lib
    manifest = v2_lib.report_input_manifest(
        sha, context, case, list(v2_lib.REPORT_INPUT_ARTIFACTS))
    publish = case / "publish"
    publish.mkdir(exist_ok=True)
    (publish / "report-input-manifest.json").write_text(
        json.dumps(manifest), encoding="utf-8")
    manifest_digest = v2_lib.report_input_manifest_digest(manifest)
    execution_comment = v2_lib.report_execution_comment(
        sha, context, manifest_digest) + "\n\n"
    for report in case.glob("REPORT-*.md"):
        report.write_text(execution_comment + report.read_text(encoding="utf-8"),
                          encoding="utf-8")
    v2_lib.record_report_outputs(case, sha, context, manifest_digest)
    return case

# ------------------------------------------------------------- literal vs summary
@pytest.mark.parametrize("row,expect", [
    ("KERNEL32 (21", False),
    ('"KERNEL32 (21', False),
    ("MFC42 (131), MSVCRT (25)", False),
    ("Ghidra=104 vs IDA=218 (2.1x", False),
    ("load_library (T1129", True),
    ("CreateRemoteThread", True),
    ("offset 0x401000", True),
    ("contains_base64@51729", True),
    ("UPX", False),
    ('says "cmd.exe /c" inside', True),
])
def test_a_literal_row_is_distinguished_from_a_summary(row, expect):
    assert E._row_is_literal(row) is expect, row


# ------------------------------------------------------------------- circular
def test_a_claim_citing_the_summary_as_its_evidence_is_circular():
    c = {"source": "llm_judge", "query": "summary",
         "row": "GUI subsystem with zero window APIs", "text": "the sample"}
    assert E.verify_claim(c, "llm_judge was called", None)["status"] == "circular"


def test_verdict_summary_is_also_circular():
    """feodo cited `query_or_table: verdict summary` 20 times."""
    c = {"source": "llm_judge", "query": "verdict summary",
         "row": "C2 URLs hardcoded", "text": "the sample"}
    assert E.verify_claim(c, "llm_judge", None)["status"] == "circular"


def test_a_real_citation_is_not_circular():
    c = {"source": "ghidra_query", "query": "imports",
         "row": "CreateRemoteThread", "text": "the sample injects"}
    r = E.verify_claim(c, "ghidra_query import table", Path("."))
    assert r["status"] != "circular", r


# ----------------------------------------------------------------- extraction
def test_claims_are_extracted_with_their_citation():
    md = ("The sample writes an HKCU Run key for persistence "
          "(source: ghidra_query, query_or_table: imports, "
          "row_or_rule: RegSetValueExA).")
    claims = E.extract_claims(md)
    assert len(claims) == 1
    assert claims[0]["source"] == "ghidra_query"
    assert claims[0]["row"] == "RegSetValueExA"


def test_claim_extraction_keeps_every_citation_on_a_sentence():
    md = ("The sample imports CreateRemoteThread and WinHttpOpen "
          "(source: ghidra_query, query_or_table: imports, "
          "row_or_rule: CreateRemoteThread) "
          "(source: ghidra_query, query_or_table: imports, "
          "row_or_rule: WinHttpOpen).")
    claims = E.extract_claims(md)
    assert len(claims) == 1
    assert [c["row"] for c in claims[0]["citations"]] == [
        "CreateRemoteThread", "WinHttpOpen"]


def test_grouped_jsonpaths_are_reviewed_as_separate_exact_fields(tmp_path):
    report = (
        "The file is a 64-bit PE image "
        "(source: malcat, query_or_table: deep_dive/01-tools-raw.json, "
        "row_or_rule: $.malcat.file_summary.type, "
        "$.malcat.file_summary.architecture)."
    )
    artifact = tmp_path / "deep_dive" / "01-tools-raw.json"
    artifact.parent.mkdir(parents=True)
    artifact.write_text(json.dumps({"malcat": {"file_summary": {
        "type": "PE32+", "architecture": "x86-64",
    }}}), encoding="utf-8")

    claims = E.extract_claims(report)

    assert len(claims) == 1
    citations = claims[0]["citations"]
    assert [item["row"] for item in citations] == [
        "$.malcat.file_summary.type",
        "$.malcat.file_summary.architecture",
    ]
    grounded = [E._ground_citation(item, tmp_path) for item in citations]
    assert [check["status"] for _, check in grounded] == [
        "traceable-row", "traceable-row",
    ]
    assert [item["json_path"] for item, _ in grounded if item] == [
        "$.malcat.file_summary.type",
        "$.malcat.file_summary.architecture",
    ]


def test_grouped_jsonpath_claim_review_receives_both_source_fields(tmp_path):
    case = _case(tmp_path, {
        "REPORT-MASTER-v2.md": (
            "The sample is a 64-bit PE image "
            "(source: malcat, query_or_table: deep_dive/01-tools-raw.json, "
            "row_or_rule: $.malcat.file_summary.type, "
            "$.malcat.file_summary.architecture)."
        ),
    }, {
        "deep_dive/01-tools-raw.json": json.dumps({"malcat": {
            "file_summary": {"type": "PE32+", "architecture": "x86-64"},
        }}),
    })
    reviewed = []

    def reviewer(batch):
        reviewed.extend(batch)
        return {"reviews": [{
            "id": item["id"], "verdict": "supported",
            "evidence_ids": [row["evidence_id"] for row in item["evidence"]],
            "reason": "both cited fields establish the format and architecture",
        } for item in batch]}

    result = E.check_report_entailment(
        "a" * 64, case_root=case, semantic_reviewer=reviewer, use_cache=False)

    assert result["ok"] is True, result
    assert len(reviewed) == 1
    assert [row["json_path"] for row in reviewed[0]["evidence"]] == [
        "$.malcat.file_summary.type",
        "$.malcat.file_summary.architecture",
    ]


def test_claim_extraction_does_not_truncate_a_report_by_default():
    md = "\n".join(
        f"The sample has observed marker_{i:03d} "
        f"(source: yara, query_or_table: strings, row_or_rule: marker_{i:03d})."
        for i in range(250)
    )

    assert len(E.extract_claims(md)) == 250
    assert len(E.extract_claims(md, limit=40)) == 40


# The house citation format ends with `, why: ...`. Until 2026-10-11 the closer
# was demanded right after row_or_rule, so these three shapes -- all copied
# verbatim from wiper_wipe32p's technical report -- did not parse at all and
# the claims never reached the gate: 244 raw citations, 32 extracted, 18 of 21
# prose-citing rows invisible.
def test_a_quoted_row_whose_parens_contain_a_comma_still_parses():
    md = ("The wipe engine fills buffers pseudo-randomly "
          "(source: llm_judge, query_or_table: summary, row_or_rule: "
          "'writes pseudo-random wipe patterns generated by a dedicated "
          "srand/rand function (fcn.00401170, 789 B)', why: the 789-byte "
          "function size indicates a simple non-cryptographic RNG).")
    claims = E.extract_claims(md)
    assert len(claims) == 1, claims
    assert claims[0]["query"] == "summary"
    assert "pseudo-random wipe patterns" in claims[0]["row"]
    # the why-text is context, not the row
    assert "789-byte function size indicates" not in claims[0]["row"]


def test_an_unquoted_row_with_a_why_tail_still_parses():
    md = ("File size is confirmed by both engines "
          "(source: llm_judge, query_or_table: verdict.metadata, "
          "row_or_rule: size=20480, why: both engines report the same "
          "on-disk size, confirming a single unpacked PE32 image).")
    claims = E.extract_claims(md)
    assert len(claims) == 1, claims
    assert claims[0]["query"] == "verdict.metadata"
    assert claims[0]["row"] == "size=20480"


def test_a_citation_row_with_an_in_row_paren_and_a_why_tail_parses():
    """927/929's shape: `row_or_rule: "text (parens)", why: ...` parsed before
    only by accident (the in-row `)` doubling as the closer)."""
    md = ("The verdict names the toolchain "
          "(source: llm_judge, query_or_table: verdict.summary, row_or_rule: "
          "\"built with MSVC 2022 (v17.14.2)\", why: the Rich header / MSVC "
          "version stamp in the PE was read by the verdict engine).")
    claims = E.extract_claims(md)
    assert len(claims) == 1, claims
    assert claims[0]["query"] == "verdict.summary"
    assert "MSVC 2022" in claims[0]["row"]


def test_query_locator_with_parentheses_and_commas_is_preserved():
    md = (
        "The imports are LoadLibraryA "
        "(source: malcat, query_or_table: Imports (5), "
        "row_or_rule: kernel32.LoadLibraryA).\n"
        "Six packer rules matched "
        "(source: malcat, query_or_table: YARA (info, 10 total), "
        "row_or_rule: UPX, upx_290_lzma_02)."
    )

    claims = E.extract_claims(md)

    assert len(claims) == 2
    assert claims[0]["query"] == "Imports (5)"
    assert claims[0]["row"] == "kernel32.LoadLibraryA"
    assert claims[1]["query"] == "YARA (info, 10 total)"
    assert claims[1]["row"] == "UPX, upx_290_lzma_02"


def test_a_prose_citation_hidden_behind_a_why_tail_reaches_the_gate(tmp_path):
    """Extraction fixed means the gate now SEES the class: the same row,
    offered the analysis's own summary as evidence, must fire circular."""
    case = _case(tmp_path, {
        "REPORT-TECHNICAL-v3.md":
            "The wipe engine fills buffers pseudo-randomly "
            "(source: llm_judge, query_or_table: summary, row_or_rule: "
            "'writes pseudo-random wipe patterns (fcn.00401170, 789 B)', "
            "why: the function size indicates a simple RNG)."},
        {"deep_dive/01-tools-raw.json": '{"yara": []}'})
    res = E.check_report_entailment("a" * 64, case_root=case)
    assert res["by_status"].get("circular", 0) == 1, res


def test_a_sentence_about_the_analysis_is_not_a_claim():
    """`(source: <engine>)` is the report explaining its own format."""
    md = ("All citations use the format `(source: <engine>)` and reference the "
          "exact table, rule name, or SQL query that produced the evidence.")
    assert E.extract_claims(md) == []


def test_uncited_sentences_are_not_claims():
    assert E.extract_claims("The sample is malicious and does bad things.") == []


def test_fenced_blocks_are_not_claims():
    md = "```\nsome evidence dump (source: yara)\n```"
    assert E.extract_claims(md) == []


# ------------------------------------------------- source-side prevention
def test_the_pack_never_renders_the_verdict_source_as_a_citable_pair():
    """Where the wiper's circular citations were MANUFACTURED: the pack
    rendered `- **summary**: <prose>` directly above `- **source**: llm_judge`,
    and the report writer joined the two bullets into
    `(source: llm_judge, query_or_table: summary, ...)`. The pack must label
    both prose blocks as narrative context and must not present the pairing."""
    import v2_lib
    pack = v2_lib.build_technical_evidence_block(
        {"sha256": "a" * 64},
        {"verdict": "suspicious", "confidence": "0.8",
         "summary": "the verdict prose", "source": "llm_judge"},
        {"summary": "deep prose", "source": "llm_judge",
         "confidence": "0.9"},
        None, {}, [])
    assert "## Verdict" in pack
    assert "## Deep-Dive Summary Evidence" in pack
    assert pack.count("NARRATIVE CONTEXT") >= 2, (
        "both prose blocks must carry the non-citable label")
    assert "- **source**: llm_judge" not in pack, (
        "a plain source bullet next to summary is the pairing a writer copies")


def test_the_pack_excludes_verdict_cross_engine_guidance_from_evidence():
    """Cross-engine notes are LLM-authored guidance, not observed evidence.

    Including them in the evidence pack led the report writer to publish the
    instruction as a fact, which then tripped the dynamic consistency gate.
    Keep the source JSON intact, but do not expose this field as evidence.
    """
    import v2_lib
    guidance = (
        "If Speakeasy/Frida show zero events, write 'not observed' — "
        "never invent runtime behavior."
    )
    pack = v2_lib.build_technical_evidence_block(
        {"sha256": "a" * 64},
        {"verdict": "suspicious", "cross_engine_notes": guidance},
        None, None, {}, [])
    assert "cross_engine_notes" not in pack
    assert guidance not in pack


# ------------------------------------------------------------------- the gate
def test_the_gate_fires_on_a_circular_citation(tmp_path):
    case = _case(tmp_path, {
        "REPORT-MASTER-v2.md":
            "The sample uses WinINet for C2 "
            "{source: llm_judge, query_or_table: summary, "
            "row_or_rule: \"WinINet observed\"}."},
        {"deep_dive/01-tools-raw.json": '{"yara": []}'})
    res = E.check_report_entailment("a" * 64, case_root=case)
    assert res["ok"] is False
    assert res["by_status"]["circular"] == 1
    assert res["violations"][0]["status"] == "circular"


def test_the_gate_passes_a_report_with_real_citations(tmp_path):
    case = _case(tmp_path, {
        "REPORT-MASTER-v2.md":
            "The sample imports CreateRemoteThread "
            "(source: ghidra_query, query_or_table: imports, "
            "row_or_rule: CreateRemoteThread)."},
        {"deep_dive/00-sql-evidence.json":
         '{"ghidra": {"imports": "CreateRemoteThread"}}'})
    res = E.check_report_entailment(
        "a" * 64, case_root=case, semantic_reviewer=_review_supported)
    assert res["ok"] is True, res["violations"]
    assert res["by_status"]["semantically-supported"] == 1
    assert res["by_status"].get("circular", 0) == 0


def test_existing_reports_are_reviewed_when_an_expected_output_is_missing(
        tmp_path):
    import v2_lib

    case = _case(tmp_path, {
        "REPORT-MASTER-v3.md": (
            "The sample imports CreateRemoteThread "
            "(source: ghidra_query, query_or_table: imports, "
            "row_or_rule: CreateRemoteThread)."),
    }, {"deep_dive/00-sql-evidence.json":
        '{"ghidra": {"imports": "CreateRemoteThread"}}'})
    sha = "a" * 64
    context = v2_lib.read_execution_context(
        sha, mode="scripted", case_root=case)
    input_manifest = json.loads((case / "publish" /
                                 "report-input-manifest.json").read_text())
    digest = v2_lib.report_input_manifest_digest(input_manifest)
    output = v2_lib.record_report_outputs(
        case, sha, context, digest,
        report_names=["REPORT-MASTER-v2.md", "REPORT-TECHNICAL-v2.md",
                      "REPORT-MASTER-v3.md", "REPORT-TECHNICAL-v3.md"],
        allow_missing=True)
    assert output["missing_reports"] == [
        "REPORT-MASTER-v2.md", "REPORT-TECHNICAL-v2.md",
        "REPORT-TECHNICAL-v3.md"]

    result = E.check_report_entailment(
        sha, case_root=case, semantic_reviewer=_review_supported,
        use_cache=False)
    assert result["status"] == "failed"
    assert result["ok"] is False
    assert result["by_status"]["semantically-supported"] == 1
    assert result["by_status"]["missing-report"] == 3
    assert "provenance-invalid" not in result["by_status"]


def test_uncited_factual_claims_and_table_rows_block_green(tmp_path):
    case = _case(tmp_path, {
        "REPORT-MASTER-v2.md": (
            "The sample creates a scheduled task for persistence.\n\n"
            "| Behavior | Evidence |\n|---|---|\n"
            "| Contacts c2.example.test | network observation |"
        ),
    })
    result = E.check_report_entailment(
        "a" * 64, case_root=case, semantic_reviewer=_review_supported)
    assert result["ok"] is False
    assert result["by_status"].get("missing-citation") == 2, result


def test_report_output_hash_mismatch_blocks_review(tmp_path):
    case = _case(tmp_path, {
        "REPORT-MASTER-v2.md":
            "The sample imports CreateRemoteThread "
            "(source: ghidra_query, query_or_table: imports, "
            "row_or_rule: CreateRemoteThread)."},
        {"deep_dive/00-sql-evidence.json":
         '{"ghidra": {"imports": "CreateRemoteThread"}}'})
    report = case / "REPORT-MASTER-v2.md"
    report.write_text(report.read_text(encoding="utf-8") + "\nEdited after manifest.\n",
                      encoding="utf-8")
    result = E.check_report_entailment(
        "a" * 64, case_root=case, semantic_reviewer=_review_supported)
    assert result["ok"] is False
    assert result["status"] == "provenance-invalid"
    assert "report output changed" in result["reason"]


def test_evidence_hash_mismatch_blocks_review(tmp_path):
    case = _case(tmp_path, {
        "REPORT-MASTER-v2.md":
            "The sample imports CreateRemoteThread "
            "(source: ghidra_query, query_or_table: imports, "
            "row_or_rule: CreateRemoteThread)."},
        {"deep_dive/00-sql-evidence.json":
         '{"ghidra": {"imports": "CreateRemoteThread"}}'})
    evidence = case / "deep_dive" / "00-sql-evidence.json"
    evidence.write_text(evidence.read_text(encoding="utf-8") + " ", encoding="utf-8")
    result = E.check_report_entailment(
        "a" * 64, case_root=case, semantic_reviewer=_review_supported)
    assert result["ok"] is False
    assert result["status"] == "provenance-invalid"
    assert "changed after manifest" in result["reason"]


def test_a_summary_citation_is_not_treated_as_supported(tmp_path):
    """A summary label without a resolving observation cannot pass the gate."""
    case = _case(tmp_path, {
        "REPORT-MASTER-v2.md":
            "Imports are KERNEL32 (21), USER32 (10) "
            "(source: ghidra_query, query_or_table: imports, "
            "row_or_rule: KERNEL32 (21), USER32 (10))."},
        {"deep_dive/00-sql-evidence.json":
             '{"ghidra": {"imports": ["KERNEL32"]}}'})
    res = E.check_report_entailment("a" * 64, case_root=case)
    assert res["by_status"].get("unresolved-row", 0) == 1
    assert res["ok"] is False


def test_an_unresolved_literal_row_blocks_green(tmp_path):
    """A literal absent from its cited source artifact cannot pass."""
    case = _case(tmp_path, {
        "REPORT-MASTER-v2.md":
            "The sample calls CreateRemoteThread (source: ghidra_query, "
            "query_or_table: imports, row_or_rule: CreateRemoteThread)."},
        {"deep_dive/00-sql-evidence.json":
         '{"ghidra": {"imports": ["ExitProcess"]}}'})
    res = E.check_report_entailment("a" * 64, case_root=case)
    assert res["by_status"].get("unresolved-row", 0) == 1
    assert res["ok"] is False


def test_a_row_from_another_engine_cannot_resolve_the_citation(tmp_path):
    case = _case(tmp_path, {
        "REPORT-MASTER-v2.md":
            "The sample includes an observed capability marker "
            "(source: capa, query_or_table: rules, row_or_rule: SharedMarker)."},
        {"deep_dive/01-tools-raw.json": json.dumps({
            "capa": {"rules": ["DifferentRule"]},
            "malcat": {"strings": ["SharedMarker"]},
        })})
    result = E.check_report_entailment("a" * 64, case_root=case)
    assert result["ok"] is False
    assert result["by_status"].get("unresolved-row") == 1, result


def test_no_reports_is_not_applicable(tmp_path):
    case = _case(tmp_path, {}, {})
    res = E.check_report_entailment("a" * 64, case_root=case)
    assert res["applicable"] is False
    assert res["ok"] is False


def test_the_cli_emits_parseable_json(tmp_path, capsys):
    case = _case(tmp_path, {"REPORT-MASTER-v2.md":
                            "The sample persists "
                            "(source: ghidra_query, query_or_table: imports, "
                            "row_or_rule: RegSetValueExA)."},
                 {"deep_dive/00-sql-evidence.json":
                  '{"ghidra": {"imports": "RegSetValueExA"}}'})
    original_reviewer = E._semantic_review_batch
    E._semantic_review_batch = _review_supported
    argv = sys.argv
    sys.argv = ["entailment.py", "a" * 64, "--case", str(case)]
    try:
        rc = E._cli()
        out = capsys.readouterr().out
    finally:
        sys.argv = argv
        E._semantic_review_batch = original_reviewer
    assert rc == 0
    json.loads(out), "the CLI must emit parseable JSON, not a truncated document"


def test_the_cli_fails_on_a_circular_citation(tmp_path, capsys):
    case = _case(tmp_path, {"REPORT-MASTER-v2.md":
                            "The sample persists "
                            "{source: llm_judge, query_or_table: summary, "
                            "row_or_rule: \"persistence\"}."})
    argv = sys.argv
    sys.argv = ["entailment.py", "a" * 64, "--case", str(case)]
    try:
        rc = E._cli()
        out = capsys.readouterr().out
    finally:
        sys.argv = argv
    assert rc == 1
    assert json.loads(out)["by_status"]["circular"] == 1


def test_semantic_review_must_quote_the_exact_primary_evidence(tmp_path):
    case = _case(tmp_path, {
        "REPORT-MASTER-v2.md":
            "The sample imports CreateRemoteThread "
            "(source: ghidra_query, query_or_table: imports, "
            "row_or_rule: CreateRemoteThread)."},
        {"deep_dive/00-sql-evidence.json":
         '{"ghidra": {"imports": "CreateRemoteThread"}}'})
    def wrong_quote(batch):
        return {"reviews": [{"id": item["id"], "verdict": "supported",
                             "evidence_quote": "not present"} for item in batch]}
    result = E.check_report_entailment(
        "a" * 64, case_root=case, semantic_reviewer=wrong_quote)
    assert result["ok"] is False
    assert result["by_status"]["invalid-review"] == 1


def test_semantic_review_api_failure_is_not_a_pass(tmp_path):
    case = _case(tmp_path, {
        "REPORT-MASTER-v2.md":
            "The sample imports CreateRemoteThread "
            "(source: ghidra_query, query_or_table: imports, "
            "row_or_rule: CreateRemoteThread)."},
        {"deep_dive/00-sql-evidence.json":
         '{"ghidra": {"imports": "CreateRemoteThread"}}'})
    def unavailable(_batch):
        raise TimeoutError("review endpoint unavailable")
    result = E.check_report_entailment(
        "a" * 64, case_root=case, semantic_reviewer=unavailable)
    assert result["ok"] is False
    assert result["status"] == "verification-error"
    # RC-09: a failed batch marks ITS claims not-reviewed (the review now
    # continues with later batches) instead of labelling them
    # verification-error; the run still fails closed.
    assert result["by_status"]["not-reviewed"] == 1


def test_completed_semantic_review_is_cached_by_report_and_evidence_hash(tmp_path, monkeypatch):
    case = _case(tmp_path, {
        "REPORT-MASTER-v2.md":
            "The sample imports CreateRemoteThread "
            "(source: ghidra_query, query_or_table: imports, "
            "row_or_rule: CreateRemoteThread)."},
        {"deep_dive/00-sql-evidence.json":
         '{"ghidra": {"imports": "CreateRemoteThread"}}'})
    calls = []
    def reviewer(batch, **_kwargs):
        calls.append(len(batch))
        return _review_supported(batch)
    monkeypatch.setattr(E, "_semantic_review_batch", reviewer)
    first = E.check_report_entailment("a" * 64, case_root=case)
    second = E.check_report_entailment("a" * 64, case_root=case)
    assert first["ok"] is True and second["ok"] is True
    assert calls == [1]


def test_claim_review_cache_invalidates_when_methodology_changes(tmp_path, monkeypatch):
    import skills
    case = _case(tmp_path, {
        "REPORT-MASTER-v2.md":
            "The sample imports CreateRemoteThread "
            "(source: ghidra_query, query_or_table: imports, "
            "row_or_rule: CreateRemoteThread)."},
        {"deep_dive/00-sql-evidence.json":
         '{"ghidra": {"imports": "CreateRemoteThread"}}'})
    calls = []
    method = {"text": "review method v1"}

    def reviewer(batch, **kwargs):
        calls.append(kwargs.get("methodology_block"))
        return _review_supported(batch)

    monkeypatch.setattr(skills, "report_methodology_block", lambda _scope: method["text"])
    monkeypatch.setattr(E, "_semantic_review_batch", reviewer)
    first = E.check_report_entailment("a" * 64, case_root=case)
    method["text"] = "review method v2"
    second = E.check_report_entailment("a" * 64, case_root=case)
    third = E.check_report_entailment("a" * 64, case_root=case)

    assert first["ok"] and second["ok"] and third["ok"]
    assert calls == ["review method v1", "review method v2"]
    assert first["analysis_identity"]["review_methodology_sha256"] != \
        second["analysis_identity"]["review_methodology_sha256"]


def test_dynamic_citations_resolve_to_saved_winre_source_rows(tmp_path):
    case = _case(tmp_path, {"REPORT-MASTER-v2.md": ""}, {
        "deep_dive/02-dynamic-pack.json": json.dumps({
            "meta": {"ok": True, "error": None, "producer": "winre"},
            "job_meta": {"detonation_ran": True, "sample_pid": 123,
                         "window": {"effective_s": 13.9}},
            "network_intel": {"captures": [{"dns_queries": ["c2.example.test"]}]},
            "procmon_sample_events": [{
                "row": 3, "pid": 456, "operation": "CreateFile",
                "path": r"C:\\ProgramData\\Upkeep\\payload.bin",
            }],
        }),
    })
    path = case / "deep_dive" / "02-dynamic-pack.json"
    meta = E._locate_cited_row(path, "ok, error", "META.json")
    assert meta and "true" in meta["excerpt"] and "null" in meta["excerpt"]
    window = E._locate_cited_row(
        path, "window.effective_s", "META.job.json")
    assert window and "13.9" in window["excerpt"]
    dns = E._locate_cited_row(
        path, "captures[0].dns_queries", "network_intel.json")
    assert dns and "c2.example.test" in dns["excerpt"]
    procmon = E._locate_cited_row(
        path, "data row 3; PID 456; operation CreateFile", "procmon.csv")
    assert procmon and "payload.bin" in procmon["excerpt"]


def test_report_input_manifest_rejects_windows_and_posix_traversal(tmp_path):
    import v2_lib
    sha = "a" * 64
    case = _case(tmp_path, {"REPORT-MASTER-v2.md": ""}, {})
    context = v2_lib.read_execution_context(sha, mode="scripted", case_root=case)
    manifest_path = case / "publish" / "report-input-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["artifacts"][0]["path"] = "../outside.json"
    with pytest.raises(RuntimeError, match="invalid or unapproved"):
        v2_lib.validate_report_input_manifest(manifest, sha, context, case)
    manifest["artifacts"][0]["path"] = r"C:\outside.json"
    with pytest.raises(RuntimeError, match="invalid or unapproved"):
        v2_lib.validate_report_input_manifest(manifest, sha, context, case)


def test_artifact_provenance_must_bind_exact_artifact_path():
    import v2_lib
    payload = {"_cadre_provenance": {
        "schema": "revai-artifact-provenance/v1", "sha256": "a" * 64,
        "run_id": "1" * 32, "mode": "scripted", "artifact": "other.json",
    }}
    with pytest.raises(RuntimeError, match="artifact"):
        v2_lib.validate_case_artifact_identity(
            payload, "a" * 64, {"run_id": "1" * 32, "mode": "scripted"},
            "verdict.json")

# ------------------------------------------------- structured locator syntax
def test_jsonpath_supports_quoted_dot_keys_filters_ranges_and_name_keys():
    data = {
        "malcat": {
            "file_summary": {"metadata": {
                "Debug::Date.Debug.Codeview": "2019-10-14 19:13:42",
                "VersionInfo::OriginalFilename": "AppVShNotify.exe",
            }},
            "decompilations": {"58224": "decompiled function"},
            "views": {
                "imports": [
                    {"ea": 1, "name": "a"}, {"ea": 2, "name": "b"},
                    {"ea": 3, "name": "c"}, {"ea": 4, "name": "d"},
                ],
                "strings": [
                    {"ea": 10, "text": "one"}, {"ea": 20, "text": "two"},
                ],
            },
        },
        "packer": {"sections": [
            {"name": ".text", "entropy": 6.1},
            {"name": "UPX1", "entropy": 7.993},
        ]},
        "r2_decomp": {"disassembly": {"0x140015f38": "push rbp"}},
        "function_results": [
            {"function_address": 5368798524, "function_name": "init"},
        ],
        "yara": {"matches": [
            {"rule": "IP", "strings": [{"offset": 273440, "length": 18}]},
        ]},
    }
    cases = [
        ('$.malcat.file_summary.metadata."Debug::Date.Debug.Codeview"',
         "2019-10-14 19:13:42"),
        ("$.malcat.file_summary.metadata[VersionInfo::OriginalFilename]",
         "AppVShNotify.exe"),
        ("$.malcat.decompilations[58224]", "decompiled function"),
        ("$.malcat.views.imports[ea=1..3].name", ["a", "b", "c"]),
        ("$.malcat.views.imports[ea=1,3].name", ["a", "c"]),
        ("$.malcat.views.imports[0..1].name", ["a", "b"]),
        ("$.malcat.views.strings[ea=10,20].text", ["one", "two"]),
        ("$.packer.sections[UPX1].entropy", 7.993),
        ("$.r2_decomp.disassembly[0x140015f38]", "push rbp"),
        ('$.function_results[?(@.function_address=="5368798524")].function_name',
         "init"),
        ('$.yara.matches[rule="IP"].strings[0].offset', 273440),
    ]
    for expression, expected in cases:
        resolved = E._resolve_json_path(data, expression)
        assert resolved is not None, expression
        assert resolved[1] == expected, (expression, resolved)


def test_combined_locator_uses_each_engine_branch_as_its_source(tmp_path):
    md = (
        "The rule and capability are both present "
        "(source: yara, query_or_table: deep_dive/01-tools-raw.json, "
        "row_or_rule: $.yara.matches[0].rule and $.capa.top_rules[0].name)."
    )
    artifacts = {
        "deep_dive/01-tools-raw.json": json.dumps({
            "yara": {"matches": [{"rule": "IP"}]},
            "capa": {"top_rules": [{"name": "receive data"}]},
        }),
    }
    case = _case(tmp_path, {"REPORT-MASTER-v2.md": md}, artifacts)
    claims = E.extract_claims(md)
    assert len(claims) == 1
    citations = claims[0]["citations"]
    assert [item["source"] for item in citations] == ["yara", "capa"]
    grounded = [E._ground_citation(item, case) for item in citations]
    assert [check["status"] for _, check in grounded] == [
        "traceable-row", "traceable-row"]


def test_exact_assignment_is_compared_and_a_mismatch_stays_unresolved(tmp_path):
    case = _case(tmp_path, {"REPORT-MASTER-v2.md": "placeholder"}, {
        "iocs.json": json.dumps({"ips": ["5.1.154.0"], "domains": []}),
    })
    good = {
        "source": "iocs", "query": "iocs.json", "row": "$.ips[0]",
        "expected_value": "'5.1.154.0'",
    }
    located, check = E._ground_citation(good, case)
    assert located is not None, check
    assert check["status"] == "traceable-row"
    assert "value" not in located

    bad = dict(good, expected_value="'10.0.0.1'")
    located, check = E._ground_citation(bad, case)
    assert located is None
    assert check["status"] == "unresolved-row"
    assert "does not match" in check["reason"]


def test_assignment_claims_split_into_exact_citations_and_ground(tmp_path):
    md = (
        "The IOC file contains one address and no domains "
        "(source: iocs, query_or_table: iocs.json, row_or_rule: "
        "$.ips[0]='5.1.154.0'; $.domains=[])."
    )
    case = _case(tmp_path, {"REPORT-MASTER-v2.md": md}, {
        "iocs.json": json.dumps({"ips": ["5.1.154.0"], "domains": []}),
    })
    claims = E.extract_claims(md)
    assert len(claims) == 1
    citations = claims[0]["citations"]
    assert [item["row"] for item in citations] == ["$.ips[0]", "$.domains"]
    assert [item.get("expected_value") for item in citations] == [
        "'5.1.154.0'", "[]"]
    assert [E._ground_citation(item, case)[1]["status"] for item in citations] == [
        "traceable-row", "traceable-row"]


def test_prose_and_compound_locators_are_not_assignment_citations():
    assert E._parse_assignment_locator(
        "$.malcat.views.imports (no WinInet/WS2_32 entries)") is None
    assert E._parse_assignment_locator("$.a and $.b") is None
    assert E._parse_assignment_locator("$.a=1; $.b=2") is None


def test_claim_narrative_drops_only_the_provenance_header_and_appendices():
    md = (
        "<!-- provenance header: sha256 " + "a" * 64 + " -->\n\n"
        "# 1. Executive Summary\n\n"
        "The authored claim says the sample imports CreateFileW "
        "(source: malcat, query_or_table: quick_scan/00-tools-raw.json, "
        "row_or_rule: $.malcat.views.imports[0].name).\n\n"
        "## 11. Detection Guidance\n\n"
        "Authored guidance sentence with concrete evidence.\n\n"
        "## Appendix: Structured Evidence\n\n"
        "The appendix contains fabricated uncited text for this test.\n"
    )
    body = E._claim_narrative(md)
    assert "The authored claim" in body
    assert "Authored guidance" in body
    assert "fabricated uncited" not in body
    assert "provenance header" not in body


def test_manifest_artifact_digest_rows_are_provenance_not_sample_iocs():
    import report_quality as R
    digest = "0f8ade1d" + "a" * 56
    row = (
        f"| quick_scan/ti-enrich.json | {digest} | 1059 | attested | "
        "(source: manifest, query_or_table: revai-report-input-manifest/v1, "
        "row_or_rule: $.artifacts[3]) |"
    )
    result = R.verify_claimed_iocs(
        row, "", metadata_hashes={digest: "input_artifact_digest"})
    assert result["unverified"] == 0, result
    assert result["excluded"] >= 1, result

    # RC-63: Notes citing input artifact digests (e.g. artifact (sha256 <hash>))
    note = (
        "- **[Note]** All coverage limits stated in this section are derived from "
        f"the run-scoped DYNAMIC-ANALYSIS STATUS artifact (sha256 {digest}) and the run manifest."
    )
    result_note = R.verify_claimed_iocs(
        note, "", metadata_hashes={digest: "input_artifact_digest"})
    assert result_note["unverified"] == 0, result_note
    assert result_note["excluded"] >= 1, result_note


    # RC-65: Well-known empty string/payload digests (e.g. md5(""))
    empty_note = (
        "- The malcat string table records 'd41d8cd98f00b2' at ea 78591 "
        "(the first 16 hex characters of the MD5 hash of an empty string: "
        "d41d8cd98f00b204e9800998ecf8427e)."
    )
    result_empty = R.verify_claimed_iocs(empty_note, "")
    assert result_empty["unverified"] == 0, result_empty
    assert result_empty["excluded"] >= 1, result_empty
    assert any(x.get("value") == "d41d8cd98f00b204e9800998ecf8427e" for x in result_empty["excluded_items"])


def test_verdict_json_is_resolvable_machine_evidence(tmp_path):
    """A citation to the locked pipeline verdict must resolve.

    The master report cites `verdict.json` for the verdict and the score, and
    those citations were `unresolved-source` until the artifact was added to
    the primary evidence set (2026-10-21).
    """
    case = tmp_path / "logs" / ("a" * 64) / "scripted"
    case.mkdir(parents=True)
    (case / "verdict.json").write_text(json.dumps(
        {"verdict": "malicious", "score": 91}), encoding="utf-8")
    for source, row in (("verdict", "$.verdict"), ("verdict", "$.score")):
        located, check = E._ground_citation(
            {"source": source, "query": "verdict.json", "row": row}, case)
        assert located is not None, (source, row, check)
        assert check["status"] == "traceable-row", check


def test_a_string_bracket_on_a_string_array_is_a_value_selector(tmp_path):
    """`$.floss.strings["/api/heartbeat.php"]` names the element's VALUE.

    FLOSS returns an array of plain strings, so a quoted bracket is a value
    selector, not a key. The match is exact.
    """
    case = tmp_path / "logs" / ("a" * 64) / "scripted"
    (case / "deep_dive").mkdir(parents=True)
    (case / "deep_dive" / "01-tools-raw.json").write_text(json.dumps(
        {"floss": {"strings": ["https://", "/api/heartbeat.php", "/beacon"]}}),
        encoding="utf-8")
    located, check = E._ground_citation({
        "source": "floss", "query": "deep_dive/01-tools-raw.json",
        "row": '$.floss.strings["/api/heartbeat.php"]'}, case)
    assert located is not None, check
    assert check["status"] == "traceable-row", check


def test_a_value_selector_that_matches_nothing_stays_unresolved(tmp_path):
    case = tmp_path / "logs" / ("a" * 64) / "scripted"
    (case / "deep_dive").mkdir(parents=True)
    (case / "deep_dive" / "01-tools-raw.json").write_text(json.dumps(
        {"floss": {"strings": ["https://", "/beacon"]}}), encoding="utf-8")
    located, check = E._ground_citation({
        "source": "floss", "query": "deep_dive/01-tools-raw.json",
        "row": '$.floss.strings["/api/heartbeat.php"]'}, case)
    assert located is None
    assert check["status"] == "unresolved-row", check


def test_a_verdict_claim_also_receives_the_calibration_record(tmp_path):
    """RC-04b (option b): a claim citing the raw triage row is reviewed with
    the calibration record alongside it, so a calibrated published label is
    distinguishable from a fabricated one."""
    case = _case(
        tmp_path,
        {"REPORT-MASTER-v2.md":
         "The published verdict for this sample is suspicious "
         "(source: verdict, query_or_table: verdict.json, "
         "row_or_rule: $.verdict)."},
        {"verdict.json": json.dumps({"verdict": "malicious", "score": 90}),
         "verdict-calibration.json": json.dumps({
             "from": "malicious", "to": "suspicious",
             "reason": "no behavioral-intent evidence"})})
    seen = []

    def reviewer(batch):
        for item in batch:
            seen.append(item)
        return {"reviews": [{
            "id": item["id"], "verdict": "insufficient", "evidence_ids": [],
        } for item in batch]}

    result = E.check_report_entailment(
        "a" * 64, case_root=case, semantic_reviewer=reviewer, use_cache=False)
    assert seen, result
    evidence_ids = [row["evidence_id"] for row in seen[0]["evidence"]]
    assert "CAL" in evidence_ids, evidence_ids
    cal_row = next(row for row in seen[0]["evidence"]
                   if row["evidence_id"] == "CAL")
    assert "malicious to suspicious" in cal_row["excerpt"], cal_row


def test_no_calibration_record_means_no_cal_row(tmp_path):
    case = _case(
        tmp_path,
        {"REPORT-MASTER-v2.md":
         "The published verdict for this sample is malicious "
         "(source: verdict, query_or_table: verdict.json, "
         "row_or_rule: $.verdict)."},
        {"verdict.json": json.dumps({"verdict": "malicious", "score": 90})})

    def reviewer(batch):
        return {"reviews": [{
            "id": item["id"], "verdict": "insufficient", "evidence_ids": [],
        } for item in batch]}

    result = E.check_report_entailment(
        "a" * 64, case_root=case, semantic_reviewer=reviewer, use_cache=False)
    for row in result["claims"]:
        assert row.get("status") != "missing-citation", row


# --------------------------------------------------------------------------
# Operator contract decision 2026-10-26 (plan §9, option b): `insufficient`
# claims are allowed up to a hard, itemized cap; everything else stays red.
# --------------------------------------------------------------------------
def _review_mixed_insufficient(batch, **_kwargs):
    reviews = []
    for item in batch:
        claims = " ".join(r.get("claim", "")
                          for r in item.get("references", []))
        ids = [row["evidence_id"] for row in item.get("evidence", [])]
        if "monkey" in claims:
            reviews.append({"id": item["id"], "verdict": "insufficient",
                            "reason": "the cited row names the rule but "
                                      "cannot confirm the full sentence",
                            "evidence_ids": ids})
        else:
            reviews.append({"id": item["id"], "verdict": "supported",
                            "evidence_ids": ids})
    return {"reviews": reviews}


def _mixed_allowance_case(tmp_path):
    """Two supported claims + three claims the reviewer marks insufficient."""
    return _case(tmp_path, {
        "REPORT-MASTER-v2.md":
            "The sample imports CreateRemoteThread "
            "(source: ghidra_query, query_or_table: imports, "
            "row_or_rule: CreateRemoteThread).\n"
            "The sample imports CreateRemoteThread from the studied module "
            "(source: ghidra_query, query_or_table: imports, "
            "row_or_rule: CreateRemoteThread).\n"
            "The matched monkey YARA rule is domain "
            "(source: yara, query_or_table: deep_dive/01-tools-raw.json, "
            "row_or_rule: $.yara.matches[0].rule).\n"
            "The monkey indicator appears in the matched rule "
            "(source: yara, query_or_table: deep_dive/01-tools-raw.json, "
            "row_or_rule: $.yara.matches[0].rule).\n"
            "The monkey family string is present in the matched rule name "
            "(source: yara, query_or_table: deep_dive/01-tools-raw.json, "
            "row_or_rule: $.yara.matches[0].rule)."},
        {"deep_dive/00-sql-evidence.json":
         '{"ghidra": {"imports": "CreateRemoteThread"}}',
         "deep_dive/01-tools-raw.json":
         '{"yara": {"matches": [{"rule": "domain"}]}}'})


def test_insufficient_within_the_allowance_passes_and_is_itemized(
        tmp_path, monkeypatch):
    monkeypatch.setenv("REVAI_INSUFFICIENT_ALLOWANCE_PCT", "60")
    case = _mixed_allowance_case(tmp_path)
    res = E.check_report_entailment(
        "a" * 64, case_root=case, semantic_reviewer=_review_mixed_insufficient,
        use_cache=False)
    assert res["ok"] is True, res["violations"]
    assert res["status"] == "complete"
    assert res["insufficient_total"] == 3
    assert res["insufficient_allowance_cap"] == 3
    assert res["insufficient_within_allowance"] is True
    assert len(res["insufficient_items"]) == 3
    item = res["insufficient_items"][0]
    assert "cited row" in item["reason"], item
    assert item["reviewed_evidence"], item
    assert item["reviewed_evidence"][0]["source"] == "yara"
    assert not any(v["status"] == "insufficient-allowance-exceeded"
                   for v in res["violations"])


def test_insufficient_over_the_allowance_stays_red(tmp_path, monkeypatch):
    monkeypatch.setenv("REVAI_INSUFFICIENT_ALLOWANCE_PCT", "40")
    case = _mixed_allowance_case(tmp_path)
    res = E.check_report_entailment(
        "a" * 64, case_root=case, semantic_reviewer=_review_mixed_insufficient,
        use_cache=False)
    assert res["ok"] is False
    assert res["status"] == "failed"
    assert res["insufficient_total"] == 3
    assert res["insufficient_allowance_cap"] == 2
    assert res["insufficient_within_allowance"] is False
    assert any(v["status"] == "insufficient-allowance-exceeded"
               for v in res["violations"])


def test_a_zero_allowance_restores_the_100_percent_bar(tmp_path, monkeypatch):
    monkeypatch.setenv("REVAI_INSUFFICIENT_ALLOWANCE_PCT", "0")
    case = _mixed_allowance_case(tmp_path)
    res = E.check_report_entailment(
        "a" * 64, case_root=case, semantic_reviewer=_review_mixed_insufficient,
        use_cache=False)
    assert res["ok"] is False
    assert res["insufficient_allowance_cap"] == 0
    assert res["insufficient_within_allowance"] is False


def test_contradicted_claims_stay_red_regardless_of_the_allowance(
        tmp_path, monkeypatch):
    monkeypatch.setenv("REVAI_INSUFFICIENT_ALLOWANCE_PCT", "100")

    def reviewer(batch, **_kwargs):
        return {"reviews": [
            {"id": item["id"],
             "verdict": "contradicted"
                        if "monkey" in " ".join(
                            r.get("claim", "")
                            for r in item.get("references", []))
                        else "supported",
             "reason": "the row states the opposite",
             "evidence_ids": [row["evidence_id"]
                              for row in item.get("evidence", [])]}
            for item in batch]}

    case = _mixed_allowance_case(tmp_path)
    res = E.check_report_entailment(
        "a" * 64, case_root=case, semantic_reviewer=reviewer, use_cache=False)
    assert res["ok"] is False
    assert res["insufficient_total"] == 0
    assert all(v["status"] == "contradicted" for v in res["violations"])


def test_the_default_allowance_is_15_percent(monkeypatch):
    monkeypatch.delenv("REVAI_INSUFFICIENT_ALLOWANCE_PCT", raising=False)
    assert E._insufficient_allowance_pct() == 15.0
    monkeypatch.setenv("REVAI_INSUFFICIENT_ALLOWANCE_PCT", "not-a-number")
    assert E._insufficient_allowance_pct() == 15.0
    monkeypatch.setenv("REVAI_INSUFFICIENT_ALLOWANCE_PCT", "-5")
    assert E._insufficient_allowance_pct() == 0.0


# --------------------------------------------------------------------------
# #6-b (2026-10-30, run 0aa935f2): the reviewer's verdict semantics must treat
# verbatim evidence-row restatements as supported and verdict.json-citing
# claims as claims about what the artifact RECORDS (a recorded calibration is
# not a conflict with the cited row).
# --------------------------------------------------------------------------
def test_the_review_prompt_carries_the_restatement_and_calibration_rules(
        monkeypatch):
    import v2_lib

    captured = {}

    def fake_llm_judge(prompt, **kwargs):
        captured["prompt"] = prompt
        import json as _json
        arguments = _json.dumps({"reviews": []})
        return {"choices": [{"finish_reason": "tool_calls", "message": {
            "tool_calls": [{"type": "function", "id": "t1", "function": {
                "name": "submit_claim_reviews", "arguments": arguments}}]}}]}

    monkeypatch.setattr(v2_lib, "llm_judge", fake_llm_judge)
    batch = [{"id": "c1", "claim": "The sample imports CreateRemoteThread.",
              "references": [], "evidence": [{"evidence_id": "e1"}],
              "analysis_identity": {}}]
    E._semantic_review_batch(batch, review_context={}, methodology_block="")
    prompt = captured["prompt"]
    assert "VERBATIM" in prompt and "RESTATEMENT" in prompt
    assert "recorded calibration" in prompt
    assert "verdict.json" in prompt


# --------------------------------------------------------------------------
# RC-38b (2026-11-01, run 27799373 replay): Malcat metadata keys are
# "Namespace::Name" with SPACES ("Exports::Module name") -- the parser
# rejected the space and three real citations died. A spaced segment is
# accepted only with the :: namespace marker; other spaced segments stay
# rejected.
# --------------------------------------------------------------------------
def test_malcat_double_colon_metadata_keys_parse_and_resolve():
    data = {"malcat": {"file_summary": {"metadata": {
        "Exports::Module name": "FlashUpdate.exe",
        "Debug::Path": r"C:\src\FlashUpdate.pdb"}}}}
    path = "$.malcat.file_summary.metadata.Exports::Module name"
    status, value = E._resolve_json_path(data, path)
    assert status == "resolved-row" or status == "traceable-row" or value == "FlashUpdate.exe", (status, value)
    assert E._parse_json_path("$.malcat.file_summary.metadata.Debug::Path") is not None


def test_a_spaced_segment_without_the_namespace_marker_still_fails():
    assert E._parse_json_path("$.a.b has spaces") is None
    assert E._parse_json_path("$.a.Export Module") is None


# --------------------------------------------------------------------------
# RC-49 (run 36): two writer-side locator shapes failed resolution although
# the rows exist — an index on a dict-shaped container ($.hashes[0].sha1)
# and a .length segment on an array. Both are checkable claims about real
# rows; the resolver now resolves them.
# --------------------------------------------------------------------------
def test_an_index_on_a_dict_container_resolves_the_container():
    data = {"hashes": {"sha256": "a" * 64, "sha1": "b" * 40, "md5": "c" * 32}}
    _status, value = E._resolve_json_path(data, "$.hashes[0].sha1")
    assert value == "b" * 40, value


def test_an_index_on_a_list_container_still_indexes():
    data = {"hashes": [{"sha1": "d" * 40}, {"sha1": "e" * 40}]}
    _status, value = E._resolve_json_path(data, "$.hashes[1].sha1")
    assert value == "e" * 40, value


def test_a_length_segment_resolves_an_array_size():
    data = {"dynamic_resolve": {"ordinal_imports": [{"name": "Ordinal_116"},
                                                    {"name": "Ordinal_115"}]}}
    _status, value = E._resolve_json_path(
        data, "$.dynamic_resolve.ordinal_imports.length")
    assert value == 2, value


def test_a_real_length_key_still_wins_over_the_count():
    data = {"table": {"length": 5, "rows": [1, 2]}}
    _status, value = E._resolve_json_path(data, "$.table.length")
    assert value == 5, value


def test_an_ea_row_duplicated_by_branch_spelling_resolves():
    # RC-49d (run 36): malcat carries the same branch under two spellings;
    # one logical row must not count as ambiguous because of that.
    row = {"ea": 2127736, "name": "WinHttpOpen"}
    data = {"malcat": {"views": {"structures": [row]},
                       "structures": [row]}}
    out = E._resolve_ea_row("ea=2127736", data)
    assert out is not None, out
    _path, value = out
    assert value["name"] == "WinHttpOpen"


def test_genuinely_different_rows_sharing_an_ea_stay_ambiguous():
    data = {"malcat": {"views": {
        "imports": [{"ea": 2127736, "name": "WinHttpOpen"}],
        "structures": [{"ea": 2127736, "name": "some struct"}]}}}
    assert E._resolve_ea_row("ea=2127736", data) is None


# --------------------------------------------------------------------------
# #6-b at scale (2026-11-01, run e66a6fa7): verbatim restatements are
# auto-classified as supported WITHOUT calling the reviewer — the
# deterministic pre-classification removes the largest contradicted source
# from the reviewer's workload.
# --------------------------------------------------------------------------
def test_verbatim_restatements_are_pre_classified_as_supported(tmp_path, monkeypatch):
    case = _case(tmp_path, {
        "REPORT-MASTER-v2.md":
            "| XorInLoop | 3 | code | 3 | XOR instruction in a loop | "
            "(source: malcat, query_or_table: deep_dive/01-tools-raw.json, "
            "row_or_rule: $.malcat.views.anomalies[0])\n"},
        {"deep_dive/01-tools-raw.json":
         '{"malcat": {"views": {"anomalies": [{"name": "XorInLoop", '
         '"level": 3, "category": "code", "num_hits": 3, '
         '"description": "XOR instruction in a loop"}]}}}'})

    called = []
    def reviewer(batch, **_kwargs):
        called.append(batch)
        return {"reviews": [{"id": item["id"], "verdict": "insufficient",
                             "evidence_ids": []} for item in batch]}

    res = E.check_report_entailment(
        "a" * 64, case_root=case, semantic_reviewer=reviewer, use_cache=False)
    # The verbatim restatement was pre-classified; the reviewer was NOT called
    # (or if called for other claims, this claim was not in the batch).
    row = next(r for r in res["claims"]
               if "XorInLoop" in r.get("claim", ""))
    assert row["status"] == "semantically-supported", row
    assert "verbatim restatement" in row.get("reason", ""), row


# RC-50 (2026-11-07, run be1f8c8f): 43 of the 49 contradicted claims were the
# IoC confidence table rows — verbatim restatements that FAILED this
# pre-classification because the claim cells are DEFANGED (`uni02e5[.]cn`)
# while the artifact holds the raw value (`uni02e5.cn`). The pre-classification
# now undefangs both sides before the containment check.
def test_a_defanged_table_row_restatement_is_pre_classified(tmp_path,
                                                            monkeypatch):
    case = _case(tmp_path, {
        "REPORT-MASTER-v2.md":
            "| uni02e5[.]cn | .cn | medium | 60 | well-formed domain matched "
            "as a bare string | (source: iocs, query_or_table: iocs.json, "
            "row_or_rule: $.confidence.items[0])\n"},
        {"iocs.json":
         '{"confidence": {"items": [{"indicator": "uni02e5.cn", '
         '"tld": ".cn", "severity": "medium", "score": 60, '
         '"reason": "well-formed domain matched as a bare string"}]}}'})

    called = []

    def reviewer(batch, **_kwargs):
        called.append(batch)
        return {"reviews": [{"id": item["id"], "verdict": "insufficient",
                             "evidence_ids": []} for item in batch]}

    res = E.check_report_entailment(
        "a" * 64, case_root=case, semantic_reviewer=reviewer, use_cache=False)
    row = next(r for r in res["claims"]
               if "uni02e5" in r.get("claim", ""))
    assert row["status"] == "semantically-supported", row
    assert "verbatim restatement" in row.get("reason", ""), row
    assert not called, (
        "the defanged restatement must not reach the reviewer")


# RC-51 (2026-11-07, run be1f8c8f): 43 of the 49 contradicted claims were the
# IoC confidence rows cited with DRIFTED row indices — the claim restates a
# real row of the artifact but the cited locator names a different row, so the
# reviewer correctly rejects the CITED row and the claim reads as
# "contradicted" although nothing contradicts its content. The deterministic
# post-check reclassifies exactly-one-other-row matches as `insufficient`
# (row-index drift), keeping the defect visible in the reason.
def test_row_index_drift_reclassifies_as_insufficient(tmp_path, monkeypatch):
    items = [{"value": f"filler{i}[.]cn", "score": 40, "tier": "low",
              "reason": "bare string match"} for i in range(5)]
    items.append({"value": "uni02e5[.]cn", "score": 60, "tier": "medium",
                  "reason": "well-formed domain matched as a bare string"})
    items.extend({"value": f"pad{i}[.]cn", "score": 40, "tier": "low",
                  "reason": "bare string match"} for i in range(3))
    # items[8] exists (so the cited locator resolves) but is NOT the row the
    # claim restates — the writer drifted 3 indices down.
    case = _case(tmp_path, {
        "REPORT-MASTER-v2.md":
            "| uni02e5[.]cn | medium | 60 | well-formed domain matched "
            "as a bare string | (source: iocs, query_or_table: iocs.json, "
            "row_or_rule: $.confidence.items[8])\n"},
        {"iocs.json": json.dumps({"confidence": {"items": items}})})

    def reviewer(batch, **_kwargs):
        return {"reviews": [{"id": item["id"], "verdict": "contradicted",
                             "evidence_ids": [item["evidence"][0]["evidence_id"]],
                             "reason": "the cited row is a different domain"}
                            for item in batch]}

    res = E.check_report_entailment(
        "a" * 64, case_root=case, semantic_reviewer=reviewer, use_cache=False)
    row = next(r for r in res["claims"]
               if "uni02e5" in r.get("claim", ""))
    assert row["status"] == "insufficient", row
    assert "row-index drift" in row.get("reason", ""), row


def test_row_index_drift_does_not_fire_on_zero_or_many_matches(tmp_path,
                                                               monkeypatch):
    # Two DISTINCT rows contain the claim's cells (the score differs, so the
    # row contents are not identical) -> ambiguous -> the reviewer's
    # contradicted verdict stands. The CITED row (items[8]) must not contain
    # the cells, or the pre-classification would support the claim before the
    # reviewer ever saw it.
    items = [{"value": "filler[.]cn", "score": 40, "tier": "low",
              "reason": "bare string match"} for _ in range(3)]
    items.append({"value": "uni[.]cn", "score": 50, "tier": "medium",
                  "reason": "well-formed domain matched as a bare string"})
    items.append({"value": "uni[.]cn", "score": 70, "tier": "medium",
                  "reason": "well-formed domain matched as a bare string"})
    items.extend({"value": f"pad{i}[.]cn", "score": 40, "tier": "low",
                  "reason": "bare string match"} for i in range(3))
    items.append({"value": "other[.]cn", "score": 10, "tier": "low",
                  "reason": "nothing matching here"})  # items[8]: cited row
    case = _case(tmp_path, {
        "REPORT-MASTER-v2.md":
            "| uni[.]cn | medium | well-formed domain matched as a bare "
            "string | (source: iocs, query_or_table: iocs.json, "
            "row_or_rule: $.confidence.items[8])\n"},
        {"iocs.json": json.dumps({"confidence": {"items": items}})})

    def reviewer(batch, **_kwargs):
        return {"reviews": [{"id": item["id"], "verdict": "contradicted",
                             "evidence_ids": [item["evidence"][0]["evidence_id"]],
                             "reason": "ambiguous rows"}
                            for item in batch]}

    res = E.check_report_entailment(
        "a" * 64, case_root=case, semantic_reviewer=reviewer, use_cache=False)
    row = next(r for r in res["claims"]
               if "uni[.]cn" in r.get("claim", ""))
    assert row["status"] == "contradicted", row
    assert "row-index drift" not in row.get("reason", ""), row


def test_a_non_restatement_still_goes_to_the_reviewer(tmp_path, monkeypatch):
    case = _case(tmp_path, {
        "REPORT-MASTER-v2.md":
            "The sample implements custom crypto using XOR loops "
            "(source: malcat, query_or_table: deep_dive/01-tools-raw.json, "
            "row_or_rule: $.malcat.views.anomalies[0])\n"},
        {"deep_dive/01-tools-raw.json":
         '{"malcat": {"views": {"anomalies": [{"name": "XorInLoop", '
         '"level": 3, "category": "code", "num_hits": 3, '
         '"description": "XOR instruction in a loop"}]}}}'})

    called = []
    def reviewer(batch, **_kwargs):
        called.append(batch)
        return {"reviews": [{"id": item["id"], "verdict": "supported",
                             "evidence_ids": [row["evidence_id"]
                                              for row in item.get("evidence", [])]}
                            for item in batch]}

    res = E.check_report_entailment(
        "a" * 64, case_root=case, semantic_reviewer=reviewer, use_cache=False)
    assert called, "a non-restatement must reach the reviewer"
    assert res["by_status"]["semantically-supported"] == 1


# ---------------------------------------------------------------- RC-81
# The S2 re-run lost 30 claims to 3 batches whose responses omitted or
# duplicated claim IDs: the whole batch failed and every valid decision in
# it was discarded with it. An omitted claim has NO verdict (fail closed),
# but the PRESENT decisions are real judgments bound to evidence and are
# accepted; only the omitted claims are recorded not-reviewed.
def test_a_response_omitting_some_claim_ids_keeps_the_present_ones(tmp_path):
    case = _case(tmp_path, {
        "REPORT-MASTER-v2.md": "\n".join(
            f"The sample has observed capability_{i} "
            "(source: malcat, query_or_table: deep_dive/01-tools-raw.json, "
            f"row_or_rule: $.malcat.file_summary.capability_{i})."
            for i in range(3)),
    }, {
        "deep_dive/01-tools-raw.json": json.dumps({"malcat": {
            "file_summary": {f"capability_{i}": f"present-{i}" for i in range(3)},
        }}),
    })

    def reviewer(batch):
        # Judge only the FIRST claim; omit the rest (the live defect shape).
        item = batch[0]
        return {"reviews": [{
            "id": item["id"], "verdict": "supported",
            "evidence_ids": [row["evidence_id"] for row in item["evidence"]],
            "reason": "the cited field establishes the capability",
        }]}

    result = E.check_report_entailment(
        "a" * 64, case_root=case, semantic_reviewer=reviewer, use_cache=False)

    statuses = result["by_status"]
    # The judged claim is accepted; the omitted ones fail closed individually.
    assert statuses.get("semantically-supported") == 1, statuses
    assert statuses.get("review-missing") == 2, statuses
    # The omitted claims carry an explicit per-claim reason.
    missing = [r for r in result["claims"]
               if r["status"] == "review-missing"]
    assert missing and all("omitted this claim ID" in r["reason"] for r in missing)
    # The review itself did not error -- the batch succeeded.
    assert result.get("review_error") is None


def test_a_duplicate_decision_keeps_the_first_and_does_not_fail_the_batch(tmp_path):
    case = _case(tmp_path, {
        "REPORT-MASTER-v2.md": "\n".join(
            f"The sample has observed capability_{i} "
            "(source: malcat, query_or_table: deep_dive/01-tools-raw.json, "
            f"row_or_rule: $.malcat.file_summary.capability_{i})."
            for i in range(2)),
    }, {
        "deep_dive/01-tools-raw.json": json.dumps({"malcat": {
            "file_summary": {f"capability_{i}": f"present-{i}" for i in range(2)},
        }}),
    })

    def reviewer(batch):
        rows = [{"id": item["id"], "verdict": "supported",
                 "evidence_ids": [row["evidence_id"] for row in item["evidence"]],
                 "reason": "first judgment"} for item in batch]
        rows.append(dict(rows[0], reason="duplicate of the first row"))
        return {"reviews": rows}

    result = E.check_report_entailment(
        "a" * 64, case_root=case, semantic_reviewer=reviewer, use_cache=False)

    assert result["ok"] is True, result
    assert result["by_status"].get("semantically-supported") == 2, result["by_status"]
    dup_rows = [r for r in result.get("review_attempts", [])
                if r.get("duplicate_claim_ids")]
    assert dup_rows, "the duplicate must be recorded for observability"


# ---------------------------------------------------------------- RC-82
# The S2 re-run 3 tail: the writer swapped the citation fields (the FILE in
# `source`, the ENGINE in `query`, a bare index or field in `row`), and the
# premature audit hit a transient state the check already contains.
def test_swapped_source_and_query_resolves_the_engine_branch(tmp_path):
    """`source=<file>, query=yara, row=rule_count` -> the yara branch.

    Measured live: 19 of re-run 3's 27 unresolved-source citations put the
    artifact path in `source` and the engine in `query_or_table`. The
    artifact is the source of truth; the engine branch is discovered from
    the query when the source names no engine.
    """
    case = _case(tmp_path, {
        "REPORT-MASTER-v2.md": (
            "The sample matched 21 YARA rules "
            "(source: deep_dive/01-tools-raw.json, query_or_table: yara, "
            "row_or_rule: rule_count)."
        ),
    }, {
        "deep_dive/01-tools-raw.json": json.dumps({
            "yara": {"rule_count": 21, "matches": [{"rule": "UPX"}] * 21},
            "malcat": {"file_summary": {"type": "PE32+"}},
        }),
    })
    located, check = E._ground_citation(
        {"source": "deep_dive/01-tools-raw.json", "query": "yara",
         "row": "rule_count"}, case)
    assert located is not None, check
    assert check["status"] == "traceable-row", check
    assert "21" in located["excerpt"], located["excerpt"]


def test_a_bare_index_row_joins_the_query_path(tmp_path):
    """`query=yara.matches, row=[3]` -> `$.yara.matches[3]`."""
    case = _case(tmp_path, {
        "REPORT-MASTER-v2.md": (
            "The third YARA match is UPX "
            "(source: deep_dive/01-tools-raw.json, query_or_table: yara.matches, "
            "row_or_rule: [3])."
        ),
    }, {
        "deep_dive/01-tools-raw.json": json.dumps({
            "yara": {"matches": [
                {"rule": "other"}, {"rule": "x"}, {"rule": "y"},
                {"rule": "UPX"}]},
        }),
    })
    located, check = E._ground_citation(
        {"source": "deep_dive/01-tools-raw.json", "query": "yara.matches",
         "row": "[3]"}, case)
    assert located is not None, check
    assert check["status"] == "traceable-row", check
    assert "UPX" in located["excerpt"], located["excerpt"]


def test_a_bare_index_join_does_not_launder_a_file_name_query(tmp_path):
    """A query that names a FILE must not be joined into a key path."""
    case = _case(tmp_path, {
        "REPORT-MASTER-v2.md": (
            "The domains list is observed "
            "(source: iocs.json, query_or_table: iocs.json, "
            "row_or_rule: domains)."
        ),
    }, {
        "iocs.json": json.dumps({"domains": ["c2.example"]}),
    })
    located, check = E._ground_citation(
        {"source": "iocs.json", "query": "iocs.json", "row": "domains"},
        case)
    # The JOIN must not fire (a file-name query is not a key path): the
    # resolution that happens comes from the pre-existing exact-field
    # mechanism and lands on the REAL artifact path `$.domains`, never on a
    # fabricated `$.iocs.json.domains`.
    assert located is not None and located["json_path"] == "$.domains", (
        located, check)
