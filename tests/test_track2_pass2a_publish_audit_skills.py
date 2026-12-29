"""Regression tests for Track 2 Pass 2A (Bucket A/B/C publish/audit fixes, YARA/Sigma benign gate & skills)."""
from __future__ import annotations

import json
import sys
import types
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from _layout import resolve  # noqa: E402

_CODE_DIR = resolve("revai/core/tool_manifest.py").parent.parent
if str(_CODE_DIR) not in sys.path:
    sys.path.insert(0, str(_CODE_DIR))


def test_dynamic_absence_claim_skips_negated_meta_statement() -> None:
    from quality.gates import _dynamic_absence_claim

    dyn = {"winre": {"detonation_ran": True}, "emulation": {"ok": False}}
    safe_md = (
        "- **[Assessment]** The authoritative status also prevents an overbroad "
        "statement that dynamic analysis was not performed."
    )
    assert _dynamic_absence_claim(safe_md, dyn) is None

    bad_md = "Dynamic analysis was not performed on this sample."
    assert _dynamic_absence_claim(bad_md, dyn) is not None


def test_ioc_verify_rejects_go_code_symbols_keeps_real_domains() -> None:
    from quality.ioc_verify import verify_claimed_iocs

    md = (
        "The loader invokes context.Co, main.ME, and syscall.Ru during startup, "
        "and beacons to evil-c2.ru and bad[.]co !"
    )
    res = verify_claimed_iocs(md, evidence_text="")
    unverified_domains = {
        x["value"].lower() for x in res["unverified_items"] if x["type"] == "domain"
    }
    assert "context.co" not in unverified_domains
    assert "main.me" not in unverified_domains
    assert "syscall.ru" not in unverified_domains
    assert "evil-c2.ru" in unverified_domains
    assert "bad[.]co" in unverified_domains


def test_infer_publish_verdict_ignores_inline_quoted_prose() -> None:
    from core.evidence_pack import infer_publish_verdict_from_markdown

    md = (
        "# Report\n\n"
        "| Verdict | malicious |\n"
        "| --- | --- |\n\n"
        "A prior note said `\"verdict is suspicious rather than malicious\"`, "
        "which does not govern this run.\n"
    )
    assert infer_publish_verdict_from_markdown(md) == "malicious"


def test_entailment_resolves_malcat_file_summary_aliases() -> None:
    import entailment

    artifact = {
        "malcat": {
            "path": "/opt/samples/foo.exe",
            "file_summary": {"type": "PE", "size": 1234},
            "views": {"analyse_infos": {"CompanyName": "Acme Corp"}},
        }
    }
    assert entailment._resolve_json_path(artifact, "$.malcat.file_summary.path") == (
        "$.malcat.file_summary.path",
        "/opt/samples/foo.exe",
    )
    assert entailment._resolve_json_path(artifact, "$.malcat.file_summary.file_type") == (
        "$.malcat.file_summary.file_type",
        "PE",
    )
    assert entailment._resolve_json_path(
        artifact, "$.malcat.file_summary.metadata.CompanyName"
    ) == ("$.malcat.file_summary.metadata.CompanyName", "Acme Corp")


def test_yara_gen_v2_benign_gate_and_go_asm_junk_filter(tmp_path: Path) -> None:
    import yara_gen_v2 as yg

    elf = tmp_path / "clean.elf"
    elf.write_bytes(b"\x7fELF" + b"\x00" * 64)
    strings = [
        "# are permitted provided the copyright notice and this notice are preserved.",
        "STICKY_OTHER_WRITABLE 30;42 # dir that is sticky and other-writable (+t,o+w)",
    ]
    yar = yg.build_yara_rule(
        "GNU coreutils utility (likely an ls-like filesystem listing tool)",
        "a" * 64,
        strings,
        sample_path=elf,
        verdict_label="suspicious",
    )
    assert 'quality = "stub"' in yar
    assert 'severity = "informational"' in yar
    assert "false" in yar
    assert "copyright notice" not in yar

    sigma = yg.build_sigma_rule(
        "GNU coreutils utility (likely an ls-like filesystem listing tool)",
        "a" * 64,
        strings,
        verdict_label="suspicious",
        is_elf=True,
    )
    assert "status: unsupported" in sigma
    assert "product: linux" in sigma
    assert "product: windows" not in sigma
    assert "copyright notice" not in sigma

    # artifact_gen not_applicable also triggers benign stub gate
    case_p = tmp_path / "case"
    case_p.mkdir()
    (case_p / "artifact_gen.json").write_text(
        json.dumps({"status": "not_applicable"}), encoding="utf-8"
    )
    assert yg._is_benign_control("suspicious", "unknown", case_path=case_p) is True

    # Go runtime/asm junk strings excluded from YARA selection
    go_junk = [
        "runtime.H9",
        "debugCal",
        "B.symtab",
        "8\\??\\t=H",
        "error: H",
        "license.dat",
        "advanced-loader/go-loader-expert/loader",
    ]
    kept = yg.distinctive_strings(go_junk)
    assert "runtime.H9" not in kept
    assert "debugCal" not in kept
    assert "B.symtab" not in kept
    assert "license.dat" in kept
    assert "advanced-loader/go-loader-expert/loader" in kept


def test_yara_scan_nonfatal_compile_errors_when_many_rules_compile(tmp_path: Path) -> None:
    import core.tool_manifest as tm

    rules = []
    for i in range(105):
        rf = tmp_path / f"r{i}.yar"
        rf.write_text(f"rule r{i} {{ condition: false }}\n", encoding="utf-8")
        rules.append(str(rf))
    for i in range(3):
        bf = tmp_path / f"bad{i}.yar"
        bf.write_text("bad androguard rule", encoding="utf-8")
        rules.append(str(bf))
    sample = tmp_path / "s.elf"
    sample.write_bytes(b"\x7fELF" + b"\x00" * 64)

    class _FakeCompiler:
        def enable_includes(self, _v):
            pass

        def add_source(self, src, origin=""):
            if "bad androguard" in src:
                raise ValueError("unknown module 'androguard'")

        def build(self):
            return object()

    class _FakeScanner:
        def __init__(self, _r):
            pass

        def set_timeout(self, _t):
            pass

        def scan_file(self, _p):
            return SimpleNamespace(matching_rules=[])

    fake_yx = types.ModuleType("yara_x")
    fake_yx.Compiler = _FakeCompiler
    fake_yx.Scanner = _FakeScanner
    tm._YARA_RULES_CACHE.clear()
    with patch.dict(sys.modules, {"yara_x": fake_yx}), patch.object(
        tm, "_detect_format_for_tools", return_value="elf"
    ):
        res = tm.yara_scan(str(sample), rules_glob=str(tmp_path / "*.yar"))
    tm._YARA_RULES_CACHE.clear()
    assert res["rules_compiled"] == 105
    assert res["skipped_incompatible_rules"] == 3
    assert "incomplete" not in res
    assert "compile_errors" not in res


def test_updated_skills_and_load_skill_dedup() -> None:
    import agentic_langgraph as lg
    import skills

    gh_body = skills.load_skill("ghidra-sql-recipes")["body"]
    assert "ida_decompile" in gh_body and "pseudocode" in gh_body
    assert "call_edges" in gh_body

    up_body = skills.load_skill("unpack-and-verify")["body"]
    assert "payload_feedback" in up_body and "payload_sql" in up_body

    ob_body = skills.load_skill("obfuscation-recognition")["body"]
    assert "angr" in ob_body and "CFGFast" in ob_body

    vc_body = skills.load_skill("verdict-calibration")["body"]
    assert "coreutils" in vc_body and "benign" in vc_body

    rm_body = skills.load_skill("report-evidence-methodology")["body"]
    assert "file_summary" in rm_body and "file_type" in rm_body

    # Session-scoped deduplication in agentic_langgraph tool wrapper
    calls = []

    class _Reg:
        def __init__(self):
            self.tools = {"load_skill": lambda a, s: {"skill": a["skill"], "body": "BIG" * 200}}

        def call(self, name, args, _session):
            calls.append((name, args))
            return self.tools[name](args, _session)

    history = []
    findings = {}
    disc = {"state": {"calls": 0, "redundant": 0, "seen": set()}}
    tools = lg._build_lc_tools(_Reg(), {}, history, findings, 4000, discipline=disc)
    ls_tool = next(t for t in tools if t.name == "load_skill")
    first = ls_tool.invoke({"skill": "re-methodology"})
    second = ls_tool.invoke({"skill": "re-methodology"})
    assert "BIG" in first
    assert "already_loaded=true" in second
    assert len(calls) == 1
