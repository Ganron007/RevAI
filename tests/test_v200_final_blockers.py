"""Regression tests for the v2.0.0 Final 5 Audit Blockers (RevAI)."""
from __future__ import annotations

import importlib
import json
import struct
import sys
from pathlib import Path

from _layout import ROOT, resolve

REVAI_CODE = resolve("revai/v2_lib.py").parent
for _p in (str(ROOT), str(REVAI_CODE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)


def _import_core(name: str):
    try:
        return importlib.import_module(f"revai.core.{name}")
    except ModuleNotFoundError:
        return importlib.import_module(f"core.{name}")


def _make_fake_signed_pe_with_xor_overlay(key: int = 0xC5) -> bytes:
    buf = bytearray(0x400)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", buf, 0x86, 1)       # NumberOfSections
    struct.pack_into("<H", buf, 0x94, 0xE0)    # SizeOfOptionalHeader (PE32)
    opt = 0x98
    struct.pack_into("<H", buf, opt, 0x10B)    # PE32 magic
    # Security data directory at opt + 96 + 32
    struct.pack_into("<II", buf, opt + 96 + 32, 0x400, 0x200)
    # Section header at opt + 0xE0
    sec = opt + 0xE0
    struct.pack_into("<II", buf, sec + 16, 0x200, 0x200)  # raw_size=0x200, raw_ptr=0x200
    # Append fake Authenticode cert blob (0x200 bytes)
    buf.extend(b"\x30\x82" + b"\xAA" * 0x1FE)
    # Append XOR-encoded embedded PE (> 1 KB)
    embedded = bytearray(0x800)
    embedded[0:2] = b"MZ"
    embedded[0x4E:0x4E + 39] = b"!This program cannot be run in DOS mode"
    buf.extend(bytes(b ^ key for b in embedded))
    return bytes(buf)


def test_blocker2_iocs_and_yara_filter_invalid_ip_pki_asn1_and_opcodes():
    import iocs as iocs_mod
    import yara_gen_v2 as yg

    assert iocs_mod._valid_ip("4.39.410.14") is False
    assert iocs_mod._valid_ip("6.0.0.0") is False
    assert iocs_mod._valid_ip("1.0.0.0") is False
    assert iocs_mod._valid_ip("192.0.2.123") is True
    assert iocs_mod._strip_asn1_url_tail("http://whale.naver.com0") == "http://whale.naver.com"
    assert iocs_mod._strip_asn1_url_tail("http://ocsp.digicert.com0A") == "http://ocsp.digicert.com"

    extracted = iocs_mod.extract_iocs(
        b"4.39.410.14 6.0.0.0 192.0.2.123 http://ocsp.digicert.com0A "
        b"http://wecan.hasthe.technology/upload x2.c.lencr.org"
    )
    assert extracted["ips"] == ["192[.]0[.]2[.]123"]
    assert all("digicert" not in u for u in extracted["urls"])
    assert any("wecan[.]hasthe[.]technology/upload" in u for u in extracted["urls"])
    assert all("lencr.org" not in d for d in extracted["domains"])

    assert yg.is_generic_rule_string("VSQRPh 0") is True
    assert yg.is_generic_rule_string("QQj jg.F") is True
    assert yg.is_generic_rule_string("http://ocsp.digicert.com0A") is True
    assert yg.is_generic_rule_string("x1.c.lencr.org") is True
    assert yg.is_generic_rule_string("rifaien2-%s.exe") is False


def test_blocker4_decoder_verify_detects_post_cert_xor_c5_pe_overlay(tmp_path):
    import decoder_verify as dv

    sample = tmp_path / "trojan_whale.exe"
    sample.write_bytes(_make_fake_signed_pe_with_xor_overlay(0xC5))
    case = tmp_path / "case"
    case.mkdir()
    (case / "execution-context.json").write_text(json.dumps({"sample_path": str(sample)}), encoding="utf-8")

    res = dv.run_for_case("a" * 64, case_dir=case)
    assert res["ok"] is True
    rec = res["result"]
    assert rec["verified"] is True
    assert rec["algorithm"] == "xor"
    assert rec["key_hex"] == "c5"
    assert rec["post_cert_overlay"] is True
    assert rec["auto_detected"] is True
    assert (case / "verified_decodings.json").is_file()


def test_blocker4_sanitize_markdown_normalizes_table_pipe_counts():
    sanitize_report_markdown = _import_core("evidence_pack").sanitize_report_markdown

    raw = (
        "| Col A | Col B | Col C |\n"
        "| --- | --- |\n"
        "| val1 | val2\n"
    )
    out = sanitize_report_markdown(raw)
    lines = [ln for ln in out.splitlines() if ln.startswith("|")]
    assert len(lines) == 3
    assert len({ln.count("|") for ln in lines}) == 1


def test_blocker5_deploy_sh_removes_stale_dot_revai_commit():
    p = resolve("scripts/deploy.sh")
    if not p.is_file():
        import pytest
        pytest.skip("flat deployed layout has no scripts/deploy.sh")
    txt = p.read_text(encoding="utf-8")
    assert "rm -f /opt/scripts/.revai_commit" in txt
