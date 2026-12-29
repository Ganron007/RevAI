"""Regression tests for Track 1 Pass 1B (tool parsers, noise filters & TOOL_CARDS)."""
from __future__ import annotations

import json
import struct
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from _layout import resolve  # noqa: E402

_CODE_DIR = resolve("revai/core/tool_manifest.py").parent.parent
if str(_CODE_DIR) not in sys.path:
    sys.path.insert(0, str(_CODE_DIR))


def test_lief_unsigned_pe_reports_signed_false(tmp_path: Path) -> None:
    import core.tool_manifest as tm

    sample = tmp_path / "unsigned.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 64)

    class _FakeBinary:
        format = SimpleNamespace(name="PE")
        sections = []
        imports = [SimpleNamespace(name="KERNEL32.dll", library=None, entries=[1, 2, 3])]
        exported_functions = []
        overlay = []
        tls = None
        signatures = []
        has_nx = True
        is_pie = False
        resources = []
        entrypoint = 0x1000
        imagebase = 0x400000

        def imphash(self):
            return "deadbeef"

        def verify_signature(self):
            raise AssertionError("verify_signature must not be called when signatures is empty")

    fake_lief = SimpleNamespace(parse=lambda _p: _FakeBinary())
    with patch.dict(sys.modules, {"lief": fake_lief}):
        res = tm.lief_analyze(str(sample))
    assert res["lief_ok"] is True
    assert res["authenticode"]["signed"] is False
    assert res["imported_function_count"] == 3
    assert res["has_nx"] is True
    assert res["is_pie"] is False


def test_findcrypt_parses_real_ghidra_format(tmp_path: Path) -> None:
    import core.tool_manifest as tm

    sample = tmp_path / "s.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 64)
    fake_out = (
        "Loaded 124 signatures\n"
        "AES_Sbox (FUN_00401000) -> 00402000\n"
        "RC4 -> 0x403000\n"
    )
    fake_proc = SimpleNamespace(returncode=0, stdout=fake_out, stderr="")
    with patch.object(tm.os.path, "isfile", return_value=True), patch.object(
        tm, "run_process_group", return_value=fake_proc
    ):
        res = tm.findcrypt_headless(str(sample))
    assert res["findcrypt_ok"] is True
    assert res["crypto_count"] == 2
    assert res["crypto_found"][0]["algorithm"] == "AES_Sbox"
    assert res["crypto_found"][0]["function"] == "FUN_00401000"
    assert res["crypto_found"][1]["address"] == "0x403000"


def test_mitigations_positive_aslr_and_cfg_notes() -> None:
    import mitigations
    import pe as pe_mod

    fake_pe = SimpleNamespace(
        dll_characteristics=0x0040 | 0x4000,  # DYNAMIC_BASE | GUARD_CF
        sections=[SimpleNamespace(name=".reloc")],
        guard_cf_table_rva=0x2000,
        guard_cf_table_size=16,
        imports=[],
    )
    with patch.object(pe_mod, "PE", SimpleNamespace):
        rep = mitigations._analyze_pe(fake_pe)
    by_name = {f["name"]: f for f in rep["findings"]}
    assert by_name["Address Space Layout Randomization"]["present"] is True
    assert "claim only" not in by_name["Address Space Layout Randomization"]["note"].lower()
    assert by_name["Control Flow Guard"]["present"] is True
    assert "claim only" not in by_name["Control Flow Guard"]["note"].lower()


def test_elf_parser_reads_entry_from_offset_24_and_wide_readelf(tmp_path: Path) -> None:
    import core.tool_manifest as tm
    import elf as elf_mod

    # Minimal ELF64 LSB binary with e_entry = 0x6d30 at offset 24
    e64 = bytearray(64)
    e64[0:4] = b"\x7fELF"
    e64[4] = 2  # ELFCLASS64
    e64[5] = 1  # ELFDATA2LSB
    struct.pack_into("<HH", e64, 16, 3, 0x3E)
    struct.pack_into("<I", e64, 20, 1)  # e_version = 1 (old bug read this!)
    struct.pack_into("<Q", e64, 24, 0x6D30)
    struct.pack_into("<QQ", e64, 32, 0, 0)
    struct.pack_into("<IHHHHHH", e64, 48, 0, 64, 56, 0, 64, 0, 0)
    p64 = tmp_path / "t64.elf"
    p64.write_bytes(bytes(e64))
    assert elf_mod.parse_elf(p64).entry_point == 0x6D30

    # Minimal ELF32 LSB binary with e_entry = 0x8048164 at offset 24
    e32 = bytearray(52)
    e32[0:4] = b"\x7fELF"
    e32[4] = 1  # ELFCLASS32
    e32[5] = 1
    struct.pack_into("<HH", e32, 16, 2, 3)
    struct.pack_into("<I", e32, 20, 1)
    struct.pack_into("<I", e32, 24, 0x8048164)
    struct.pack_into("<II", e32, 28, 0, 0)
    struct.pack_into("<IHHHHHH", e32, 36, 0, 52, 32, 0, 40, 0, 0)
    p32 = tmp_path / "t32.elf"
    p32.write_bytes(bytes(e32))
    assert elf_mod.parse_elf(p32).entry_point == 0x8048164

    # elf_analyze uses -SW / -sW and parses 64-bit single-line sections
    wide_sec = (
        "  [ 1] .interp           PROGBITS        0000000000000318 000318 00001c 00   A  0   0  1\n"
        "  [ 2] .note.gnu.property NOTE           0000000000000338 000338 000030 00   A  0   0  8\n"
    )
    seen_cmds: list[list[str]] = []

    def fake_run(cmd, **_kw):
        seen_cmds.append(cmd)
        if "-SW" in cmd:
            return SimpleNamespace(returncode=0, stdout=wide_sec, stderr="")
        if "-sW" in cmd:
            return SimpleNamespace(returncode=0, stdout="   1: 0000000000006d30 16 FUNC GLOBAL DEFAULT 14 main_entry\n", stderr="")
        if "-h" in cmd:
            return SimpleNamespace(returncode=0, stdout="  Class: ELF64\n  Machine: Advanced Micro Devices X86-64\n  Entry point address: 0x6d30\n", stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    with patch.object(tm, "run_process_group", side_effect=fake_run):
        res = tm.elf_analyze(str(p64))
    assert any("-SW" in c for c in seen_cmds)
    assert any("-sW" in c for c in seen_cmds)
    assert len(res["sections"]) == 2
    assert res["sections"][1]["name"] == ".note.gnu.property"
    assert "[...]" not in res["sections"][1]["name"]


def test_xor_filters_key_00_and_decouples_ok(tmp_path: Path) -> None:
    import core.tool_manifest as tm

    sample = tmp_path / "plain.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 64)
    fake_proc = SimpleNamespace(
        returncode=0,
        stdout="Found XOR 00 position 0000004D: This program cannot be run in DOS mode.\n",
        stderr="",
    )
    with patch.object(tm, "run_process_group", return_value=fake_proc):
        res = tm.xor_string_search(str(sample))
    assert res["xorsearch_ok"] is True
    assert res["candidates"] == []


def test_capa_card_formats_dict_attack_and_fixes_t1027_label() -> None:
    import core.report_defs as rd

    card = rd._capa_to_card({
        "engine": "malcat-capa",
        "rule_count": 3,
        "top_rules": [
            {
                "name": "encode data using XOR",
                "attack": [{"id": "T1027.002", "technique": "Indicator Removal from Tools"}],
                "mbc": [],
            }
        ],
    })
    assert "{'parts'" not in card
    assert "Indicator Removal from Tools" not in card
    assert "T1027.002 Obfuscated Files or Information" in card
    assert "engine=malcat-capa" in card
    assert "2 omitted" in card


def test_yara_noise_filter_and_floss_xml_filter() -> None:
    import core.tool_manifest as tm

    assert tm._filter_yara_match("domain", [{"offset": 0, "length": 2}], "pe") is False
    assert tm._filter_yara_match("contains_base64", [{"offset": 1, "length": 4}], "elf") is False
    assert tm._filter_yara_match("maldoc_getEIP_method_1", [{"offset": 500, "length": 12}], "elf") is False
    assert tm._filter_yara_match("APT_CustomBeacon", [{"offset": 100, "length": 16}], "pe") is True

    floss_data = {
        "strings": {
            "static_strings": [
                {"string": "http://ns.adobe.com/xap/1.0/"},
                {"string": "http://evil-c2.invalid/gate"},
                {"string": "x:xmpmeta xmlns:x='adobe:ns:meta/'"},
            ]
        }
    }
    sample, _per_cat, _total, _stats = tm._collect_floss_strings(floss_data, max_strings=20)
    assert "http://evil-c2.invalid/gate" in sample
    assert all("ns.adobe.com" not in s for s in sample)
    assert all("x:xmpmeta" not in s for s in sample)


def test_iocs_filters_noise_domains_and_mangled_emails() -> None:
    import iocs as iocs_mod

    raw = (
        b"http://www.gnu.org/software/coreutils/ "
        b"http://wiki.xiph.org/index.php "
        b"eam_ack_ranges@1net.reliable.strrict "
        b"http://evil-beacon.example.net/c2 "
    )
    found = iocs_mod.extract_iocs(raw)
    assert all("gnu" not in u for u in found["urls"])
    assert all("xiph" not in u for u in found["urls"])
    assert any("evil-beacon" in u for u in found["urls"])
    assert found["emails"] == []


def test_goresym_and_rift_static_fallback(tmp_path: Path) -> None:
    import core.tool_manifest as tm

    go_bin = tmp_path / "g.exe"
    go_bin.write_bytes(b"MZ" + b"\x00" * 64 + b".gopclntab" + b"\x00" * 64)
    raw_gs = json.dumps({
        "Version": "1.20.14",
        "Arch": "amd64",
        "OS": "windows",
        "BuildId": "abc",
        "BuildInfo": {"GoVersion": "go1.20.14", "Path": "loader/cmd", "Main": {"Path": "loader"}},
        "UserFunctions": [{"FullName": "main.isSandbox", "Start": 0x4BC5A0, "End": 0x4BC6AB}],
        "StdFunctions": [],
    })
    with patch.object(tm.os.path, "isfile", return_value=True), patch.object(
        tm, "run_process_group", return_value=SimpleNamespace(returncode=0, stdout=raw_gs, stderr="")
    ):
        gs = tm.goresym_analyze(str(go_bin))
    assert gs["goresym_ok"] is True
    assert gs["goversion"] == "1.20.14"
    assert gs["build_path"] == "loader/cmd"
    assert gs["user_functions"][0]["addr"] == hex(0x4BC5A0)

    rust_bin = tmp_path / "r.exe"
    commit = "a1b2c3d4" * 5
    rust_bin.write_bytes(
        b"MZ" + b"/rustc/" + commit.encode() + b"/library/core/src/panicking.rs\x00"
        + b".cargo\\registry\\src\\index.crates.io-123\\tokio-1.36.0\\src\\lib.rs\x00"
    )
    with patch.object(tm, "run_process_group", return_value=SimpleNamespace(returncode=0, stdout="", stderr="")):
        rf = tm.rift_analyze(str(rust_bin))
    assert rf["rift_ok"] is True
    assert rf["is_rust"] is True
    assert rf["commit_hash"] == commit
    assert "tokio-1.36.0" in rf["crates"]


def test_olevba_pdfid_and_doc_triage_fixes(tmp_path: Path) -> None:
    import core.report_defs as rd
    import core.tool_manifest as tm
    import doc_triage_v2 as dt2

    # olevba FILEPASS + hidden XLM sheet must NOT say "(no macros)"
    ole_p = tmp_path / "xlm.xls"
    ole_p.write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 64)
    ov_out = (
        "VBA MACRO xlm_macro.txt\n"
        "' Warning: FILEPASS record found, file is password protected\n"
        "' 0085 14 BOUNDSHEET : Sheet Information - worksheet, hidden - Sheet\n"
    )
    with patch.object(tm, "run_process_group", return_value=SimpleNamespace(returncode=0, stdout=ov_out, stderr="")):
        ov = tm.olevba_analyze(str(ole_p))
    assert ov["has_filepass"] is True
    assert ov["has_xlm_macro"] is True
    assert len(ov["hidden_sheets"]) == 1
    ov_card = rd._olevba_to_card(ov)
    assert "no macros" not in ov_card.lower()
    assert "FILEPASS" in ov_card

    # pdfid 0.2.10 whitespace counts: clean PDF vs suspicious PDF
    pdf_p = tmp_path / "t.pdf"
    pdf_p.write_bytes(b"%PDF-1.4\n")
    clean_pdfid = "PDFiD 0.2.10 t.pdf\n obj 52\n /Page 3\n /JS 0\n /OpenAction 0\n /Launch 0\n /EmbeddedFile 0\n /XFA 0\n"
    susp_pdfid = "PDFiD 0.2.10 t.pdf\n obj 52\n /Page 3\n /JS 2\n /OpenAction 1\n /Launch 0\n /EmbeddedFile 0\n /XFA 0\n"
    with patch.object(tm.shutil, "which", return_value="/usr/local/bin/pdfid.py"), patch.object(
        tm, "run_process_group", return_value=SimpleNamespace(returncode=0, stdout=clean_pdfid, stderr="")
    ):
        pi_clean = tm.pdfid_analyze(str(pdf_p))
    assert pi_clean["suspicious_elements"] == {"/Page": 3}
    assert pi_clean["is_suspicious"] is False

    with patch.object(tm.shutil, "which", return_value="/usr/local/bin/pdfid.py"), patch.object(
        tm, "run_process_group", return_value=SimpleNamespace(returncode=0, stdout=susp_pdfid, stderr="")
    ):
        pi_susp = tm.pdfid_analyze(str(pdf_p))
    assert pi_susp["is_suspicious"] is True
    assert "JavaScript" in pi_susp["flags"]
    assert "JS+OpenAction" in pi_susp["flags"]

    # doc_triage_v2.triage_pdf must NOT false-positive on /JS 0
    with patch.object(dt2, "run_cmd", side_effect=[
        {"ok": True, "skipped": False, "stdout": clean_pdfid},
        {"ok": True, "skipped": False, "stdout": ""},
    ]):
        tr = dt2.triage_pdf(pdf_p)
    assert tr["flags"]["has_javascript"] is False
    assert tr["flags"]["has_openaction"] is False
    assert tr["flags"]["has_launch"] is False
    assert tr["flags"]["has_embedded_file"] is False
    assert tr["flags"]["has_xfa"] is False


def test_speakeasy_parses_v3_json_string(tmp_path: Path) -> None:
    import core.tool_manifest as tm

    pe_p = tmp_path / "m.exe"
    pe_p.write_bytes(b"MZ" + b"\x00" * 64)
    fake_v3 = json.dumps({
        "report_version": "1.1.0",
        "arch": "x86",
        "file_type": "pe",
        "image_base": "0x400000",
        "runs": [{
            "start_addr": "0x401000",
            "apis": [{"api_name": "kernel32.VirtualAlloc"}],
            "file_access": [{"path": "C:\\tmp.bin"}],
        }],
        "errors": [],
        "strings": ["http://example.invalid"],
    })
    fake_se_mod = SimpleNamespace(
        Speakeasy=lambda: SimpleNamespace(
            load_module=lambda _p: "mod",
            run_module=lambda _m: None,
            get_json_report=lambda: fake_v3,
        )
    )

    def fake_run(cmd, **_kw):
        # Execute the generated inline script against our fake speakeasy module
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with patch.dict(sys.modules, {"speakeasy": fake_se_mod}), redirect_stdout(buf):
            exec(compile(cmd[2], "<speakeasy_test>", "exec"), {})
        return SimpleNamespace(returncode=0, stdout=buf.getvalue(), stderr="")

    with patch.object(tm, "_detect_format_for_tools", return_value="pe"), patch.object(
        tm, "run_process_group", side_effect=fake_run
    ):
        res = tm.speakeasy_emulate(str(pe_p))
    assert res["speakeasy_ok"] is True
    assert res["module_base"] == "0x400000"
    assert res["entry_point"] == "0x401000"
    assert res["api_calls"][0]["api_name"] == "kernel32.VirtualAlloc"
    assert res["strings"] == ["http://example.invalid"]


def test_evidence_assembler_cards_and_r2_dotnet_polish() -> None:
    import core.report_defs as rd

    asm = rd.EvidenceAssembler(budget_chars=50000)
    valid = {
        "lief": {"lief_ok": True, "format": "PE", "imported_function_count": 10, "import_count": 2, "authenticode": {"signed": False}},
        "diec": {"diec_ok": True, "detected": True, "detects": [{"string": "Compiler: MSVC(19.36)"}]},
        "findcrypt": {"findcrypt_ok": True, "crypto_found": [{"algorithm": "AES", "address": "0x401000"}]},
        "ilspy": {"ilspy_ok": True, "decompiled_length": 500, "classes": ["Loader"], "ilspy_stdout": "class Loader {}"},
        "goresym": {"is_go": True, "goversion": "1.20.14", "user_function_count": 1, "user_functions": [{"name": "main.isSandbox", "addr": "0x4bc5a0"}]},
        "rift": {"is_rust": True, "rust_version": "1.76.0", "crate_count": 1, "crates": ["tokio"]},
        "pycdc": {"pycdc_ok": True, "decompiled_length": 20, "pycdc_stdout": "print('hi')"},
        "elf": {"elf_ok": True, "elf_class": "ELF64", "machine": "x86-64", "entrypoint": "0x6d30", "sections": [{"name": ".text"}], "symbol_count": 5, "dynamic_export_count": 1},
        "pdfid": {"pdfid_ok": True, "flags": ["JavaScript"], "suspicious_elements": {"/JS": 2}},
        "shellcode": {"shellcode_ok": True, "shellcode_section": ".rwx", "step_count": 42, "scdbg_stdout": "Stepcount 42"},
        "speakeasy": {"speakeasy_ok": True, "module_base": "0x400000", "entry_point": "0x401000", "api_calls": [{"api_name": "VirtualAlloc"}]},
        "frida_probe": {"frida_available": True, "frida_version": "17.32.3", "pe_probe": {"hook_candidates": ["KERNEL32.DLL!CreateFileW"]}},
    }
    for k, v in valid.items():
        assert k in asm.TOOL_CARDS
        assert asm.TOOL_CARDS[k](v).strip() != "", f"{k} card must be non-empty"
        assert asm.TOOL_CARDS[k]({"skipped": True}) == "", f"{k} card must be empty when skipped"

    # Empty revai_tools_audit must render empty string (no blank header)
    assert asm.TOOL_CARDS["revai_tools_audit"]({"format": "pe", "findings": []}) == ""

    # r2 card uses ```asm fence for pdf (disasm)
    r2_card = rd._r2_to_card({"engine": "pdf (disasm)", "disassembly": {"0x401000": "mov eax, ebx"}})
    assert "```asm" in r2_card
    assert "```c" not in r2_card

    # dotnet card says "chars" (not "lines") and skips boilerplate header
    dn_card = rd._dotnet_to_card({
        "is_dotnet": True,
        "il_total_lines": 500,
        "il_excerpt": ".assembly extern mscorlib {}\n.class public Foo {\n  .method void Bar() {}\n}",
    })
    assert "first 2000 chars of 500 lines" in dn_card
    assert ".assembly extern mscorlib" not in dn_card
    assert ".class public Foo" in dn_card


def test_speakeasy_dict_typed_strings_and_nonempty_card(tmp_path: Path) -> None:
    import core.report_defs as rd
    import core.tool_manifest as tm

    pe_p = tmp_path / "sample.exe"
    pe_p.write_bytes(b"MZ" + b"\x00" * 64)
    fake_json = json.dumps({
        "report_version": "3.0",
        "image_base": "0x400000",
        "runs": [{"start_addr": "0x401000", "apis": [{"api_name": "kernel32.VirtualAlloc"}]}],
        "strings": {
            "ansi": ["cmd.exe /c whoami", {"value": "http://example.invalid/gate"}],
            "unicode": ["C:\\\\temp\\\\drop.bin", "cmd.exe /c whoami"],
        },
        "errors": {"fault": "invalid_read at 0x402a3b"},
    })

    def _fake_exec(cmd, **_kw):
        import types
        script = cmd[2]
        fake_mod = types.ModuleType("speakeasy")

        class _SE:
            def load_module(self, _p):
                return object()

            def run_module(self, _m):
                return None

            def get_json_report(self):
                return fake_json

        fake_mod.Speakeasy = _SE
        import io, contextlib
        buf = io.StringIO()
        with patch.dict(sys.modules, {"speakeasy": fake_mod}), contextlib.redirect_stdout(buf):
            exec(compile(script, "<speakeasy>", "exec"), {})
        return SimpleNamespace(returncode=0, stdout=buf.getvalue(), stderr="")

    with patch.object(tm, "_detect_format_for_tools", return_value="pe"), patch.object(
        tm, "run_process_group", side_effect=_fake_exec
    ):
        res = tm.speakeasy_emulate(str(pe_p))
    assert res["speakeasy_ok"] is True
    assert "cmd.exe /c whoami" in res["strings"]
    assert "http://example.invalid/gate" in res["strings"]
    assert res["strings"].count("cmd.exe /c whoami") == 1
    assert isinstance(res["errors"], list) and len(res["errors"]) == 1
    card = rd._speakeasy_to_card(res)
    assert "Speakeasy emulation" in card
    assert "VirtualAlloc" in card


def test_deploy_manifest_maps_deobfuscation() -> None:
    manifest = json.loads(resolve("deploy-manifest.json").read_text(encoding="utf-8"))
    matches = [
        m for m in manifest.get("mappings", [])
        if m.get("src") == "extensions/deobfuscation" and m.get("dst") == "/opt/revai/deobfuscation"
    ]
    assert len(matches) == 1
    assert matches[0].get("prune") is False
    excl = set(matches[0].get("exclude") or [])
    assert "__pycache__" in excl and "*.pyc" in excl


def test_ilspy_extracts_dllimport_pinvoke_methods(tmp_path: Path) -> None:
    import core.report_defs as rd
    import core.tool_manifest as tm

    cs_sample = """
namespace NexusDispatch.Setup {
    internal static class AudioDevices {
        [DllImport("winmm.dll")]
        public static extern int waveInGetNumDevs();

        [DllImport("winmm.dll", CharSet = CharSet.Unicode)]
        public static extern uint waveInGetDevCapsW(
            IntPtr uDeviceID,
            out WAVEINCAPSW pwvc,
            uint cbwvc);
    }
}
"""
    asm = tmp_path / "app.exe"
    asm.write_bytes(b"MZ" + b"\x00" * 64)
    fake_proc = SimpleNamespace(returncode=0, stdout=cs_sample, stderr="")
    with patch.object(tm, "run_process_group", return_value=fake_proc):
        res = tm.ilspy_decompile(str(asm))
    assert res["ilspy_ok"] is True
    assert "winmm.dll!waveInGetNumDevs" in res["pinvoke_methods"]
    assert "winmm.dll!waveInGetDevCapsW" in res["pinvoke_methods"]
    card = rd._ilspy_to_card(res)
    assert "P/Invoke:" in card and "waveInGetNumDevs" in card


def test_yara_demotes_mid_binary_generic_informational_rules(tmp_path: Path) -> None:
    import types
    import core.tool_manifest as tm

    rule_file = tmp_path / "dummy.yar"
    rule_file.write_text("rule r { condition: false }\n", encoding="utf-8")
    bin_file = tmp_path / "ls.elf"
    bin_file.write_bytes(b"\x7fELF" + b"\x00" * 64)

    class _Match:
        def __init__(self, off, ln):
            self.offset = off
            self.length = ln
            self.xor_key = None

    class _Pat:
        def __init__(self, pid, off, ln):
            self.identifier = pid
            self.matches = [_Match(off, ln)]

    class _MR:
        def __init__(self, ident, pid, off, ln):
            self.identifier = ident
            self.patterns = [_Pat(pid, off, ln)]

    class _FakeRules:
        pass

    class _FakeCompiler:
        def enable_includes(self, _v):
            pass

        def add_source(self, _s, origin=""):
            pass

        def build(self):
            return _FakeRules()

    class _FakeScanner:
        def __init__(self, _r):
            pass

        def set_timeout(self, _t):
            pass

        def scan_file(self, _p):
            return SimpleNamespace(matching_rules=[
                _MR("contains_base64", "$a", 4906, 12),
                _MR("url", "$url_regex", 109157, 52),
                _MR("UPX_real", "$upx", 512, 16),
            ])

    fake_yx = types.ModuleType("yara_x")
    fake_yx.Compiler = _FakeCompiler
    fake_yx.Scanner = _FakeScanner
    tm._YARA_RULES_CACHE.clear()
    with patch.dict(sys.modules, {"yara_x": fake_yx}), patch.object(
        tm, "_detect_format_for_tools", return_value="elf"
    ):
        res = tm.yara_scan(str(bin_file), rules_glob=str(rule_file))
    tm._YARA_RULES_CACHE.clear()
    assert [m["rule"] for m in res["matches"]] == ["UPX_real"]
    assert res["rule_count"] == 1
    info_rules = {m["rule"] for m in res["informational_matches"]}
    assert info_rules == {"contains_base64", "url"}


def test_iocs_crates_iec_and_malcat_skips_hex_tables() -> None:
    import core.tool_manifest as tm
    import iocs as iocs_mod

    raw = (
        b"https://index.crates.io/api/v1 "
        b"http://www.iec.ch/schema "
        b"evil-c2.example.invalid "
        b"http://bad-host.test/beacon"
    )
    extracted = iocs_mod.extract_iocs(raw)
    blob = json.dumps(extracted).lower()
    assert "crates" not in blob
    assert "iec" not in blob
    assert "bad-host" in blob

    card = tm._malcat_to_card({
        "file_summary": {"type": "PE"},
        "views": {
            "strings": [
                {"summary": "723B8CF5C6930C00..818F29F9D24F0400"},
                {"summary": "4544444444444404..0000000000000000"},
                {"summary": "real printable operator note"},
            ]
        },
    })
    assert "real printable operator note" in card
    assert "723B8CF5C6930C00" not in card
