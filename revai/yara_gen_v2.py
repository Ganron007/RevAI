#!/usr/bin/env python3
"""
yara_gen_v2.py — YARA + Sigma from SQL strings, yarGen optional, goodware FP check (plan v2 T4).

Usage:
  python3 /opt/scripts/yara_gen_v2.py <sha256> [--family unknown] [--yargen]
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unicodedata
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, "/opt/scripts")
try:
    from revai.core.process_util import run_process_group
except ImportError:
    from core.process_util import run_process_group  # noqa: E402
from ioc_confidence import annotate as annotate_ioc_confidence  # noqa: E402
from ghidra_sql_client import get_ghidra_sql_client  # noqa: E402
from v2_lib import (  # noqa: E402
    audit_write,
    case_dir,
    goodware_fp_scan,
    hitl_checkpoint,
    ida_query_remote,
    load_session,
    revai_provenance,
    revai_tools_iocs,
    stamp_case_artifact,
    yara_rule_validate,
)

LOGS = Path("/opt/samples/logs")
YARGEN_BIN = "yarGen"


def slugify(text: str) -> str:
    text = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode()
    text = re.sub(r"[^a-zA-Z0-9_]+", "_", text).strip("_").lower()
    return (text[:48] or "rule")


def compute_imphash(sample_path: Path) -> str | None:
    """Imphash as a detection anchor. pefile, failure-safe."""
    try:
        import pefile  # verified installed (v2_lib uses it)

        # NOTE: fast_load=True skips the import directory -> get_imphash fails.
        pe = pefile.PE(str(sample_path))
        try:
            return pe.get_imphash()
        finally:
            pe.close()
    except Exception:
        return None


def file_hashes(sample_path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        data = sample_path.read_bytes()
        out["sha256"] = hashlib.sha256(data).hexdigest()
        out["sha1"] = hashlib.sha1(data).hexdigest()
        out["md5"] = hashlib.md5(data).hexdigest()
    except Exception:
        pass
    return out


def collect_strings(session_id: str, ida_id: str | None, verdict: dict | None,
                    sha256: str | None = None) -> list[str]:
    strings: list[str] = []
    # Unpacked-payload strings FIRST: the deep dive's payload pass runs
    # FLOSS/Malcat on the unpacked image, where a packed stub's split literal
    # is reconstructed (e.g. `http://host/techno` + 0xFF bytes + `logy/upload`
    # -> the complete URL). Prefer that fidelity over the packed image's
    # truncated fragment.
    if sha256:
        try:
            dd = json.loads((case_dir(sha256) / "deep_dive" / "01-tools-raw.json").read_text())
            pf_tools = (dd.get("payload_feedback") or {}).get("tools") or {}
            for src_key in ("floss", "xor"):
                rows = (pf_tools.get(src_key) or {}).get("strings") or []
                if isinstance(rows, list):
                    for item in rows:
                        s = str(item if isinstance(item, str) else (item.get("string") or item.get("s") or ""))
                        if 8 <= len(s) <= 128 and s.isprintable():
                            strings.append(s)
        except Exception:
            pass
    # FLOSS / XOR-recovered strings from the quick_scan cache (deterministic tools
    # already ran; reuse, don't re-run). Gap #7: rules were SQL-strings-only.
    if sha256:
        try:
            qs = json.loads((case_dir(sha256) / "quick_scan" / "00-tools-raw.json").read_text())
            for src_key in ("floss", "xor"):
                rows = (qs.get(src_key) or {}).get("strings") or []
                if isinstance(rows, list):
                    for item in rows:
                        s = str(item if isinstance(item, str) else (item.get("string") or item.get("s") or ""))
                        if 8 <= len(s) <= 128 and s.isprintable():
                            strings.append(s)
        except Exception:
            pass
    sql_g = "SELECT content FROM strings WHERE length(content) >= 8 ORDER BY length(content) DESC LIMIT 80"
    # Ghidra may be down (e.g. analyzeHeadless died) — never abort yara_gen.
    try:
        client = get_ghidra_sql_client()
        try:
            r = client.ghidra_query(session_id, sql_g, max_rows=80)
            for row in r.get("rows") or []:
                s = (row.get("content") or "").strip()
                if 8 <= len(s) <= 128 and s.isprintable():
                    strings.append(s)
        finally:
            client.close()
    except Exception:
        pass
    if ida_id:
        try:
            r = ida_query_remote(ida_id, sql_g)
            for row in r.get("rows") or []:
                s = (row.get("content") or "").strip()
                if 8 <= len(s) <= 128 and s.isprintable():
                    strings.append(s)
        except Exception:
            pass
    if verdict:
        for item in verdict.get("key_evidence") or []:
            if isinstance(item, dict) and item.get("why"):
                strings.append(str(item["why"])[:120])
        for item in verdict.get("iocs") or []:
            strings.append(str(item)[:120])
    seen: set[str] = set()
    out = []
    for s in strings:
        if s in seen:
            continue
        seen.add(s)
        out.append(s)
    # A truncated URL literal (a strict prefix of the complete URL recovered
    # from the unpacked payload) must not be published next to the full one.
    urls = [s for s in out if "://" in s]
    out = [s for s in out if "://" not in s or not any(t != s and t.startswith(s) for t in urls)]
    return out[:24]


# Strings effectively universal across PE/CRT binaries — they must never
# carry a detection condition on their own. WinRE flagged near-universal
# CADRE_v2 rules caused by counting the DOS-header hex signature plus one
# generic API string toward "2 of them".
_GENERIC_TOKENS = {
    "kernel32", "kernel32.dll", "user32", "user32.dll", "advapi32",
    "advapi32.dll", "ntdll", "ntdll.dll", "msvcrt", "msvcrt.dll",
    "gdi32", "gdi32.dll", "ole32", "ole32.dll", "shell32", "shell32.dll",
    "ws2_32", "ws2_32.dll", "vcruntime140.dll", "ucrtbase.dll",
    "crypt32", "crypt32.dll", "sechost.dll", "rpcrt4.dll", "bcrypt.dll",
    "exitprocess", "loadlibrarya", "loadlibraryw", "loadlibraryexa",
    "loadlibraryexw", "getprocaddress", "virtualalloc", "virtualprotect",
    "virtualfree", "createthread", "createprocessa", "createprocessw",
    "createfilea", "createfilew", "writefile", "readfile", "closehandle",
    "getlasterror", "getmodulehandlea", "getmodulehandlew",
    "getmodulefilenamea", "getmodulefilenamew", "setunhandledexceptionfilter",
    "unhandledexceptionfilter", "initializecriticalsection",
    "initializecriticalsectionex", "entercriticalsection",
    "leavecriticalsection", "deletecriticalsection",
    "interlockedpushentryslist", "interlockedpopentryslist",
    "expandenvironmentstringsw", "getsystemwindowsdirectoryw",
    "changewindowmessagefilter", "changewindowmessagefilterex",
    "isprocessorfeaturepresent", "gettickcount", "queryperformancecounter",
    "heapalloc", "heapfree", "getprocessheap", "widechartomultibyte",
    "multibytetowidechar", "lstrlena", "lstrlenw", "comparestringa",
    "comparestringw", "regopenkeyexa", "regopenkeyexw", "regcreatekeyexa",
    "regcreatekeyexw", "regsetvalueexa", "regsetvalueexw", "regqueryvalueexa",
    "regqueryvalueexw", "regclosekey", "regdeletevaluea", "regdeletevaluew",
    "gettemppatha", "gettemppathw", "getwindowscurrentdirectory",
    "setfileattributesa", "setfileattributesw", "getfileattributesa",
    "getfileattributesw", "deletefilea", "deletefilew", "sleep",
}

_GENERIC_MARKERS = (
    "this program cannot be run in dos mode", "<?xml", "manifestversion",
    "assemblyidentity", "requestedexecutionlevel", "urn:schemas-microsoft-com",
    "mscoree", ".net framework", "all rights reserved",
    "ftp@example.com", "example.com", "curl.haxx.se",
    "application/octet-stream", "text/plain", "text/html",
    "no_proxy", "http_proxy", "all_proxy", "no error",
    "()*+,-./", "0123456789", "c2345678",
    "software\\classes", "system\\currentcontrolset\\control\\session manager",
    "digicert.com", "ocsp.", "crl.", "sectigo.com", "verisign.com",
    "globalsign.com", "letsencrypt.org", "lencr.org",
    "ecs.office.com", "g.live.com", "clients.config.office.net",
    "slscr.update.microsoft.com", "tzres.dll", "winsock2\\parameters",
    "xx.cpp", "libgcj_s.dll", "this program must be run under win32",
    "afxwin1.inl", "afxwin2.inl", "afxwin.h", "appcore.cpp", "notepad.cpp",
    "xxtype.cpp", 'version="6.0.0.0"', "ftp://%s:%s@%s",
    "schemas.microsoft.com", "www.w3.org", "whale_update.pdb",
    "debugcal", "b.symtab", "runtime.h9", "runtime h", "error: h",
    "go.buildid", "go build id:", "type:.eq.", "$(h9c8u",
)
_GO_ASM_JUNK_RE = re.compile(
    r"(?:H9[A-Z0-9]{1,3}|\\?\?\?\\t=H|\$\(H9|^[A-Za-z_.]+\s+H9?$|^runtime\.)",
)
_GENERIC_SOURCE_SUFFIXES = (
    ".inl", ".cpp", ".hpp", ".cxx", ".obj", ".lib",
)

_GENERIC_OS_DLLS = {
    "kernel32.dll", "advapi32.dll", "ws2_32.dll", "user32.dll", "ntdll.dll",
    "msvcrt.dll", "shell32.dll", "ole32.dll", "gdi32.dll", "crypt32.dll",
    "oleaut32.dll", "shlwapi.dll", "wininet.dll", "winhttp.dll", "comctl32.dll",
}

_GENERIC_REG_EXACT = {
    "software\\classes",
    "system\\currentcontrolset\\control\\session manager",
}

_ASCII_RUN_RE = re.compile(r"[\x21-\x7e]{6,}")

# Single CamelCase token with an optional A/W/Ex suffix: the shape of a
# Windows API / runtime function name. Bare API names are import-surface
# boilerplate, not detection material (WinRE FP finding).
_API_NAME_RE = re.compile(r"^[A-Z][A-Za-z0-9]{4,39}(ExA|ExW|Ex|A|W)?$")


def _is_packed_garbage(s: str) -> bool:
    """Reject packed/table/compressed noise like '()*+,-./C', 'C2345678C9:;<=>?@AB',
    'yHDrrrrSLWD2`qry%', or 'i2222xMor2222~xnn'."""
    t = s.strip()
    if len(t) < 6:
        return True
    # Repeated single-character runs of 4+ (e.g. 'rrrr', '2222', 'FFFF')
    # outside legitimate URL/path/hex dividers indicate compressed streams.
    if not any(ch in t for ch in ("://", "\\")) and re.search(r"(.)\1{3,}", t):
        if not re.fullmatch(r"[-_=*# ]+", t):
            return True
    # Mixed rare punctuation/symbol soup without URL/path/sentence/filename structure
    _is_filename_fmt = bool(re.search(r"\.(?:exe|dll|cpl|bat|cmd|ps1|vbs|scr|tmp|dat)$", t, re.I))
    if not any(ch in t for ch in ("\\", "://")) and not _is_filename_fmt:
        _stripped_fmt = re.sub(r"%[-+0-9.]*[sdixXufeEgG%]", "", t)
        rare_syms = sum(1 for ch in _stripped_fmt if ch in "`~$^|<>[]{}%!@#&*()")
        if rare_syms >= 2 and not re.search(r"\s[a-z]{3,}\s", t):
            return True
        if " " not in t and rare_syms >= 1 and sum(1 for ch in _stripped_fmt if ch.isdigit()) >= 1:
            return True
    # High punctuation density (>40% non-alnum) with no URL/path separator structure
    if not any(ch in t for ch in ("\\", "://", " ")):
        non_alnum = sum(1 for ch in t if not ch.isalnum())
        if non_alnum / max(1, len(t)) > 0.40:
            return True
    # Short x86 opcode / compressed fragments (e.g. 'VSQRPh 0', 'QQj jg.F',
    # '(9hD9r W', 'iuX9222sB').
    if len(t) <= 12 and not any(ch in t for ch in ("\\", "://")):
        if sum(1 for ch in t if ch.isupper()) >= 3 and " " in t:
            return True
        if (
            sum(1 for ch in t if ch.isdigit()) >= 2
            and sum(1 for ch in t if ch.isupper()) >= 2
            and sum(1 for ch in t if ch.islower()) >= 2
            and not _is_filename_fmt
        ):
            return True
        if t.startswith("(") and sum(1 for ch in t if ch.isdigit()) >= 1 and " " in t:
            return True
    # Short no-space binary fragments (e.g. "t'QQhh0B", ":/tbPPj/R",
    # "8[uqQQj%P", "<itk<ntA<g", 'dLM"cNOF', 'ihjvk"lop'): punctuation-heavy
    # random bytes, not prose.
    if (
        len(t) <= 14
        and not any(ch in t for ch in ("\\", "://", " "))
        and (
            any(ch in t for ch in "'`\"[]{}<>|^~")
            or sum(1 for ch in t if not ch.isalnum()) >= 2
        )
    ):
        return True
    # Monotonic ASCII table runs (5+ consecutive +1 chars)
    seq = 1
    for i in range(1, len(t)):
        if ord(t[i]) == ord(t[i - 1]) + 1:
            seq += 1
            if seq >= 5:
                return True
        else:
            seq = 1
    return False


def is_generic_rule_string(s: str) -> bool:
    """True for strings too common to support a detection condition."""
    t = s.strip().lower()
    if not t:
        return True
    if t in _GENERIC_TOKENS or t in _GENERIC_OS_DLLS or t in _GENERIC_REG_EXACT:
        return True
    if s.strip().startswith("?"):  # MSVC-mangled C++ symbols (?...@@ / ??...@@)
        return True
    if t.startswith(("api-ms-win-", "ext-ms-win-")):
        return True
    if _API_NAME_RE.match(s.strip()):  # AllocateAndInitializeSid, SleepEx, ...
        return True
    if _GO_ASM_JUNK_RE.search(s.strip()):
        return True
    if _is_packed_garbage(s):
        return True
    if "://" in t and "%s" in t.split("://", 1)[-1].split("/", 1)[0]:
        return True
    if t.endswith(_GENERIC_SOURCE_SUFFIXES):
        return True
    return any(m in t for m in _GENERIC_MARKERS)


def _rule_severity_for_verdict(verdict_label: str | None) -> str:
    low = str(verdict_label or "").strip().lower()
    if "malicious" in low:
        return "high"
    if "benign" in low or "clean" in low or "legitimate" in low:
        return "informational"
    return "low"


def distinctive_strings(strings: list[str], limit: int = 12) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for s in strings:
        if not isinstance(s, str):
            continue
        s = s.strip()
        if len(s) < 8 or s in seen or is_generic_rule_string(s):
            continue
        seen.add(s)
        out.append(s)
    # Drop truncated URL prefixes when a longer complete URL exists.
    out = [
        v for v in out
        if not (
            "://" in v
            and any(w != v and w.lower().startswith(v.lower()) for w in out)
        )
    ]
    return out[:limit]


def _yara_string_literal(value: object) -> str:
    """Escape a value for quoted YARA strings and metadata literals."""
    # LLM-derived metadata can contain Windows paths. Escape it with the same
    # YARA rules as sample strings so a path such as
    # ``SYSTEM\CurrentControlSet`` cannot invalidate the entire rule.
    text = "".join(char if char.isprintable() else " " for char in str(value))
    return text.replace("\\", "\\\\").replace('"', '\\"')


def collect_verified_decoded_payload(
    case_path: Path, sample_path: Path | None = None
) -> tuple[list[str], str | None]:
    """Extract strings and optional overlay hex signature from verified_decodings.json.

    When a static decoder verification succeeded (e.g. XOR-0xC5 post-cert PE
    overlay), rule generation MUST prefer the decoded payload's indicators
    over the trojanized host binary's legitimate vendor/MFC strings.
    """
    vd_doc = None
    for cand in (
        case_path / "verified_decodings.json",
        case_path / "decoder_verify" / "verified_decodings.json",
    ):
        if cand.is_file():
            try:
                raw = json.loads(cand.read_text(encoding="utf-8", errors="replace"))
                if isinstance(raw, dict) and raw.get("verified") is True:
                    vd_doc = raw
                    break
            except Exception:
                continue
    if not vd_doc:
        return [], None

    out: list[str] = []
    seen: set[str] = set()

    def _add_s(val: object) -> None:
        s = str(val or "").strip()
        if 8 <= len(s) <= 128 and s.isprintable() and s not in seen:
            seen.add(s)
            out.append(s)

    for item in vd_doc.get("decoded_outputs") or []:
        _add_s(item)

    overlay_hex_sig: str | None = None
    src_va = str(vd_doc.get("source_va") or "")
    alg = str(vd_doc.get("algorithm") or "").lower()
    key_hex = str(vd_doc.get("key_hex") or "").strip()
    if sample_path and sample_path.is_file() and src_va.startswith("overlay+"):
        try:
            off = int(src_va.split("+", 1)[1], 16)
            data = sample_path.read_bytes()
            if 0 <= off < len(data):
                raw_slice = data[off:off + 256 * 1024]
                if len(raw_slice) >= 16:
                    overlay_hex_sig = " ".join(f"{b:02X}" for b in raw_slice[:16])
                if alg == "xor" and key_hex:
                    key = bytes.fromhex(key_hex)
                    if key:
                        decoded = bytes(b ^ key[i % len(key)] for i, b in enumerate(raw_slice))
                        for m in re.findall(rb"[\x20-\x7e]{8,120}", decoded):
                            _add_s(m.decode("ascii", "ignore"))
        except Exception:
            pass
    return out[:24], overlay_hex_sig


_BENIGN_FAMILY_MARKERS = (
    "gnu coreutils", "gnu/coreutils", "benign gnu", "coreutils utility",
    "ls-like filesystem listing", "windows inbox", "microsoft signed",
    "clean control",
)


def _is_benign_control(
    verdict_label: str | None,
    family: str | None = None,
    case_path: Path | None = None,
) -> bool:
    """True when a binary should emit stub rules instead of live detection rules."""
    low_v = str(verdict_label or "").strip().lower()
    if any(w in low_v for w in ("benign", "clean", "legitimate")):
        return True
    if "malicious" not in low_v:
        low_f = str(family or "").strip().lower()
        if any(m in low_f for m in _BENIGN_FAMILY_MARKERS):
            return True
        if case_path is not None:
            for cand in (
                case_path / "artifact_gen" / "artifact-gen.json",
                case_path / "artifact_gen" / "artifact_gen.json",
                case_path / "artifact_gen.json",
            ):
                if cand.is_file():
                    try:
                        ag = json.loads(cand.read_text(encoding="utf-8", errors="replace"))
                        if isinstance(ag, dict) and (
                            ag.get("not_applicable") is True
                            or str(ag.get("status") or "").lower() == "not_applicable"
                        ):
                            return True
                    except Exception:
                        pass
    return False


def build_yara_rule(family: str, sha256: str, strings: list[str],
                    imphash: str | None = None,
                    sample_path: Path | None = None,
                    verdict_label: str | None = None,
                    payload_strings: list[str] | None = None,
                    overlay_hex: str | None = None,
                    is_benign_override: bool = False) -> str:
    name = f"CADRE_v2_{slugify(family)}_{sha256[:12]}"
    _prov = revai_provenance()
    is_benign = is_benign_override or _is_benign_control(verdict_label, family)
    severity = "informational" if is_benign else _rule_severity_for_verdict(verdict_label)
    if is_benign:
        chosen: list[str] = []
        degraded = True
        use_imphash = None
        use_overlay_hex = None
    else:
        use_imphash = imphash
        use_overlay_hex = overlay_hex
        # When a verified decoded payload exists, prefer its clean indicators
        # (and $ovl0 hex bytes) exclusively; never pad with noisy compressed
        # wrapper strings when $ovl0 already provides an exact signature.
        if payload_strings is not None:
            payload_chosen = distinctive_strings(payload_strings)
            if payload_chosen:
                chosen = payload_chosen
            elif overlay_hex:
                chosen = []
            else:
                chosen = distinctive_strings(strings)
        else:
            chosen = distinctive_strings(strings)
        degraded = False
        # Medium confidence requires >=2 distinctive strings OR an exact imphash
        # OR a verified decoded overlay hex signature.
        if len(chosen) < 2 and not use_imphash and not use_overlay_hex:
            chosen = []
            degraded = True
    is_elf = False
    if sample_path is not None and sample_path.is_file():
        try:
            with sample_path.open("rb") as f:
                is_elf = f.read(4) == b"\x7fELF"
        except Exception:
            is_elf = False
    lines = [
        f"// yara_gen_v2.py — {datetime.now(timezone.utc).isoformat()}",
    ]
    if use_imphash:
        # yara-x validates pe.imphash() only with the module imported (verified 2026-08-09)
        lines.append('import "pe"')
    desc = f"RevAI v2 auto rule for {family}"
    if is_benign:
        desc += " (informational: benign/legitimate sample — not a malware hunt rule)"
    elif degraded:
        desc += " (low-confidence: no distinctive strings)"
    lines += [
        f"rule {name} {{",
        "    meta:",
        f'        description = "{_yara_string_literal(desc)}"',
        f'        sha256 = "{_yara_string_literal(sha256)}"',
        f'        family = "{_yara_string_literal(slugify(family))}"',
        "        revai = true",
        f'        revai_commit = "{_yara_string_literal(_prov["commit"])}"',
        f'        revai_engine = "{_yara_string_literal(_prov["engine"])}"',
        f'        severity = "{severity}"',
        '        confidence = "low"' if (degraded or is_benign) else '        confidence = "medium"',
        '        quality = "stub"' if (degraded or is_benign) else '        quality = "detection"',
    ]
    if chosen or use_overlay_hex:
        lines.append("    strings:")
        for i, s in enumerate(chosen[:12]):
            esc = _yara_string_literal(s)
            lines.append(f'        $s{i} = "{esc}" ascii wide')
        if use_overlay_hex:
            lines.append(f"        $ovl0 = {{ {use_overlay_hex} }}")
    # Condition: file-type gate + distinctive strings / overlay hex signature,
    # with imphash as an independent exact fingerprint branch. Benign rules
    # ALWAYS emit `condition: false` so they never match goodware.
    conds: list[str] = []
    if is_benign:
        conds.append("false")
    else:
        fmt = "uint32(0) == 0x464C457F" if is_elf else "uint16(0) == 0x5A4D"
        if chosen and use_overlay_hex:
            k = 2 if len(chosen) >= 2 else 1
            conds.append(f"{fmt} and ($ovl0 or {k} of ($s*))")
        elif chosen:
            k = 2 if len(chosen) >= 2 else 1
            conds.append(f"{fmt} and {k} of ($s*)")
        elif use_overlay_hex:
            conds.append(f"{fmt} and $ovl0")
        if use_imphash:
            conds.append(f'pe.imphash() == "{use_imphash}"')
        if not conds:
            # Impossible stub condition: must never match every PE/ELF.
            conds.append("uint16(0) == 0x5A4D and uint32(0) == 0x464C457F")
    lines += [
        "    condition:",
        "        " + " or ".join(conds),
        "}",
    ]
    return "\n".join(lines)


def extract_iocs(sha256: str, sample_path: Path, verdict: dict | None,
                 strings: list[str]) -> dict:
    """Structured IOC pack: hunt TTPs + generate IOCs; analyst IOC handoff.

    Deterministic regex extraction over known strings + verdict evidence.
    """
    domain_re = re.compile(r"(?<![\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}(?![\w.-])", re.IGNORECASE)
    ip_re = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    # Control characters excluded from the open-ended class: a "URL" pulled
    # from binary data must not absorb NUL-separated fragments (RC-47, run 36:
    # a malformed URL row carried literal NUL bytes into iocs.json, the row
    # manifests, and the published reports).
    url_re = re.compile(r"(?:https?|ftp)://[^\s\x00-\x1f\x7f\"']+", re.IGNORECASE)
    file_re = re.compile(r"\b[\w.-]+\.(?:exe|dll|scr|bat|cmd|ps1|vbs|js|tmp|dat)\b", re.IGNORECASE)
    # Atomic registry path: ends where the next complete hive path begins and
    # captures space-bearing segments only when another separator follows.
    _rk_root = r"(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU)"
    reg_re = re.compile(
        r"(?i)\b(?:" + _rk_root + r")"
        r"(?:\\[A-Za-z0-9_.\\-]+"
        r"(?:[ \t]+(?!" + _rk_root + r"\\)[A-Za-z0-9_.-]+(?=\s*\\))*)+"
    )
    _private_v4 = re.compile(
        r"^(?:10\.|127\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.|22[4-9]\.|23\d\.|24\d\.|25[0-5]\.)"
    )

    def _valid_ipv4_ioc(m: str) -> bool:
        parts = m.split(".")
        if len(parts) != 4:
            return False
        try:
            nums = [int(p) for p in parts]
        except ValueError:
            return False
        if not all(0 <= n <= 255 for n in nums):
            return False
        if _private_v4.match(m):
            return False
        # Manifest/PE version quads (e.g. 6.0.0.0, 1.0.0.0, 5.1.0.0) and
        # clearly version-like sequences (1.2.3.4).
        if nums[0] == 0 or (nums[2] == 0 and nums[3] == 0 and nums[0] <= 12):
            return False
        if len(set(nums)) == 4 and nums == sorted(nums) and max(nums) <= 20:
            return False
        return True
    mutex_re = re.compile(r"\b(?:Global\\|Local\\)?[A-Za-z0-9_]{8,64}(?:Mutex|_mutex|msi|shell)\b", re.IGNORECASE)

    text_pool: list[str] = []
    for s in strings:
        text_pool.append(s)
    if verdict:
        for item in verdict.get("key_evidence") or []:
            if isinstance(item, dict):
                text_pool.append(str(item.get("why") or item.get("detail") or ""))
        for item in verdict.get("iocs") or []:
            text_pool.append(str(item))
    joined = "\n".join(text_pool)

    _FILE_EXTS = (".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js",
                  ".tmp", ".dat", ".sys", ".bin", ".doc", ".docx", ".pdf", ".zip",
                  ".txt", ".cpl", ".cpp", ".cxx", ".hpp", ".h", ".c", ".cs", ".inl",
                  ".rc", ".pdb", ".obj", ".lib",
                  ".ini", ".cfg", ".conf", ".log", ".xml", ".json", ".yaml", ".yml",
                  ".csv", ".htm", ".html", ".css", ".png", ".jpg", ".jpeg", ".gif",
                  ".bmp", ".ico", ".svg", ".reg", ".lnk", ".inf", ".ocx", ".drv",
                  ".mui", ".tlb", ".msi", ".cab", ".rar", ".7z", ".asp", ".aspx",
                  ".php", ".jsp")

    #: C0 control characters (except \t) and DEL never belong in an indicator;
    #: belt-and-braces across every IoC type (RC-47).
    _ctrl_re = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")

    #: Loopback hosts are infrastructure, never indicators (RC-50b, run 36).
    _loopback_re = re.compile(
        r"(?i)^(?:https?://)?(?:localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0)(?:[:/]|$)")

    def _clean(matches: list[str], *, exclude_ext: bool = False,
               exclude_os_dlls: bool = False, exclude_generic_reg: bool = False,
               exclude_generic_net: bool = False, validate_ipv4: bool = False) -> list[str]:
        seen: set[str] = set()
        out = []
        for m in matches:
            m = _ctrl_re.sub("", m).strip().strip(".,;:()[]{}'\"")
            if "\ufffd" in m:
                continue
            if "://" in m:
                m = re.sub(r"(?i)(\.(?:com|net|org|edu|gov|io|co|kr|jp|de|ru|uk|info|biz|technology|tech))0[A-Za-z]?$", r"\1", m)
            if len(m) < 4:
                continue
            if _loopback_re.match(m):
                continue
            if validate_ipv4 and not _valid_ipv4_ioc(m):
                continue
            low = m.lower()
            if exclude_os_dlls and low in _GENERIC_OS_DLLS:
                continue
            if exclude_generic_reg and low in _GENERIC_REG_EXACT:
                continue
            if exclude_generic_net:
                _net_host = low.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].rstrip(".")
                if "://" in low and "%s" in _net_host:
                    continue
                if (
                    _net_host in (
                        "example.com", "www.example.com", "curl.haxx.se",
                        "ecs.office.com", "g.live.com", "clients.config.office.net",
                        "slscr.update.microsoft.com", "ctldl.windowsupdate.com",
                        "dns.msftncsi.com", "digicert.com",
                        "schemas.microsoft.com", "www.w3.org", "w3.org",
                        "go.microsoft.com", "support.microsoft.com",
                        "learn.microsoft.com", "www.microsoft.com", "microsoft.com",
                    )
                    or _net_host.startswith(("ocsp.", "crl."))
                    or _net_host.endswith((
                        ".digicert.com", ".sectigo.com", ".globalsign.com",
                        ".verisign.com", ".letsencrypt.org", ".lencr.org",
                        ".in-addr.arpa", ".ip6.arpa", ".local", ".w3.org",
                        ".microsoft.com",
                    ))
                    or low == "ftp@example.com"
                ):
                    continue
            if exclude_ext:
                if low.endswith(_FILE_EXTS):
                    continue
                # CamelCase TLD segments (e.g. tpClass.tpcFlags, struct.fieldName)
                # are C++/RTTI/code identifiers, never valid DNS TLDs.
                tld = m.rsplit(".", 1)[-1]
                if re.search(r"[a-z][A-Z]", tld):
                    continue
            if low in seen:
                continue
            seen.add(low)
            out.append(m)
        return out[:50]

    def _complete_entries(values: list[str]) -> list[str]:
        return [v for v in values if not any(w != v and w.startswith(v) for w in values)]

    hashes = file_hashes(sample_path)
    _raw_conf = (verdict or {}).get("confidence") if verdict else None
    if _raw_conf is None and verdict and verdict.get("score") is not None:
        _raw_conf = verdict.get("score")
    return {
        "sha256": sha256,
        "family": (verdict or {}).get("family_guess") or "unknown",
        # A machine field must hold the LABEL, not a compound. It used to be
        # f"{verdict}@{confidence}"; with no confidence that produced
        # "suspicious@", and every report citing $.verdict was then judged
        # contradicted against its own "suspicious" (2026-10-26, run 7e51a300).
        "verdict": ((verdict or {}).get("verdict") or "unknown"),
        "confidence": _raw_conf,
        "verdict_raw": f"{((verdict or {}).get('verdict') or 'unknown')}"
                       f"@{(_raw_conf if _raw_conf is not None else '')}",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "hashes": hashes,
        "domains": _complete_entries(_clean([m.group(0) for m in domain_re.finditer(joined)], exclude_ext=True, exclude_generic_net=True)),
        "ips": _clean([m.group(0) for m in ip_re.finditer(joined)], validate_ipv4=True),
        "urls": _complete_entries(_clean([m.group(0) for m in url_re.finditer(joined)], exclude_generic_net=True)),
        "files": _clean([m.group(0) for m in file_re.finditer(joined)], exclude_os_dlls=True),
        "registry_keys": _clean([m.group(0) for m in reg_re.finditer(joined)], exclude_generic_reg=True),
        "mutexes": _clean([m.group(0) for m in mutex_re.finditer(joined)]),
        "source": ["verdict.key_evidence", "verdict.iocs", "floss/xor cache", "ghidra/ida strings"],
        "note": "Deterministic regex extraction; analyst review before sharing (incident-response practice: "
                "victim-specific data in ransom notes is sensitive).",
    }


def build_sigma_rule(family: str, sha256: str, strings: list[str],
                     verdict_label: str | None = None,
                     *, is_elf: bool = False,
                     is_benign_override: bool = False) -> str:
    title = f"RevAI v2: {family} activity"
    rule_id = slugify(family) + "_" + sha256[:12]
    _prov = revai_provenance()
    is_benign = is_benign_override or _is_benign_control(verdict_label, family)
    severity = "informational" if is_benign else _rule_severity_for_verdict(verdict_label)
    if is_benign:
        return f"""title: "{title} (stub — benign/not applicable)"
id: {rule_id}
status: unsupported
level: informational
description: "Stub Sigma rule: benign or clean control sample — not a detection rule (sha256 prefix {sha256[:12]})"
author: RevAI yara_gen_v2
date: {datetime.now(timezone.utc).strftime("%Y/%m/%d")}
reference: "commit {_prov['commit']} · engine {_prov['engine']}"
logsource:
    category: process_creation
    product: {"linux" if is_elf else "windows"}
detection:
    selection:
        Image: "__revai_benign_stub_never_match__"
    condition: selection and not selection
falsepositives:
    - Benign stub rule (never fires)
"""
    _reg_shape = re.compile(r"(?i)^(?:hklm|hkcu|hkcr|hku|hkey_|software\\|system\\currentcontrolset\\)")
    distinctive = [
        s for s in distinctive_strings(strings, limit=24)
        if 12 <= len(s) <= 80 and not _reg_shape.search(s.strip())
    ][:3]
    selection = []
    for s in distinctive:
        esc = (s.replace("\\", "\\\\").replace('"', '\\"')
               .replace("*", "\\*").replace("?", "\\?"))[:80]
        selection.append(f'            CommandLine|contains: "*{esc}*"')
    if not selection:
        selection.append(f'            Hashes|contains: "{sha256}"')
    sel_block = "\n".join(selection)
    return f"""title: "{title}"
id: {rule_id}
status: experimental
level: {severity}
description: "Auto-generated Sigma rule for {family} (sha256 prefix {sha256[:12]})"
author: RevAI yara_gen_v2
date: {datetime.now(timezone.utc).strftime("%Y/%m/%d")}
reference: "commit {_prov['commit']} · engine {_prov['engine']}"
tags:
    - attack.execution
logsource:
    category: process_creation
    product: {"linux" if is_elf else "windows"}
detection:
    selection:
{sel_block}
    condition: selection
falsepositives:
    - Review against goodware corpus
"""


def run_yargen(sample_path: Path, family: str) -> dict:
    """Optional yarGen bootstrap when binary is staged alone."""
    out: dict = {"yargen_ok": False}
    try:
        run_process_group(["which", YARGEN_BIN], timeout=30, check=True, capture_output=True)
    except (subprocess.CalledProcessError, FileNotFoundError):
        out["error"] = "yarGen not installed"
        return out
    with tempfile.TemporaryDirectory(prefix="yargen-") as td:
        mal_dir = Path(td) / "mal"
        mal_dir.mkdir()
        link = mal_dir / sample_path.name
        try:
            link.symlink_to(sample_path)
        except OSError:
            import shutil
            shutil.copy2(sample_path, link)
        yar_out = Path(td) / "yargen.yar"
        cmd = [YARGEN_BIN, "-m", str(mal_dir), "-o", str(yar_out), "-a", family[:32]]
        proc = run_process_group(cmd, timeout=300, capture_output=True, text=True)
        out["yargen_ok"] = proc.returncode == 0 and yar_out.is_file()
        if yar_out.is_file():
            out["rule_excerpt"] = yar_out.read_text()[:2000]
        if proc.stderr:
            out["stderr"] = proc.stderr[:300]
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("sha256")
    ap.add_argument("--family", default="unknown")
    ap.add_argument("--yargen", action="store_true", help="Also run yarGen bootstrap")
    args = ap.parse_args()

    session = load_session(args.sha256)
    # Mode-aware paths: prefer the run's mode section (scripted/agentic/ui),
    # fall back to the legacy flat dir for pre-mode runs.
    case = case_dir(args.sha256)
    verdict_path = case / "verdict.json"
    if not verdict_path.is_file():
        verdict_path = LOGS / args.sha256 / "verdict.json"
    verdict = json.loads(verdict_path.read_text()) if verdict_path.is_file() else None

    # Gap #7: family auto-propagates from the verdict when not given explicitly.
    family = args.family if args.family and args.family != "unknown" else (
        (verdict or {}).get("family_guess") or "unknown"
    )

    strings = collect_strings(session["session_id"], session.get("ida_session_id"),
                              verdict, args.sha256)
    sample_path = Path(session["sample_path"])
    imphash = compute_imphash(sample_path) if sample_path.is_file() else None

    hitl_checkpoint("yara_gen_v2", "pre_emit", {"string_count": len(strings), "family": family})

    verdict_label = (verdict or {}).get("verdict")
    is_elf = False
    if sample_path.is_file():
        try:
            with sample_path.open("rb") as _fh:
                is_elf = _fh.read(4) == b"\x7fELF"
        except Exception:
            is_elf = False
    benign_ctl = _is_benign_control(verdict_label, family, case_path=case)
    payload_strings, overlay_hex = collect_verified_decoded_payload(case, sample_path)
    rule = build_yara_rule(family, args.sha256, strings,
                           imphash=imphash, sample_path=sample_path,
                           verdict_label=verdict_label,
                           payload_strings=payload_strings if (payload_strings or overlay_hex) else None,
                           overlay_hex=overlay_hex,
                           is_benign_override=benign_ctl)
    sigma = build_sigma_rule(family, args.sha256,
                             payload_strings if payload_strings else strings,
                             verdict_label=verdict_label,
                             is_elf=is_elf,
                             is_benign_override=benign_ctl)

    yargen_meta = run_yargen(sample_path, family) if args.yargen else {"skipped": True}

    # Mode-aware output: rules + IOC pack land in the run's mode section so
    # audit_pipeline (case_dir-based) finds them; legacy flat only when no
    # REVAI_RUN_MODE is set.
    out_dir = case
    out_dir.mkdir(parents=True, exist_ok=True)
    yar_path = out_dir / "rule.yar"
    sigma_path = out_dir / "rule.yml"
    meta_path = out_dir / "rule.yara.json"
    ioc_path = out_dir / "iocs.json"
    yar_path.write_text(rule)
    sigma_path.write_text(sigma)

    # Gap #10: structured IOC pack (hashes/domains/ips/urls/files/registry/mutexes).
    iocs = extract_iocs(args.sha256, sample_path, verdict, strings)
    # Enrich registry_keys from verified persistence strings in 01-tools-raw.json
    # and winre_runtime_leads.json (e.g. Services\Lcss, ShellExecuteHooks, Winlogon).
    try:
        _pers_re = re.compile(
            r"(?i)(?:(?:HK(?:LM|CU|CR|U)|HKEY_[A-Z_]+)\\[A-Za-z0-9_\\ .{}-]{6,}|"
            r"(?:SYSTEM\\CurrentControlSet\\Services|SOFTWARE\\Microsoft\\Windows(?: NT)?\\CurrentVersion\\"
            r"(?:Explorer\\ShellExecuteHooks|Winlogon\\Notify|Run(?:Once)?))(?:\\[A-Za-z0-9_\\ .{}-]*)?)"
        )
        _seen_rk = {r.lower() for r in iocs.get("registry_keys") or []}
        for _jf in (case / "winre_runtime_leads.json", case / "deep_dive" / "01-tools-raw.json", case / "quick_scan" / "00-tools-raw.json"):
            if not _jf.is_file():
                continue
            _raw_txt = _jf.read_text(encoding="utf-8", errors="replace").replace("\\\\", "\\")
            for _m in _pers_re.finditer(_raw_txt):
                _val = _m.group(0).strip(" \t,;\"'")
                if _val.lower() not in _seen_rk and _val.lower() not in _GENERIC_REG_EXACT:
                    _seen_rk.add(_val.lower())
                    iocs.setdefault("registry_keys", []).append(_val)
        iocs["registry_keys"] = (iocs.get("registry_keys") or [])[:50]
    except Exception:
        pass
    # revai-tools IOC extension (fail-open): wallets + defanged output.
    try:
        rt = revai_tools_iocs(sample_path)
        if rt.get("ok") or rt.get("source") == "revai_tools":
            iocs["wallets_btc"] = list(dict.fromkeys(iocs.get("wallets_btc", []) +
                                                      (rt.get("wallets_btc") or [])))
            iocs["wallets_eth"] = list(dict.fromkeys(iocs.get("wallets_eth", []) +
                                                      (rt.get("wallets_eth") or [])))
            for k in ("urls", "ips", "domains", "emails", "registry_keys"):
                rt_v = rt.get(k) or []
                merged = list(dict.fromkeys(iocs.get(k, []) + rt_v))
                if rt_v:
                    iocs[k] = merged
            iocs["revai_tools"] = {
                "count": sum(len(rt.get(k) or []) for k in
                             ("wallets_btc", "wallets_eth", "urls", "ips",
                              "domains", "emails", "registry_keys")),
                "source": "revai_tools_iocs",
            }
        else:
            iocs["revai_tools"] = {"error": str(rt.get("error")), "source": "revai_tools_iocs"}
    except Exception as e:
        iocs["revai_tools"] = {"error": str(e), "source": "revai_tools_iocs"}
    # Gap #14a: deterministic per-IOC confidence tiers are additive annotation,
    # never overwriting the numeric verdict confidence scalar in `confidence`.
    iocs["confidence_annotation"] = annotate_ioc_confidence(iocs)
    iocs = stamp_case_artifact(iocs, args.sha256, "iocs.json")
    ioc_path.write_text(json.dumps(iocs, indent=2))

    valid, vmsg = yara_rule_validate(yar_path)
    fp = goodware_fp_scan(yar_path)
    fp_count = int((fp or {}).get("fp_count") or 0)
    if fp_count > 0:
        # A rule matching staged goodware is downgraded, never left high.
        try:
            _txt = yar_path.read_text(encoding="utf-8", errors="replace")
            _txt = re.sub(r'severity = "(?:high|medium)"',
                          'severity = "low"', _txt)
            _txt = re.sub(r'confidence = "(?:medium|high)"',
                          'confidence = "low"', _txt)
            yar_path.write_text(_txt, encoding="utf-8")
            valid, vmsg = yara_rule_validate(yar_path)
        except Exception:
            pass

    meta = {
        "sha256": args.sha256,
        "family": family,
        "imphash": imphash,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "string_count": len(strings),
        "strings": strings,
        "rule_path": str(yar_path),
        "sigma_path": str(sigma_path),
        "iocs_path": str(ioc_path),
        "yara_valid": valid,
        "yara_check": vmsg,
        "goodware_fp": fp,
        "fp_count": fp_count,
        "fp_risk": fp_count > 0,
        "yargen": yargen_meta,
        "revai": True,
        "provenance": revai_provenance(),
        "publish_target": "revai_publish",
    }
    meta = stamp_case_artifact(meta, args.sha256, "rule.yara.json")
    meta_path.write_text(json.dumps(meta, indent=2))
    audit_write(args.sha256, {"source": "yara_gen_v2", "meta": meta})

    print(f"[yara_gen_v2] -> {yar_path} ({len(strings)} strings, imphash={imphash}, "
          f"valid={valid}, fp={fp.get('fp_count', 0)})")
    print(f"[yara_gen_v2] iocs -> {ioc_path} "
          f"(domains={len(iocs.get('domains', []))} ips={len(iocs.get('ips', []))} "
          f"urls={len(iocs.get('urls', []))})")
    print(rule)


if __name__ == "__main__":
    main()
