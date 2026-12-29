"""revai/decoder_verify.py — Sandboxed pure-Python decoder verification node (RE-3).

Turns static/domain hypotheses about obfuscated string tables, XOR/RC4/custom
config blobs, or DGA/URL decoders into deterministically verified outputs
WITHOUT ever executing the malware binary itself.

Security boundaries (fail-closed):
- Pure-Python standalone script (`decoder_verify.py`) AST-checked against an
  explicit allowlist of safe stdlib modules (blocks `subprocess`, `socket`,
  `urllib`, `http`, `ctypes`, `shutil`, `multiprocessing`, `os`, `pathlib`).
- Executed in an isolated Python subprocess (`-I`), scrubbed environment,
  read-only input byte slice file, hard timeout `<= 15s`.
- Emits `verified_decodings.json` stamped with `_cadre_provenance` when
  `REVAI_RUN_ID` is set.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from revai.core.process_util import run_process_group
except ImportError:
    from core.process_util import run_process_group

MAX_TIMEOUT_S = 15
DEFAULT_TIMEOUT_S = 10
MAX_SAMPLE_READ_BYTES = 100 * 1024 * 1024
OUTPUT_NAME = "verified_decodings.json"
SCRIPT_NAME = "decoder_verify.py"
STAGE_DIRNAME = "decoder_verify"

ALLOWED_IMPORTS = frozenset({
    "base64", "binascii", "codecs", "hashlib", "json", "math", "re", "struct",
    "sys", "zlib",
})
FORBIDDEN_CALLS = frozenset({
    "eval", "exec", "compile", "__import__", "input", "breakpoint",
    "open", "getattr", "setattr", "delattr", "globals", "locals", "vars",
    "type", "dir", "memoryview",
})
FORBIDDEN_NAMES = frozenset({"__builtins__", "__import__", "__loader__", "__spec__"})


def decoder_verify_enabled() -> bool:
    """Enabled by default; set REVAI_ENABLE_DECODER_VERIFY=0 to opt out."""
    val = os.environ.get("REVAI_ENABLE_DECODER_VERIFY", "1").strip().lower()
    return val not in ("0", "false", "no", "off")


def _timeout_s(requested: int | float | None = None) -> float:
    raw = requested if requested is not None else os.environ.get("REVAI_DECODER_VERIFY_TIMEOUT", str(DEFAULT_TIMEOUT_S))
    try:
        val = float(raw)
    except (TypeError, ValueError):
        val = float(DEFAULT_TIMEOUT_S)
    return max(0.5, min(float(MAX_TIMEOUT_S), val))


def validate_decoder_source(source: str) -> tuple[bool, list[str]]:
    """AST-validate a generated pure-Python decoder before running it."""
    issues: list[str] = []
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return False, [f"syntax_error: {exc.msg} (line {exc.lineno})"]
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                if top not in ALLOWED_IMPORTS:
                    issues.append(f"forbidden_import: {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            top = (node.module or "").split(".", 1)[0]
            if top not in ALLOWED_IMPORTS:
                issues.append(f"forbidden_import: {node.module}")
        elif isinstance(node, ast.Attribute):
            if node.attr.startswith("__"):
                issues.append(f"forbidden_dunder_attr: {node.attr}")
        elif isinstance(node, ast.Name):
            if node.id in FORBIDDEN_NAMES or (node.id.startswith("__") and node.id.endswith("__")):
                issues.append(f"forbidden_name: {node.id}")
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id in FORBIDDEN_CALLS:
                issues.append(f"forbidden_call: {node.func.id}")
    return not issues, issues


def build_xor_decoder_script(key_hex: str) -> str:
    """Return a minimal pure-Python standalone XOR decoder script."""
    return (
        "import binascii, json, sys\n"
        f"KEY = binascii.unhexlify({key_hex!r})\n"
        "data = sys.stdin.buffer.read()\n"
        "out = bytes(b ^ KEY[i % len(KEY)] for i, b in enumerate(data))\n"
        "text = out.decode('utf-8', errors='replace')\n"
        "print(json.dumps({'decoded_outputs': [text], 'byte_len': len(out)}))\n"
    )


def build_rc4_decoder_script(key_hex: str) -> str:
    """Return a minimal pure-Python standalone RC4 decoder script."""
    return (
        "import binascii, json, sys\n"
        f"KEY = binascii.unhexlify({key_hex!r})\n"
        "data = sys.stdin.buffer.read()\n"
        "S = list(range(256))\n"
        "j = 0\n"
        "for i in range(256):\n"
        "    j = (j + S[i] + KEY[i % len(KEY)]) & 255\n"
        "    S[i], S[j] = S[j], S[i]\n"
        "i = j = 0\n"
        "out = bytearray()\n"
        "for b in data:\n"
        "    i = (i + 1) & 255\n"
        "    j = (j + S[i]) & 255\n"
        "    S[i], S[j] = S[j], S[i]\n"
        "    out.append(b ^ S[(S[i] + S[j]) & 255])\n"
        "text = bytes(out).decode('utf-8', errors='replace')\n"
        "print(json.dumps({'decoded_outputs': [text], 'byte_len': len(out)}))\n"
    )


def _scrubbed_env() -> dict[str, str]:
    """Minimal env with no API keys, proxy vars, or credentials."""
    env = {"PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1"}
    for key in ("SYSTEMROOT", "WINDIR"):
        if key in os.environ:
            env[key] = os.environ[key]
    return env


_RUNNER_WRAPPER = r'''
import base64, binascii, codecs, hashlib, json, math, os, re, struct, sys, zlib

_ALLOWED = {"base64", "binascii", "codecs", "hashlib", "json", "math",
            "re", "struct", "sys", "zlib"}

def _is_stdlib_path(path):
    try:
        text = os.fspath(path)
        if isinstance(text, bytes):
            text = text.decode("utf-8", "replace")
    except Exception:
        return False
    low = str(text).replace("\\", "/")
    roots = []
    for attr in ("prefix", "base_prefix", "exec_prefix", "base_exec_prefix"):
        val = getattr(sys, attr, "")
        if val:
            roots.append(str(val).replace("\\", "/"))
    return any(low.startswith(root) for root in roots)

def _hook(event, args):
    if event == "import":
        name = str(args[0] or "").split(".", 1)[0] if args else ""
        if name not in _ALLOWED:
            raise PermissionError("blocked import: " + name)
        return
    if event == "open":
        path = args[0] if args else ""
        if not _is_stdlib_path(path):
            raise PermissionError("blocked open: " + str(path))
        return
    if event.startswith(("os.", "subprocess.", "socket.", "ctypes.", "shutil.")):
        raise PermissionError("blocked audit event: " + event)

def _limits():
    try:
        import resource
        mem = int(os.environ.get("REVAI_DECODER_MEM_MB", "512")) * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (mem, mem))
        cpu = int(float(os.environ.get("REVAI_DECODER_CPU_S", "15"))) + 2
        resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
    except Exception:
        pass

with open(sys.argv[1], "r", encoding="utf-8") as _fh:
    _source = _fh.read()
_code = compile(_source, sys.argv[1], "exec")
_limits()
sys.addaudithook(_hook)
_ns = {"__name__": "__main__", "__file__": sys.argv[1], "__builtins__": __builtins__}
exec(_code, _ns)
'''


def run_decoder_verification(
    case_dir: Path,
    *,
    algorithm: str,
    source_va: str,
    input_bytes: bytes,
    decoder_source: str,
    timeout_s: float | None = None,
    sha256: str = "",
) -> dict[str, Any]:
    """AST-validate, execute with stdin input and audit-hook isolation, persist record."""
    case = Path(case_dir)
    stage_dir = case / STAGE_DIRNAME
    stage_dir.mkdir(parents=True, exist_ok=True)
    input_sha = hashlib.sha256(input_bytes).hexdigest()
    bound = _timeout_s(timeout_s)

    base_record: dict[str, Any] = {
        "schema": "revai-verified-decodings/v1",
        "sha256": sha256 or (case.name if len(case.name) == 64 else case.parent.name),
        "algorithm": algorithm,
        "source_va": source_va,
        "input_sha256": input_sha,
        "decoded_outputs": [],
        "verified": False,
        "exit_code": None,
        "timeout_s": bound,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }

    safe, issues = validate_decoder_source(decoder_source)
    if not safe:
        base_record["error"] = "ast_rejected"
        base_record["issues"] = issues
        _persist_output(case, base_record)
        return base_record

    script_path = stage_dir / SCRIPT_NAME
    script_path.write_text(decoder_source, encoding="utf-8")

    env = _scrubbed_env()
    env["REVAI_DECODER_CPU_S"] = str(bound)
    try:
        proc = run_process_group(
            [sys.executable, "-I", "-c", _RUNNER_WRAPPER, str(script_path)],
            timeout=bound,
            cwd=str(stage_dir),
            env=env,
            capture_output=True,
            text=False,
            input=input_bytes,
        )
    except subprocess.TimeoutExpired:
        base_record["exit_code"] = 124
        base_record["error"] = f"timeout after {bound}s"
        _persist_output(case, base_record)
        return base_record

    stdout_text = (proc.stdout or b"").decode("utf-8", errors="replace") if isinstance(proc.stdout, bytes) else str(proc.stdout or "")
    stderr_text = (proc.stderr or b"").decode("utf-8", errors="replace") if isinstance(proc.stderr, bytes) else str(proc.stderr or "")
    base_record["exit_code"] = int(proc.returncode)
    if proc.returncode != 0:
        base_record["error"] = (stderr_text or stdout_text or "decoder failed").strip()[:400]
        _persist_output(case, base_record)
        return base_record

    try:
        parsed = json.loads(stdout_text.strip())
    except json.JSONDecodeError as exc:
        base_record["error"] = f"invalid_json_output: {exc}"
        _persist_output(case, base_record)
        return base_record

    outputs = parsed.get("decoded_outputs") if isinstance(parsed, dict) else None
    if not isinstance(outputs, list) or not outputs:
        base_record["error"] = "empty_decoded_outputs"
        _persist_output(case, base_record)
        return base_record

    base_record["decoded_outputs"] = [str(o) for o in outputs]
    base_record["verified"] = True
    base_record["error"] = None
    _persist_output(case, base_record)
    return base_record


def _persist_output(case_dir: Path, payload: dict[str, Any]) -> Path:
    out_path = Path(case_dir) / OUTPUT_NAME
    to_write = dict(payload)
    if os.environ.get("REVAI_RUN_ID") and to_write.get("sha256"):
        try:
            from v2_lib import stamp_case_artifact
            to_write = stamp_case_artifact(to_write, str(to_write["sha256"]), OUTPUT_NAME)
        except Exception:
            pass
    out_path.write_text(json.dumps(to_write, indent=2, ensure_ascii=False), encoding="utf-8")
    return out_path


def detect_xor_pe_overlay_hypothesis(sample_path: Path) -> dict[str, Any] | None:
    """Detect single-byte XOR-encoded embedded PE payloads in PE overlays / post-cert tails.

    Pure static byte inspection — never executes the sample. Returns a ready
    hypothesis dict compatible with `run_decoder_verification()` when found.
    """
    try:
        import struct as _struct
        sp = Path(sample_path)
        if sp.stat().st_size > MAX_SAMPLE_READ_BYTES:
            return None
        data = sp.read_bytes()
    except OSError:
        return None
    if len(data) < 0x200 or data[:2] != b"MZ":
        return None
    # Locate end of PE sections and end of Authenticode security directory (if any).
    try:
        e_lfanew = _struct.unpack_from("<I", data, 0x3C)[0]
        if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            return None
        num_sec = _struct.unpack_from("<H", data, e_lfanew + 6)[0]
        opt_size = _struct.unpack_from("<H", data, e_lfanew + 20)[0]
        opt_off = e_lfanew + 24
        magic = _struct.unpack_from("<H", data, opt_off)[0]
        dd_off = opt_off + (112 if magic == 0x20B else 96)
        sec_end = 0
        sec_tbl = opt_off + opt_size
        for i in range(num_sec):
            off = sec_tbl + i * 40
            raw_size, raw_ptr = _struct.unpack_from("<II", data, off + 16)
            sec_end = max(sec_end, raw_ptr + raw_size)
        cert_end = 0
        if dd_off + 40 <= len(data):
            cert_off, cert_sz = _struct.unpack_from("<II", data, dd_off + 32)
            if cert_off and cert_sz:
                cert_end = cert_off + cert_sz
    except Exception:
        return None

    scan_start = max(sec_end, cert_end)
    if scan_start <= 0 or len(data) - scan_start < 1024:
        return None
    tail = data[scan_start:]
    # Probe single-byte XOR keys (1..255) for an MZ header followed by XOR'd "This program"
    # within the first 256 bytes of the embedded PE stub.
    stub_needle = b"This program"
    for pos in range(0, min(len(tail) - 128, 65536)):
        key = tail[pos] ^ ord("M")
        if key == 0:
            continue
        if (tail[pos + 1] ^ key) != ord("Z"):
            continue
        xored_stub = bytes(b ^ key for b in tail[pos:pos + 128])
        if stub_needle in xored_stub:
            blob = tail[pos:pos + 256 * 1024]
            decoded_full = bytes(b ^ key for b in blob)
            decoded_sha = hashlib.sha256(decoded_full).hexdigest()
            return {
                "algorithm": "xor",
                "source_va": f"overlay+{hex(scan_start + pos)}",
                "post_cert_overlay": bool(cert_end and (scan_start + pos) >= cert_end),
                "overlay_offset": scan_start + pos,
                "overlay_bytes": len(tail) - pos,
                "key_hex": f"{key:02x}",
                "decoded_prefix_sha256": decoded_sha,
                "input_hex": blob[:4096].hex(),
            }
    return None


def _build_overlay_xor_decoder_script(key_hex: str) -> str:
    return (
        "import binascii, hashlib, json, re, sys\n"
        f"KEY = binascii.unhexlify({key_hex!r})\n"
        "data = sys.stdin.buffer.read()\n"
        "out = bytes(b ^ KEY[i % len(KEY)] for i, b in enumerate(data))\n"
        "is_pe = out[:2] == b'MZ'\n"
        "strs = [m.decode('ascii', 'ignore') for m in re.findall(rb'[\\x20-\\x7e]{6,100}', out)][:25]\n"
        "print(json.dumps({'decoded_outputs': strs or ['MZ' if is_pe else ''], 'is_pe': is_pe, 'byte_len': len(out), 'decoded_sha256': hashlib.sha256(out).hexdigest()}))\n"
    )


def run_for_case(sha: str, *, case_dir: Path | None = None) -> dict[str, Any]:
    """Fail-safe wrapper: any decoder-verification bug must never crash the spine."""
    try:
        return _run_for_case_impl(sha, case_dir=case_dir)
    except Exception as exc:  # noqa: BLE001
        root = Path(case_dir) if case_dir is not None else None
        payload = {
            "schema": "revai-verified-decodings/v1",
            "sha256": sha,
            "algorithm": None,
            "source_va": None,
            "input_sha256": None,
            "decoded_outputs": [],
            "verified": False,
            "exit_code": None,
            "skipped": True,
            "error": f"decoder_verify_internal_error: {type(exc).__name__}: {exc}",
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }
        if root is not None:
            try:
                _persist_output(root, payload)
            except Exception:
                pass
        return {"ok": False, "result": payload}


_CRYPTO_LEAD_RE = __import__("re").compile(
    r"\b(aes(?:[-_ ]?(?:128|192|256))?(?:[-_ ]?(?:gcm|cbc|ecb|ctr))?|"
    r"chacha20|salsa20|rc4|xor|rsa|sha-?256|pbkdf2|license\.dat|overlay)\b",
    __import__("re").IGNORECASE,
)


def _collect_crypto_leads(root: Path) -> list[dict[str, Any]]:
    """Inspect deep_dive/agentic_deep_dive.json and 01-tools-raw.json for
    crypto/config leads when no explicit decoder hypothesis.json was emitted."""
    leads: list[dict[str, Any]] = []
    seen: set[str] = set()
    dd_path = root / "deep_dive" / "agentic_deep_dive.json"
    if dd_path.is_file():
        try:
            dd = json.loads(dd_path.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            dd = {}
        for h in (dd.get("history") or []):
            if not isinstance(h, dict):
                continue
            tool = str(h.get("tool") or "")
            if tool not in ("domain:crypto", "domain:unpacking", "domain:config", "payload_feedback"):
                continue
            res = h.get("result") if isinstance(h.get("result"), dict) else {}
            text = str(res.get("answer") or res.get("summary") or "")
            if not text:
                continue
            if tool == "domain:crypto" or _CRYPTO_LEAD_RE.search(text):
                matches = sorted({m.group(0).lower() for m in _CRYPTO_LEAD_RE.finditer(text)})
                key = f"{tool}:{'|'.join(matches)}"
                if key in seen:
                    continue
                seen.add(key)
                leads.append({
                    "source": tool,
                    "indicators": matches[:10],
                    "excerpt": text[:240],
                })
    tr_path = root / "deep_dive" / "01-tools-raw.json"
    if tr_path.is_file():
        try:
            tr = json.loads(tr_path.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            tr = {}
        if isinstance(tr, dict):
            pf = tr.get("payload_feedback") if isinstance(tr.get("payload_feedback"), dict) else {}
            if pf.get("ok"):
                leads.append({
                    "source": "payload_feedback",
                    "indicators": ["unpacked_payload"],
                    "excerpt": str(pf.get("payload_path") or "")[:200],
                })
            lief = tr.get("lief") if isinstance(tr.get("lief"), dict) else {}
            ov_sz = int(((lief.get("overlay") or {}).get("size") or 0) if isinstance(lief.get("overlay"), dict) else (lief.get("overlay_size") or 0))
            if ov_sz >= 4096:
                leads.append({
                    "source": "lief.overlay",
                    "indicators": ["overlay"],
                    "excerpt": f"overlay size {ov_sz} bytes",
                })
    return leads[:12]


def _run_for_case_impl(sha: str, *, case_dir: Path | None = None) -> dict[str, Any]:
    """Orchestrator entrypoint: emit verified_decodings.json from hypothesis spec or deterministic XOR-PE overlay probe."""
    if not decoder_verify_enabled():
        return {"ok": True, "skipped": True, "reason": "REVAI_ENABLE_DECODER_VERIFY=0"}
    if case_dir is None:
        from v2_lib import case_dir as _cd
        case_dir = _cd(sha)
    root = Path(case_dir)
    hyp_path = root / STAGE_DIRNAME / "hypothesis.json"
    if not hyp_path.is_file():
        # Deterministic fallback: probe sample binary for post-cert / overlay XOR-encoded PE.
        sample_path = None
        for _meta_p in (root / "execution-context.json", root / "deep_dive" / "01-tools-raw.json"):
            if _meta_p.is_file():
                try:
                    _md = json.loads(_meta_p.read_text(encoding="utf-8", errors="replace"))
                    _sp = _md.get("sample_path") or _md.get("_sample_path")
                    if _sp and Path(str(_sp)).is_file():
                        sample_path = Path(str(_sp))
                        break
                except Exception:
                    pass
        if sample_path is None:
            try:
                from v2_lib import load_session
                _sess = load_session(sha)
                if _sess.get("sample_path") and Path(_sess["sample_path"]).is_file():
                    sample_path = Path(_sess["sample_path"])
            except Exception:
                pass
        auto_hyp = detect_xor_pe_overlay_hypothesis(sample_path) if sample_path else None
        if auto_hyp:
            try:
                auto_input = bytes.fromhex(str(auto_hyp.get("input_hex") or ""))
            except ValueError:
                auto_input = b""
            rec = run_decoder_verification(
                root,
                algorithm="xor",
                source_va=str(auto_hyp["source_va"]),
                input_bytes=auto_input,
                decoder_source=_build_overlay_xor_decoder_script(auto_hyp["key_hex"]),
                sha256=sha,
            )
            rec["key_hex"] = auto_hyp["key_hex"]
            rec["post_cert_overlay"] = auto_hyp["post_cert_overlay"]
            rec["overlay_bytes"] = auto_hyp["overlay_bytes"]
            rec["auto_detected"] = True
            _persist_output(root, rec)
            return {"ok": bool(rec.get("verified")), "result": rec}
        leads_observed = _collect_crypto_leads(root)
        payload = {
            "schema": "revai-verified-decodings/v1",
            "sha256": sha,
            "algorithm": None,
            "source_va": None,
            "input_sha256": None,
            "decoded_outputs": [],
            "verified": False,
            "exit_code": None,
            "skipped": True,
            "leads_observed": leads_observed,
            "reason": (
                "crypto_lead_without_static_key_material"
                if leads_observed
                else "no_decoder_hypothesis"
            ),
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }
        _persist_output(root, payload)
        return {"ok": True, "skipped": True, "result": payload}
    try:
        hyp = json.loads(hyp_path.read_text(encoding="utf-8"))
        if not isinstance(hyp, dict):
            raise ValueError("hypothesis.json must contain a JSON object")
        alg = str(hyp.get("algorithm") or "").lower()
        slice_bytes = bytes.fromhex(str(hyp.get("input_hex") or ""))
        key_hex = str(hyp.get("key_hex") or "")
    except Exception as exc:  # malformed hypothesis must never crash the spine
        payload = {
            "schema": "revai-verified-decodings/v1",
            "sha256": sha,
            "algorithm": None,
            "source_va": None,
            "input_sha256": None,
            "decoded_outputs": [],
            "verified": False,
            "exit_code": None,
            "skipped": True,
            "error": f"invalid_hypothesis: {type(exc).__name__}: {exc}",
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }
        _persist_output(root, payload)
        return {"ok": False, "result": payload}
    if alg == "xor":
        src = build_xor_decoder_script(key_hex)
    elif alg == "rc4":
        src = build_rc4_decoder_script(key_hex)
    else:
        src = str(hyp.get("decoder_source") or "")
    rec = run_decoder_verification(
        root,
        algorithm=alg or "custom",
        source_va=str(hyp.get("source_va") or ""),
        input_bytes=slice_bytes,
        decoder_source=src,
        sha256=sha,
    )
    return {"ok": bool(rec.get("verified")), "result": rec}


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="RE-3 sandboxed pure-Python decoder verifier")
    ap.add_argument("sha")
    args = ap.parse_args(argv)
    res = run_for_case(args.sha)
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
