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

MAX_TIMEOUT_S = 15
DEFAULT_TIMEOUT_S = 10
OUTPUT_NAME = "verified_decodings.json"
SCRIPT_NAME = "decoder_verify.py"
STAGE_DIRNAME = "decoder_verify"

ALLOWED_IMPORTS = frozenset({
    "base64", "binascii", "codecs", "hashlib", "json", "math", "re", "struct",
    "sys", "zlib",
})
FORBIDDEN_CALLS = frozenset({"eval", "exec", "compile", "__import__", "input", "breakpoint"})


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
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id in FORBIDDEN_CALLS:
                issues.append(f"forbidden_call: {node.func.id}")
            elif node.func.id == "open":
                mode_arg = node.args[1] if len(node.args) >= 2 else None
                for kw in node.keywords:
                    if kw.arg == "mode":
                        mode_arg = kw.value
                        break
                if mode_arg is not None and isinstance(mode_arg, ast.Constant):
                    if any(ch in str(mode_arg.value) for ch in ("w", "a", "x", "+")):
                        issues.append("forbidden_write_open")
                elif mode_arg is not None:
                    issues.append("forbidden_dynamic_open_mode")
    return not issues, issues


def build_xor_decoder_script(key_hex: str) -> str:
    """Return a minimal pure-Python standalone XOR decoder script."""
    return (
        "import binascii, json, sys\n"
        f"KEY = binascii.unhexlify({key_hex!r})\n"
        "data = open(sys.argv[1], 'rb').read()\n"
        "out = bytes(b ^ KEY[i % len(KEY)] for i, b in enumerate(data))\n"
        "text = out.decode('utf-8', errors='replace')\n"
        "print(json.dumps({'decoded_outputs': [text], 'byte_len': len(out)}))\n"
    )


def build_rc4_decoder_script(key_hex: str) -> str:
    """Return a minimal pure-Python standalone RC4 decoder script."""
    return (
        "import binascii, json, sys\n"
        f"KEY = binascii.unhexlify({key_hex!r})\n"
        "data = open(sys.argv[1], 'rb').read()\n"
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
    """AST-validate, write, execute `decoder_verify.py`, and persist `verified_decodings.json`."""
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
    slice_path = stage_dir / "input_slice.bin"
    script_path.write_text(decoder_source, encoding="utf-8")
    slice_path.write_bytes(input_bytes)
    try:
        os.chmod(slice_path, 0o444)
    except OSError:
        pass

    try:
        proc = subprocess.run(
            [sys.executable, "-I", str(script_path), str(slice_path)],
            cwd=str(stage_dir),
            env=_scrubbed_env(),
            capture_output=True,
            text=True,
            timeout=bound,
            encoding="utf-8",
            errors="replace",
        )
    except subprocess.TimeoutExpired:
        base_record["exit_code"] = 124
        base_record["error"] = f"timeout after {bound}s"
        _persist_output(case, base_record)
        return base_record
    finally:
        try:
            os.chmod(slice_path, 0o644)
        except OSError:
            pass

    base_record["exit_code"] = int(proc.returncode)
    if proc.returncode != 0:
        base_record["error"] = (proc.stderr or proc.stdout or "decoder failed").strip()[:400]
        _persist_output(case, base_record)
        return base_record

    try:
        parsed = json.loads((proc.stdout or "").strip())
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


def run_for_case(sha: str, *, case_dir: Path | None = None) -> dict[str, Any]:
    """Orchestrator entrypoint: emit verified_decodings.json from hypothesis spec if present."""
    if not decoder_verify_enabled():
        return {"ok": True, "skipped": True, "reason": "REVAI_ENABLE_DECODER_VERIFY=0"}
    if case_dir is None:
        from v2_lib import case_dir as _cd
        case_dir = _cd(sha)
    root = Path(case_dir)
    hyp_path = root / STAGE_DIRNAME / "hypothesis.json"
    if not hyp_path.is_file():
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
            "reason": "no decoder hypothesis emitted by deep dive",
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }
        _persist_output(root, payload)
        return {"ok": True, "skipped": True, "result": payload}
    hyp = json.loads(hyp_path.read_text(encoding="utf-8"))
    alg = str(hyp.get("algorithm") or "").lower()
    slice_bytes = bytes.fromhex(hyp.get("input_hex") or "")
    key_hex = str(hyp.get("key_hex") or "")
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
