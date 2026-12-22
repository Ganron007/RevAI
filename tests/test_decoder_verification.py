"""Unit tests for RE-3 sandboxed pure-Python decoder verification node."""
from __future__ import annotations

import json

from _layout import add_module_dir

add_module_dir("revai/decoder_verify.py")
import decoder_verify as dv  # noqa: E402


def _rc4(key: bytes, data: bytes) -> bytes:
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 255
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = bytearray()
    for b in data:
        i = (i + 1) & 255
        j = (j + S[i]) & 255
        S[i], S[j] = S[j], S[i]
        out.append(b ^ S[(S[i] + S[j]) & 255])
    return bytes(out)


def test_xor_round_trip_verified(tmp_path):
    secret = b"http://decoded.example.invalid/c2"
    key = b"\x5a\x3c"
    enc = bytes(b ^ key[i % len(key)] for i, b in enumerate(secret))
    rec = dv.run_decoder_verification(
        tmp_path,
        algorithm="xor",
        source_va="0x4013a0",
        input_bytes=enc,
        decoder_source=dv.build_xor_decoder_script(key.hex()),
        sha256="a" * 64,
    )
    assert rec["verified"] is True
    assert rec["exit_code"] == 0
    assert rec["decoded_outputs"] == [secret.decode()]
    persisted = json.loads((tmp_path / "verified_decodings.json").read_text(encoding="utf-8"))
    assert persisted["verified"] is True
    assert persisted["source_va"] == "0x4013a0"


def test_rc4_round_trip_verified(tmp_path):
    secret = b"config:host=c2.invalid;port=443"
    key = b"malwarekey"
    enc = _rc4(key, secret)
    rec = dv.run_decoder_verification(
        tmp_path,
        algorithm="rc4",
        source_va="0x402100",
        input_bytes=enc,
        decoder_source=dv.build_rc4_decoder_script(key.hex()),
        sha256="b" * 64,
    )
    assert rec["verified"] is True
    assert rec["decoded_outputs"] == [secret.decode()]


def test_rejects_forbidden_imports_and_exec(tmp_path):
    for bad_src in [
        "import socket\nprint('{}')\n",
        "import subprocess\nsubprocess.run(['id'])\n",
        "eval('1+1')\n",
    ]:
        rec = dv.run_decoder_verification(
            tmp_path,
            algorithm="custom",
            source_va="0x401000",
            input_bytes=b"\x01\x02",
            decoder_source=bad_src,
            sha256="c" * 64,
        )
        assert rec["verified"] is False
        assert rec["error"] == "ast_rejected"


def test_timeout_and_nonzero_exit_fail_closed(tmp_path):
    rec_to = dv.run_decoder_verification(
        tmp_path,
        algorithm="custom",
        source_va="0x401000",
        input_bytes=b"\x01",
        decoder_source="while True:\n    pass\n",
        timeout_s=0.5,
        sha256="d" * 64,
    )
    assert rec_to["verified"] is False
    assert rec_to["exit_code"] == 124
    assert "timeout" in rec_to["error"]

    rec_err = dv.run_decoder_verification(
        tmp_path,
        algorithm="custom",
        source_va="0x401000",
        input_bytes=b"\x01",
        decoder_source="import sys\nsys.exit(3)\n",
        sha256="e" * 64,
    )
    assert rec_err["verified"] is False
    assert rec_err["exit_code"] == 3
