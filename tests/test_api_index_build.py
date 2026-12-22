"""Dry-run & schema verification tests for scripts/build-api-index.sh (R4)."""
from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from _layout import add_module_dir, resolve


def test_build_api_index_script_contract() -> None:
    script = resolve("scripts/build-api-index.sh")
    if not script.is_file():
        pytest.skip("scripts/build-api-index.sh not present on flat VM deploy")
    raw = script.read_bytes()
    assert b"\r\n" not in raw, "build-api-index.sh must use LF line endings"
    text = raw.decode("utf-8")
    for flag in ("--work", "--out", "--sdk-dir", "--ddi-dir", "--sdk-only", "--help"):
        assert flag in text, f"missing expected CLI flag {flag}"
    assert "revai/api_index_build.py" in text
    assert "assets/api_index/malapi.json" in text


def test_api_index_build_synthetic_schema(tmp_path: Path) -> None:
    add_module_dir("revai/api_index_build.py")
    builder = resolve("revai/api_index_build.py")

    malapi_path = tmp_path / "malapi.json"
    malapi_path.write_text(
        json.dumps(
            [
                {
                    "name": "VirtualAlloc",
                    "description": "Allocates virtual memory in a process.",
                    "attacks": ["Injection"],
                    "library": "kernel32.dll",
                    "parameters": [
                        {"name": "lpAddress", "description": "Starting address."},
                        {"name": "dwSize", "description": "Region size in bytes."},
                    ],
                }
            ]
        ),
        encoding="utf-8",
    )

    sdk_dir = tmp_path / "sdk-content"
    sdk_dir.mkdir()
    (sdk_dir / "nf-memoryapi-virtualalloc.md").write_text(
        "---\n"
        "title: VirtualAlloc function (memoryapi.h)\n"
        "description: Reserves, commits, or changes the state of a region of pages.\n"
        "req.dll: Kernel32.dll\n"
        "req.header: memoryapi.h\n"
        "---\n\n"
        "## Syntax\n\n"
        "```cpp\nLPVOID VirtualAlloc(LPVOID lpAddress, SIZE_T dwSize, DWORD flAllocationType, DWORD flProtect);\n```\n\n"
        "## Parameters\n\n"
        "### -param lpAddress\n\nStarting address.\n",
        encoding="utf-8",
    )

    out_db = tmp_path / "api_index_test.db"
    proc = subprocess.run(
        [
            sys.executable,
            str(builder),
            "--malapi",
            str(malapi_path),
            "--sdk-api",
            str(sdk_dir),
            "--out",
            str(out_db),
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert out_db.is_file()

    con = sqlite3.connect(out_db)
    try:
        tables = {
            row[0]
            for row in con.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        assert {"meta", "api", "api_param", "malapi", "attack", "api_attack"} <= tables
        api_names = {row[0] for row in con.execute("SELECT name FROM api").fetchall()}
        assert "VirtualAlloc" in api_names
        attack_names = {row[0] for row in con.execute("SELECT name FROM attack").fetchall()}
        assert "Injection" in attack_names
        meta_keys = {row[0] for row in con.execute("SELECT key FROM meta").fetchall()}
        assert "schema_version" in meta_keys
    finally:
        con.close()
