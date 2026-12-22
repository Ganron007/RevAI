"""Benign synthetic OLE macro fixture & olevba triage parser regression tests (R5)."""
from __future__ import annotations

from pathlib import Path

import pytest

from _layout import add_module_dir

add_module_dir("revai/doc_triage_v2.py")
import doc_triage_v2  # noqa: E402

# OLE2 Compound File Binary header magic (D0 CF 11 E0 A1 B1 1A E1) + benign padding.
_OLE2_MAGIC = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1" + b"\x00" * 504


def test_synthetic_ole_magic_detected(tmp_path: Path) -> None:
    fixture = tmp_path / "benign_macro.doc"
    fixture.write_bytes(_OLE2_MAGIC)
    assert doc_triage_v2.magic_kind(fixture) == "ole"


def test_triage_ole_office_parses_clean_no_vba(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture = tmp_path / "clean.doc"
    fixture.write_bytes(_OLE2_MAGIC)

    monkeypatch.setattr(
        doc_triage_v2,
        "run_cmd",
        lambda argv, timeout=120: {
            "rc": 0,
            "stdout": "No VBA macros found.\n",
            "stderr": "",
        },
    )
    res = doc_triage_v2.triage_ole_office(fixture)
    assert res["flags"] == {
        "has_vba": False,
        "autoexec": False,
        "suspicious": False,
        "ioc": False,
    }


def test_triage_ole_office_parses_autoexec_suspicious_ioc(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture = tmp_path / "macro_sample.doc"
    fixture.write_bytes(_OLE2_MAGIC)

    sample_out = (
        "olevba 0.60 - benign synthetic fixture output\n"
        "Type: OLE\n"
        "VBA MACRO Module1.bas\n"
        "+----------+--------------------+--------------------------------+\n"
        "|Type      |Keyword             |Description                     |\n"
        "+----------+--------------------+--------------------------------+\n"
        "|AutoExec  |AutoOpen            |Runs when the Word document open|\n"
        "|Suspicious|CreateObject        |May create an OLE object        |\n"
        "|IOC       |http://example.invalid/ping |URL string            |\n"
        "IOC: http://example.invalid/ping\n"
    )
    monkeypatch.setattr(
        doc_triage_v2,
        "run_cmd",
        lambda argv, timeout=120: {"rc": 0, "stdout": sample_out, "stderr": ""},
    )
    res = doc_triage_v2.triage_ole_office(fixture)
    assert res["flags"] == {
        "has_vba": True,
        "autoexec": True,
        "suspicious": True,
        "ioc": True,
    }
