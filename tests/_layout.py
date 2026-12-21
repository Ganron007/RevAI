#!/usr/bin/env python3
"""Locate a module that lives in two different layouts and gate platform skips.

The repository keeps its Python modules under `revai/`; the VM deploys the same
files FLAT into `/opt/scripts` (see AGENTS.md section 2, the deploy contract).
`scripts/deploy.sh` copies files but never deletes, so both spellings can exist
at once and the repo layout must win -- a stale flat leftover should never
shadow the file under test.

Without this, `tests/test_case_dir_coherence.py` and `tests/test_cff_detector.py`
raised FileNotFoundError at COLLECTION time on the VM, so the two tripwires
guarding the mode-keyed-path and deobfuscation defects could not run in the one
environment where those defects actually bite. A test that only runs in half the
supported layouts is not a tripwire.

Platform-dependent skip ledger (explicitly gated rather than silently ignored):
- ``bash_is_usable()``: skips shell-script syntax/behavior tests on Windows hosts
  where ``bash`` resolves to the WSL launcher with no usable distribution.
- ``loopback_is_usable()``: skips local HTTP/TCP loopback tests in restricted
  sandboxes that block ``127.0.0.1`` socket binds or connects.
- Live-VM / Linux-only tool tests (Ghidra headless, IDA Pro, r2, UPX, ``bash``)
  remain skipped when the external binary/service is absent offline.

Used at module import time, so it must not import anything from `revai`.
"""
from __future__ import annotations

import subprocess
import socket
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def resolve(relpath: str) -> Path:
    """Return the first existing candidate for `relpath`, repo layout first.

    `relpath` is relative to the repo root, e.g. "revai/quick_scan_v2.py".
    Candidates are the repo path itself, then the same path with a leading
    "revai/" stripped (the flat VM layout), then the bare basename under the
    root (how `extensions/` content lands).
    """
    rel = Path(relpath)
    parts = rel.parts
    candidates = [ROOT / rel]
    if parts and parts[0] == "revai":
        candidates.append(ROOT.joinpath(*parts[1:]))
    candidates.append(ROOT / rel.name)
    for cand in candidates:
        if cand.is_file():
            return cand
    return candidates[0]  # let the caller raise with the canonical path


def source(relpath: str) -> str:
    """Read a module's text through :func:`resolve`."""
    return resolve(relpath).read_text(errors="replace")


def add_module_dir(relpath: str) -> None:
    """Put a module's directory on sys.path so `import <name>` resolves.

    The flat VM layout is found because pytest runs with cwd=/opt/scripts, which
    python -m pytest places on sys.path; the repo layout is added explicitly.
    """
    d = resolve(relpath).parent
    if str(d) not in sys.path:
        sys.path.insert(0, str(d))


def code_files() -> list[Path]:
    """Every pipeline .py file, in whichever layout we are in.

    The sanctioned way to ENUMERATE the code tree. A test that globs
    `ROOT / "revai"` itself is exactly what the layout tripwire exists to
    catch -- the flat VM deploy has no such directory -- so enumeration goes
    through here instead of through a hand-written path.

    Repo layout: <root>/revai/*.py. Flat layout: <root>/*.py (the deployed
    scripts), which is where resolve() lands for any revai/<name>.py.
    """
    root = ROOT
    repo_dir = root / "revai"
    if repo_dir.is_dir():
        return sorted(p for p in repo_dir.glob("*.py") if p.is_file())
    return sorted(p for p in root.glob("*.py") if p.is_file())


def bash_is_usable() -> bool:
    """Whether this host can execute its discovered ``bash`` binary.

    Windows can resolve ``bash`` to the WSL launcher even when no usable WSL
    distribution is installed or permitted. Shell tests should skip in that
    environment rather than report a syntax defect from the launcher.
    """
    try:
        result = subprocess.run(
            ["bash", "--version"], capture_output=True, text=True, timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def loopback_is_usable() -> bool:
    """Whether a process can connect to a local TCP listener on this host."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        client.settimeout(1)
        client.connect(server.getsockname())
        return True
    except OSError:
        return False
    finally:
        client.close()
        server.close()
