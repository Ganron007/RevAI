"""RevAI package metadata."""
from __future__ import annotations

from pathlib import Path
import re


def _read_version() -> str:
    """Read the package version from pyproject.toml, with flat-VM fallback."""
    pyproject = Path(__file__).resolve().parent.parent / "pyproject.toml"
    if pyproject.is_file():
        text = pyproject.read_text(encoding="utf-8", errors="replace")
        m_proj = re.search(r"(?ms)^\[project\]\s*(.*?)(?=^\[|\Z)", text)
        if m_proj:
            m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', m_proj.group(1))
            if m:
                return m.group(1)
    return "1.1.0"


__version__ = _read_version()
__all__ = ["__version__"]
