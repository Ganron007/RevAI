"""revai.core — decomposed domain submodules for RevAI v2.0.0.

Dual-layout safe: works identically under repo layout (`from revai.core import ...`)
and deployed VM flat layout (`from core import ...`).
"""
from __future__ import annotations

__all__ = [
    "evidence_pack",
    "tool_manifest",
    "llm_transport",
    "report_defs",
]
