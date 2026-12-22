#!/usr/bin/env python3
"""v2_lib.py — slim compatibility facade over `revai/core/` (v2.0.0).

All domain logic lives in cohesive submodules under `revai/core/`:
  - `evidence_pack.py` — mode-keyed `case_dir`, provenance, scrubbers, dynamic packs
  - `llm_transport.py` — LLM HTTP client, provider adapters, reasoning, budget, retries
  - `tool_manifest.py` — `TOOL_MANIFEST`, tool runners, `malcat_analyze`
  - `report_defs.py`   — report sections, row-manifest builders, evidence cards

Dual-layout safe: works identically under repo checkout (`revai.core.*`) and
deployed VM flat layout (`/opt/scripts/core/*`). `McpGhidraClient` and the
legacy flat case-dir fallback are retired in v2.0.0.
"""
from __future__ import annotations

if __package__ and __package__.startswith("revai"):
    from revai.core import evidence_pack as _evidence_pack
    from revai.core import llm_transport as _llm_transport
    from revai.core import report_defs as _report_defs
    from revai.core import tool_manifest as _tool_manifest
    from revai.core.evidence_pack import *  # noqa: F401,F403
    from revai.core.llm_transport import *  # noqa: F401,F403
    from revai.core.report_defs import *  # noqa: F401,F403
    from revai.core.tool_manifest import *  # noqa: F401,F403
else:
    from core import evidence_pack as _evidence_pack
    from core import llm_transport as _llm_transport
    from core import report_defs as _report_defs
    from core import tool_manifest as _tool_manifest
    from core.evidence_pack import *  # noqa: F401,F403
    from core.llm_transport import *  # noqa: F401,F403
    from core.report_defs import *  # noqa: F401,F403
    from core.tool_manifest import *  # noqa: F401,F403

# Explicit exports for private/underscore helpers referenced across pipeline modules
# and contract tests (wildcard import skips leading-underscore symbols).
_SUBMODULES = (_evidence_pack, _llm_transport, _tool_manifest, _report_defs)
for _mod in _SUBMODULES:
    for _k, _v in vars(_mod).items():
        if _k.startswith("__"):
            continue
        globals().setdefault(_k, _v)
del _mod, _k, _v

# Make `v2_lib` globals stay usable if needed
__all__ = sorted(k for k in globals() if not k.startswith("__"))


import sys as _sys
import types as _types


class _FacadeModule(_types.ModuleType):
    """Mirror attribute mutations (e.g. monkeypatch.setattr) into submodules."""

    def __setattr__(self, name, value):
        super().__setattr__(name, value)
        for _m in (_evidence_pack, _llm_transport, _tool_manifest, _report_defs):
            if name in _m.__dict__:
                _m.__dict__[name] = value

    def __delattr__(self, name):
        super().__delattr__(name)
        for _m in (_evidence_pack, _llm_transport, _tool_manifest, _report_defs):
            if name in _m.__dict__:
                _m.__dict__.pop(name, None)


_sys.modules[__name__].__class__ = _FacadeModule
