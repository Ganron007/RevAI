#!/usr/bin/env python3
"""report_quality.py — slim compatibility facade over `revai/quality/` (v2.0.0).

Gate logic lives in `revai/quality/gates.py` and IoC verification / scrubbing
lives in `revai/quality/ioc_verify.py`. Dual-layout safe for repo checkout
(`revai.quality.*`) and deployed VM flat layout (`/opt/scripts/quality/*`).
"""
from __future__ import annotations

if __package__ and __package__.startswith("revai"):
    from revai.quality import gates as _gates
    from revai.quality import ioc_verify as _ioc_verify
    from revai.quality.gates import *  # noqa: F401,F403
    from revai.quality.ioc_verify import *  # noqa: F401,F403
else:
    from quality import gates as _gates
    from quality import ioc_verify as _ioc_verify
    from quality.gates import *  # noqa: F401,F403
    from quality.ioc_verify import *  # noqa: F401,F403

for _mod in (_ioc_verify, _gates):
    for _k, _v in vars(_mod).items():
        if _k.startswith("__"):
            continue
        globals().setdefault(_k, _v)
del _mod, _k, _v


import sys as _sys
import types as _types


class _FacadeModule(_types.ModuleType):
    """Mirror attribute mutations (e.g. monkeypatch.setattr) into submodules."""

    def __setattr__(self, name, value):
        super().__setattr__(name, value)
        for _m in (_ioc_verify, _gates):
            if name in _m.__dict__:
                _m.__dict__[name] = value

    def __delattr__(self, name):
        super().__delattr__(name)
        for _m in (_ioc_verify, _gates):
            if name in _m.__dict__:
                _m.__dict__.pop(name, None)


_sys.modules[__name__].__class__ = _FacadeModule
