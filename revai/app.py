"""app.py — RevAI Console Flask app factory & SPA host (v2.0.0).

API routes are organized into Flask Blueprints under `revai/routes/`:
  samples, stages, orchestrator, evidence, annotations, hitl, winre, settings.

The legacy `/legacy` Jinja redirect is retired in v2.0.0.
Dual-layout safe for repo checkout (`revai.routes.*`) and VM `/opt/scripts/routes/*`.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

from flask import Flask, jsonify, send_from_directory

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

if __package__ and __package__.startswith("revai"):
    from revai.routes import (
        _ctx,
        annotations as _annotations,
        evidence as _evidence,
        hitl as _hitl,
        orchestrator as _orchestrator,
        samples as _samples,
        settings as _settings,
        stages as _stages,
        winre as _winre,
    )
    from revai.routes._ctx import *  # noqa: F401,F403
else:
    from routes import (
        _ctx,
        annotations as _annotations,
        evidence as _evidence,
        hitl as _hitl,
        orchestrator as _orchestrator,
        samples as _samples,
        settings as _settings,
        stages as _stages,
        winre as _winre,
    )
    from routes._ctx import *  # noqa: F401,F403

_BLUEPRINTS = (
    _samples,
    _stages,
    _orchestrator,
    _evidence,
    _annotations,
    _hitl,
    _winre,
    _settings,
)

for _mod in _BLUEPRINTS:
    for _k, _v in vars(_mod).items():
        if _k.startswith("__") or _k == "bp":
            continue
        globals().setdefault(_k, _v)
del _mod, _k, _v


def create_app() -> Flask:
    """Create and configure the RevAI Console Flask application."""
    flask_app = Flask(__name__)
    flask_app.before_request(_ctx._validate_sha_url_vars)
    for _mod in _BLUEPRINTS:
        flask_app.register_blueprint(_mod.bp)

    @flask_app.route("/")
    def index():
        return _spa_index()

    @flask_app.route("/assets/<path:filename>")
    def spa_assets(filename: str):
        assets_dir = UI_DIST / "assets"
        if assets_dir.is_dir():
            return send_from_directory(assets_dir, filename)
        return ("", 404)

    @flask_app.route("/favicon.svg")
    @flask_app.route("/favicon.ico")
    def spa_favicon():
        for name in ("favicon.svg", "favicon.ico"):
            p = UI_DIST / name
            if p.is_file():
                return send_from_directory(UI_DIST, name)
        return ("", 204)

    @flask_app.route("/<path:path>")
    def spa_catch_all(path: str):
        """Client-side routes → index.html. Never shadow /api/*."""
        if path.startswith("api/") or path == "api":
            return jsonify({"error": "not found"}), 404
        candidate = (UI_DIST / path).resolve()
        try:
            candidate.relative_to(UI_DIST.resolve())
        except ValueError:
            return _spa_index()
        if candidate.is_file():
            return send_from_directory(UI_DIST, path)
        return _spa_index()

    return flask_app


def _spa_index():
    idx = UI_DIST / "index.html"
    if not idx.is_file():
        return ("SPA build not found. Run `npm run build` in revai/ui.", 503)
    return send_from_directory(UI_DIST, "index.html")


app = create_app()


if __name__ == "__main__":
    import socket
    _hostname = socket.gethostname()
    _local_ip = socket.gethostbyname(_hostname)
    print("=== RevAI Pipeline UI ===")
    print("  Listening on 0.0.0.0:5000")
    print(f"  SPA dist: {UI_DIST} (exists={(UI_DIST / 'index.html').is_file()})")
    print(f"  Open http://{_local_ip}:5000 in browser")
    app.run(host="0.0.0.0", port=5000, debug=False, threaded=True)


import sys as _sys
import types as _types


class _FacadeModule(_types.ModuleType):
    """Mirror attribute mutations (e.g. monkeypatch.setattr) into submodules."""

    def __setattr__(self, name, value):
        super().__setattr__(name, value)
        for _m in (_ctx, *_BLUEPRINTS):
            if name in _m.__dict__:
                _m.__dict__[name] = value

    def __delattr__(self, name):
        super().__delattr__(name)
        for _m in (_ctx, *_BLUEPRINTS):
            if name in _m.__dict__:
                _m.__dict__.pop(name, None)


_sys.modules[__name__].__class__ = _FacadeModule
