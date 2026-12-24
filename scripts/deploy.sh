#!/usr/bin/env bash
# deploy.sh — manifest-driven deploy for RevAI on a REMnux analysis VM (v2.0.0).
# Run from the repo root as a user with passwordless sudo, or as root.
#
# Reads deploy-manifest.json, syncs every declared file (including revai/core,
# revai/routes, revai/quality, revai/ui/dist, tests/ fixtures, docs/), records
# /opt/scripts/.deploy-receipt.json, and prunes stale files from the prior
# receipt without ever touching protected runtime directories.
#
# Usage:
#   ./scripts/deploy.sh [--restart]

set -euo pipefail

RESTART=0
if [[ "${1:-}" == "--restart" ]]; then
    RESTART=1
fi

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MANIFEST="$REPO_ROOT/deploy-manifest.json"

ok()   { echo "[OK]   $1"; }
warn() { echo "[WARN] $1"; }
fail() { echo "[FAIL] $1"; exit 1; }

[[ -f "$MANIFEST" ]] || fail "deploy-manifest.json not found at $MANIFEST"

# Ensure target directories exist
sudo mkdir -p /opt/scripts
sudo mkdir -p /opt/revai/{config,bin,hitl,signatures,api_index}
sudo mkdir -p /opt/samples/{incoming,shortlist,corpus,logs,sessions}

# ---------------------------------------------------------------------------
# Build Console UI first so deploy-manifest.json ships fresh revai/ui/dist
# ---------------------------------------------------------------------------
if [[ -d "$REPO_ROOT/revai/ui" ]]; then
    if command -v npm >/dev/null 2>&1; then
        ok "Building Console UI ..."
        pushd "$REPO_ROOT/revai/ui" >/dev/null
        (npm ci || npm install) >/dev/null 2>&1
        npm run build
        popd >/dev/null
        ok "Console UI built at revai/ui/dist"
    else
        warn "npm not found — skipping Console UI build. Install Node.js (>=18) to build it."
    fi
fi

# ---------------------------------------------------------------------------
# Manifest-driven sync + stale-file pruning via deploy receipt
# ---------------------------------------------------------------------------
ok "Syncing files from deploy-manifest.json ..."
sudo python3 - "$REPO_ROOT" "$MANIFEST" <<'PY'
import fnmatch
import hashlib
import json
import os
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

repo_root = Path(sys.argv[1]).resolve()
manifest_path = Path(sys.argv[2]).resolve()
manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
receipt_path = Path(manifest["receipt_path"])
protected = tuple(manifest.get("protected_prefixes", []))

def is_protected(path_str: str) -> bool:
    return any(path_str.startswith(p) for p in protected)

def excluded(rel_parts: tuple[str, ...], name: str, patterns: list[str]) -> bool:
    for pat in patterns:
        if any(fnmatch.fnmatch(part, pat) for part in rel_parts) or fnmatch.fnmatch(name, pat):
            return True
    return False

def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

prev_files: set[str] = set()
if receipt_path.is_file():
    try:
        prev = json.loads(receipt_path.read_text(encoding="utf-8"))
        prev_files = set(prev.get("files", {}).keys())
    except Exception:
        prev_files = set()

new_files: dict[str, str] = {}
for m in manifest.get("mappings", []):
    src = repo_root / m["src"]
    dst = Path(m["dst"])
    excl = list(m.get("exclude", []))
    optional = bool(m.get("optional", False))
    if not src.exists():
        if optional:
            print(f"[WARN] optional mapping missing, skipped: {m['src']}")
            continue
        raise SystemExit(f"[FAIL] required mapping missing: {m['src']}")
    if src.is_file():
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        new_files[str(dst)] = sha256_file(dst)
    elif src.is_dir():
        dst.mkdir(parents=True, exist_ok=True)
        for root_dir, dirnames, filenames in os.walk(src):
            cur = Path(root_dir)
            rel_dir = cur.relative_to(src)
            dirnames[:] = [
                d for d in sorted(dirnames)
                if not excluded(rel_dir.parts + (d,), d, excl)
            ]
            for fname in sorted(filenames):
                rel_file = rel_dir / fname
                if excluded(rel_file.parts, fname, excl):
                    continue
                sfile = cur / fname
                dfile = dst / rel_file
                dfile.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(sfile, dfile)
                new_files[str(dfile)] = sha256_file(dfile)

# Prune stale files recorded in the prior receipt that are no longer shipped
pruned = []
for old_path in sorted(prev_files - set(new_files.keys())):
    if is_protected(old_path):
        continue
    p = Path(old_path)
    if p.is_file() or p.is_symlink():
        p.unlink(missing_ok=True)
        pruned.append(old_path)
        # Remove empty parent dirs up to /opt/scripts or /opt/revai
        parent = p.parent
        while parent not in (Path("/opt/scripts"), Path("/opt/revai"), Path("/")):
            try:
                parent.rmdir()
                parent = parent.parent
            except OSError:
                break

receipt = {
    "schema_version": manifest.get("schema_version", 1),
    "deployed_at": datetime.now(timezone.utc).isoformat(),
    "file_count": len(new_files),
    "pruned_count": len(pruned),
    "files": new_files,
}
receipt_path.parent.mkdir(parents=True, exist_ok=True)
receipt_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
print(f"[OK]   Synced {len(new_files)} files; pruned {len(pruned)} stale files; receipt={receipt_path}")
PY

# ---------------------------------------------------------------------------
# Deploy the offline Windows-API lookup index (api_lookup)
# ---------------------------------------------------------------------------
API_INDEX_DST=/opt/revai/api_index/api_index.db
if [[ -f "$REPO_ROOT/assets/api_index/api_index.db" ]]; then
    if [[ ! -f "$API_INDEX_DST" || "${REVAI_FORCE_API_INDEX:-0}" == "1" ]]; then
        ok "Deploying bundled API lookup index to /opt/revai/api_index/ ..."
        sudo cp -a "$REPO_ROOT/assets/api_index/api_index.db" "$API_INDEX_DST"
    else
        warn "Keeping existing $API_INDEX_DST (set REVAI_FORCE_API_INDEX=1 to replace it with the bundled default)"
    fi
    sudo cp -a "$REPO_ROOT/assets/api_index/malapi.json" /opt/revai/api_index/
    sudo cp -a "$REPO_ROOT/assets/api_index/NOTICE.md" /opt/revai/api_index/
else
    warn "assets/api_index/api_index.db missing - api_lookup will be unavailable."
fi

# ---------------------------------------------------------------------------
# Record the deployed commit for report provenance banners
# ---------------------------------------------------------------------------
if command -v git >/dev/null 2>&1 && git -C "$REPO_ROOT" rev-parse --verify HEAD >/dev/null 2>&1; then
    _revai_commit="$(git -C "$REPO_ROOT" rev-parse HEAD)"
    _dirty_paths=(revai tests docs README.md deploy-manifest.json assets/api_index
                  scripts/deploy.sh scripts/verify-release.sh scripts/winre-llm-env.sh
                  scripts/run-watched.sh scripts/instrument-live-log.sh
                  scripts/validate-ghidrasql-sql.py install/revai.service)
    _revai_dirty="$(git -C "$REPO_ROOT" diff --ignore-all-space --name-only HEAD -- \
                        "${_dirty_paths[@]}" 2>/dev/null
                    git -C "$REPO_ROOT" ls-files --others --exclude-standard -- \
                        "${_dirty_paths[@]}" 2>/dev/null)"
    if [[ -n "$_revai_dirty" ]]; then
        _revai_commit="${_revai_commit}-dirty"
    fi
    printf '%s\n' "$_revai_commit" | sudo tee /opt/revai/config/REVAI_COMMIT >/dev/null
    sudo rm -f /opt/scripts/.revai_commit
    ok "Recorded REVAI_COMMIT=$_revai_commit"
else
    warn "git metadata unavailable - report provenance will show commit unknown"
fi

# Fix ownership
sudo chown -R remnux:remnux /opt/scripts /opt/revai /opt/samples

# Install systemd service
ok "Installing systemd service ..."
sudo cp "$REPO_ROOT/install/revai.service" /etc/systemd/system/revai.service
sudo systemctl daemon-reload
if sudo systemctl enable revai >/dev/null 2>&1; then
    ok "revai service enabled at boot"
else
    warn "could not enable revai service (run: sudo systemctl enable revai)"
fi

if [[ "$RESTART" -eq 1 ]]; then
    ok "Restarting revai service ..."
    sudo systemctl restart revai
fi

ok "Deployment complete."
