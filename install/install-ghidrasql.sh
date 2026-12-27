#!/usr/bin/env bash
# install-ghidrasql.sh — build LibGhidraHost + ghidrasql and install the CLI
# Requires: Ghidra at GHIDRA_INSTALL_DIR (/opt/ghidra), JDK 21, CMake, Gradle, g++
#
# Usage:
#   sudo ./install/install-ghidrasql.sh
#   sudo GHIDRA_INSTALL_DIR=/opt/ghidra ./install/install-ghidrasql.sh

set -euo pipefail

ok()   { echo "[OK]   $1"; }
warn() { echo "[WARN] $1"; }
fail() { echo "[FAIL] $1"; exit 1; }
hdr()  { echo ""; echo "=== $1 ==="; }

GHIDRA_INSTALL_DIR="${GHIDRA_INSTALL_DIR:-/opt/ghidra}"
BUILD_ROOT="${GHIDRASQL_BUILD_ROOT:-/opt/src}"
BIN_DST="${GHIDRASQL_BIN:-/usr/local/bin/ghidrasql}"
# Pinned Ghidra-12.1.x-compatible tags (DO NOT default to v0.0.11+, which
# requires Ghidra 12.2 / JDK 25 and breaks readLock()/writeLock() on 12.1.x).
LIBGHIDRA_REF="${REVAI_LIBGHIDRA_REF:-v0.0.8}"
GHIDRASQL_REF="${REVAI_GHIDRASQL_REF:-v0.0.7}"
LIBXSQL_REF="${REVAI_LIBXSQL_REF:-v1.0.20}"
FROM_SOURCE="${REVAI_GHIDRASQL_FROM_SOURCE:-0}"

if [[ ! -d "$GHIDRA_INSTALL_DIR" ]] || [[ ! -x "$GHIDRA_INSTALL_DIR/support/analyzeHeadless" && ! -x "$GHIDRA_INSTALL_DIR/support/ghidraRun" ]]; then
  fail "Ghidra not found at $GHIDRA_INSTALL_DIR (need support/analyzeHeadless or ghidraRun)"
fi

_retry_net() {
  local tries=3 n=1 delay=3
  while true; do
    if "$@"; then return 0; fi
    if (( n >= tries )); then return 1; fi
    warn "Network command failed (attempt $n/$tries); waiting ${delay}s for DNS/network..."
    sleep "$delay"
    n=$((n + 1))
    delay=$((delay * 2))
  done
}

_sync_repo_ref() {
  local dir="$1" url="$2" ref="$3"
  if [[ ! -d "$dir/.git" ]]; then
    rm -rf "$dir"
    _retry_net git clone --depth 1 --branch "$ref" "$url" "$dir" \
      || fail "Failed to clone $url @ $ref"
  else
    local cur
    cur="$(git -C "$dir" describe --tags --exact-match 2>/dev/null || git -C "$dir" rev-parse --short HEAD 2>/dev/null || true)"
    if [[ "$cur" == "$ref" ]]; then
      ok "$dir already at pinned ref $ref"
    else
      warn "$dir is at '${cur:-unknown}'; fetching pinned ref $ref"
      _retry_net git -C "$dir" fetch --depth 1 origin "refs/tags/$ref:refs/tags/$ref" \
        || _retry_net git -C "$dir" fetch --depth 1 origin "$ref" \
        || fail "Failed to fetch $ref in $dir"
      git -C "$dir" checkout --force "$ref" >/dev/null 2>&1 \
        || git -C "$dir" checkout --force FETCH_HEAD >/dev/null 2>&1 \
        || fail "Failed to checkout $ref in $dir"
      ok "$dir checked out at $ref"
    fi
  fi
}

hdr "Install build tools"
export DEBIAN_FRONTEND=noninteractive
# Avoid needrestart bouncing systemd-resolved/networkd mid-install.
export NEEDRESTART_MODE=l
apt-get update -qq
apt-get install -y --no-install-recommends \
  build-essential cmake ninja-build git openjdk-21-jdk gradle pkg-config \
  libssl-dev zlib1g-dev >/dev/null
ok "build tools present"

hdr "Clone / pin libghidra ($LIBGHIDRA_REF) + ghidrasql ($GHIDRASQL_REF)"
mkdir -p "$BUILD_ROOT"
cd "$BUILD_ROOT"
_sync_repo_ref "$BUILD_ROOT/libghidra" "https://github.com/0xeb/libghidra.git" "$LIBGHIDRA_REF"
_sync_repo_ref "$BUILD_ROOT/ghidrasql" "https://github.com/0xeb/ghidrasql.git" "$GHIDRASQL_REF"

hdr "Install LibGhidraHost extension into Ghidra"
cd "$BUILD_ROOT/libghidra/ghidra-extension"
# Use Ghidra's bundled Gradle wrapper (system gradle 4.x is too old for spread operator syntax)
_run_gradle_install() {
  if [[ -x "$GHIDRA_INSTALL_DIR/support/gradle/gradlew" ]]; then
    "$GHIDRA_INSTALL_DIR/support/gradle/gradlew" installExtension "-PGHIDRA_INSTALL_DIR=$GHIDRA_INSTALL_DIR"
  else
    gradle installExtension "-PGHIDRA_INSTALL_DIR=$GHIDRA_INSTALL_DIR"
  fi
}
if ! _run_gradle_install; then
  warn "gradle installExtension failed — retrying once (first run also downloads the Gradle distribution)"
  _run_gradle_install || fail "gradle installExtension failed twice — check network access to services.gradle.org"
fi
if [[ ! -d "$GHIDRA_INSTALL_DIR/Ghidra/Extensions/LibGhidraHost" ]]; then
  fail "LibGhidraHost missing after gradle installExtension"
fi
ok "LibGhidraHost installed"

hdr "Install ghidrasql ($GHIDRASQL_REF)"
if [[ "$FROM_SOURCE" != "1" && -x "$BIN_DST" ]] && "$BIN_DST" --help >/dev/null 2>&1; then
  ok "existing ghidrasql binary valid at $BIN_DST"
  echo ""
  echo "ghidrasql ready: $BIN_DST"
  exit 0
fi

_install_prebuilt_ghidrasql() {
  local tmp_dir api_url arch asset_info asset_url asset_name archive found
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "${tmp_dir:-}"' RETURN
  api_url="https://api.github.com/repos/0xeb/ghidrasql/releases/tags/${GHIDRASQL_REF}"
  arch="$(uname -m)"
  if ! _retry_net curl -fsSL -H "User-Agent: revai-installer" "$api_url" -o "$tmp_dir/release.json"; then
    warn "Could not query $api_url for prebuilt ghidrasql release"
    return 1
  fi
  asset_info="$(python3 - "$tmp_dir/release.json" "$arch" <<'PY'
import json, sys
from pathlib import Path
data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
arch = sys.argv[2].lower()
want_arm = arch in ("aarch64", "arm64")
cands = []
for a in data.get("assets") or []:
    name = str(a.get("name") or "")
    nl = name.lower()
    if "linux" not in nl or "seed" in nl:
        continue
    if not (nl.endswith(".zip") or nl.endswith(".tar.gz") or nl.endswith(".tgz")):
        continue
    is_arm = ("arm64" in nl or "aarch64" in nl)
    if want_arm != is_arm:
        continue
    score = 0 if "cli" in nl else 1
    cands.append((score, name, str(a.get("browser_download_url") or "")))
if cands:
    cands.sort(key=lambda x: (x[0], x[1]))
    print(f"{cands[0][1]}\t{cands[0][2]}")
PY
)"
  if [[ -z "$asset_info" ]]; then
    warn "No matching prebuilt Linux asset for arch=$arch on 0xeb/ghidrasql@$GHIDRASQL_REF"
    return 1
  fi
  asset_name="${asset_info%%$'\t'*}"
  asset_url="${asset_info#*$'\t'}"
  archive="$tmp_dir/$asset_name"
  echo "  downloading prebuilt $asset_name ..."
  _retry_net curl -fsSL -L "$asset_url" -o "$archive" || {
    warn "Failed downloading $asset_url"
    return 1
  }
  mkdir -p "$tmp_dir/extract"
  case "${asset_name,,}" in
    *.zip) unzip -o -q "$archive" -d "$tmp_dir/extract" ;;
    *.tar.gz|*.tgz) tar -xzf "$archive" -C "$tmp_dir/extract" ;;
    *) warn "Unsupported archive format: $asset_name"; return 1 ;;
  esac
  found="$(find "$tmp_dir/extract" -type f -name ghidrasql | head -1 || true)"
  if [[ -z "$found" ]]; then
    warn "ghidrasql binary not found inside $asset_name"
    return 1
  fi
  install -m 0755 "$found" "$BIN_DST"
  if ! "$BIN_DST" --help >/dev/null 2>&1; then
    warn "Prebuilt $asset_name failed --help sanity check"
    rm -f "$BIN_DST"
    return 1
  fi
  ok "installed prebuilt $BIN_DST ($asset_name)"
  return 0
}

if [[ "$FROM_SOURCE" != "1" ]] && _install_prebuilt_ghidrasql; then
  ok "ghidrasql --help OK"
  echo ""
  echo "ghidrasql ready: $BIN_DST"
  exit 0
fi

hdr "Build ghidrasql from source (pinned libxsql=$LIBXSQL_REF)"
_sync_repo_ref "$BUILD_ROOT/libxsql" "https://github.com/0xeb/libxsql.git" "$LIBXSQL_REF"
cd "$BUILD_ROOT/ghidrasql"
rm -rf build
# Pass FETCHCONTENT_SOURCE_DIR_LIBXSQL so CMake never floats upstream libxsql main.
cmake -B build -DCMAKE_BUILD_TYPE=Release \
  -DGHIDRASQL_LIBGHIDRA_DIR="$BUILD_ROOT/libghidra/cpp" \
  -DFETCHCONTENT_SOURCE_DIR_LIBXSQL="$BUILD_ROOT/libxsql"
cmake --build build -j"$(nproc)"

# Locate binary (layout varies by cmake version)
CAND=""
for p in \
  "$BUILD_ROOT/ghidrasql/build/ghidrasql" \
  "$BUILD_ROOT/ghidrasql/build/bin/ghidrasql" \
  "$BUILD_ROOT/ghidrasql/build/Release/ghidrasql" \
  "$BUILD_ROOT/ghidrasql/build/bin/Release/ghidrasql"
do
  if [[ -x "$p" ]]; then CAND="$p"; break; fi
done
if [[ -z "$CAND" ]]; then
  CAND="$(find "$BUILD_ROOT/ghidrasql/build" -type f -name ghidrasql -perm -111 | head -1 || true)"
fi
[[ -n "$CAND" && -x "$CAND" ]] || fail "ghidrasql binary not found under build/"

install -m 0755 "$CAND" "$BIN_DST"
ok "installed $BIN_DST"
"$BIN_DST" --help >/dev/null
ok "ghidrasql --help OK"
echo ""
echo "ghidrasql ready: $BIN_DST"
