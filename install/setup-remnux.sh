#!/usr/bin/env bash
# setup-remnux.sh — install RevAI on a REMnux / Ubuntu 24.04 analysis VM
# Run as root or with sudo.
#
# Usage:
#   sudo ./install/setup-remnux.sh                                  # interactive wizard
#   sudo ./install/setup-remnux.sh --mode revai-only                # static RE only
#   sudo ./install/setup-remnux.sh --mode combined --flare-host <IP>
#   sudo ./install/setup-remnux.sh --link-winre                     # link/verify WinRE only (Order B re-entry)
#   sudo ./install/setup-remnux.sh --non-interactive                # skip prompts (or --yes / REVAI_NON_INTERACTIVE=1)
#
# See docs/PREREQUISITES.md for prerequisites, Malcat (vendor), and Ghidra expectations.

set -euo pipefail

NON_INTERACTIVE="${REVAI_NON_INTERACTIVE:-0}"
SETUP_MODE="${REVAI_SETUP_MODE:-}"
LINK_WINRE_ONLY=0
FLARE_HOST="${FLARE_HOST:-}"
FLARE_USER="${FLARE_USER:-FLARE-VM}"
FLARE_SSH_KEY="${FLARE_SSH_KEY:-}"
FLARE_SSH_PORT="${FLARE_SSH_PORT:-22}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --non-interactive|--yes|-y) NON_INTERACTIVE=1; shift ;;
    --mode) SETUP_MODE="${2:-}"; shift 2 ;;
    --mode=*) SETUP_MODE="${1#*=}"; shift ;;
    --link-winre) LINK_WINRE_ONLY=1; shift ;;
    --flare-host) FLARE_HOST="${2:-}"; shift 2 ;;
    --flare-host=*) FLARE_HOST="${1#*=}"; shift ;;
    --flare-user) FLARE_USER="${2:-}"; shift 2 ;;
    --flare-user=*) FLARE_USER="${1#*=}"; shift ;;
    --flare-ssh-key) FLARE_SSH_KEY="${2:-}"; shift 2 ;;
    --flare-ssh-key=*) FLARE_SSH_KEY="${1#*=}"; shift ;;
    --flare-ssh-port) FLARE_SSH_PORT="${2:-}"; shift 2 ;;
    --flare-ssh-port=*) FLARE_SSH_PORT="${1#*=}"; shift ;;
    --help|-h)
      cat <<'HELP'
Usage: sudo ./install/setup-remnux.sh [OPTIONS]

Options:
  --mode revai-only|combined   Select deployment topology (skips topology prompt)
  --link-winre                 Only configure/verify /opt/winre, FlareVM SSH & passive capture (Order B re-entry)
  --flare-host <IP>            FlareVM host-only IP address
  --flare-user <USER>          FlareVM SSH user (default: FLARE-VM)
  --flare-ssh-key <PATH>       SSH private key path for FlareVM
  --flare-ssh-port <PORT>      FlareVM SSH port (default: 22)
  --non-interactive, --yes, -y Skip interactive prompts (or set REVAI_NON_INTERACTIVE=1)
  --help, -h                   Show this help

Environment:
  REVAI_NON_INTERACTIVE=1  REVAI_SETUP_MODE=revai-only|combined
  REVAI_WITH_WINRE=1       REVAI_WINRE_REF=<tag-or-branch>
  REVAI_IDA_DIR=/opt/ida   REVAI_MALCAT_DIR=/opt/malcat
  REVAI_WINRE_DIR=/opt/winre
HELP
      exit 0
      ;;
    *)
      echo "Unknown option: $1 (try --help)" >&2
      exit 2
      ;;
  esac
done

if [[ -n "$SETUP_MODE" && "$SETUP_MODE" != "revai-only" && "$SETUP_MODE" != "combined" ]]; then
  echo "Invalid --mode '$SETUP_MODE' (expected revai-only or combined)" >&2
  exit 2
fi

if [[ -t 1 ]]; then
  RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[0;33m'; CYAN='\033[0;36m'; NC='\033[0m'
else
  RED=''; GREEN=''; YELLOW=''; CYAN=''; NC=''
fi
ok()   { echo -e "${GREEN}[OK]${NC}   $1"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $1"; }
fail() { echo -e "${RED}[FAIL]${NC} $1"; exit 1; }
hdr()  { echo -e "\n${YELLOW}=== $1 ===${NC}"; }

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export GHIDRA_INSTALL_DIR="${GHIDRA_INSTALL_DIR:-/opt/ghidra}"
IDA_DIR="${REVAI_IDA_DIR:-/opt/ida}"
MALCAT_DIR="${REVAI_MALCAT_DIR:-/opt/malcat}"
WINRE_DIR="${REVAI_WINRE_DIR:-/opt/winre}"
WITH_WINRE="${REVAI_WITH_WINRE:-0}"
[[ "$SETUP_MODE" == "combined" ]] && WITH_WINRE=1
[[ "$SETUP_MODE" == "revai-only" ]] && WITH_WINRE=0

_read_env_val() {
  local file="$1" key="$2"
  [[ -f "$file" ]] || return 0
  awk -F= -v k="$key" '$1 ~ "^[[:space:]]*" k "[[:space:]]*$" {sub(/^[^=]*=/,""); gsub(/^[[:space:]"'"'"']+|[[:space:]"'"'"']+$/,""); print; exit}' "$file"
}

_upsert_env_kv() {
  local file="$1" key="$2" val="$3"
  mkdir -p "$(dirname "$file")"
  touch "$file"
  python3 - "$file" "$key" "$val" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
k, v = sys.argv[2], sys.argv[3]
lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
out, found = [], False
for ln in lines:
    if ln.lstrip().startswith(f"{k}="):
        out.append(f"{k}={v}")
        found = True
    else:
        out.append(ln)
if not found:
    out.append(f"{k}={v}")
p.write_text("\n".join(out) + "\n", encoding="utf-8")
PY
  chmod 600 "$file" 2>/dev/null || true
}

_print_winre_ssh_help() {
  local pub_hint="$1"
  cat <<EOF

  [FlareVM OpenSSH / Network Troubleshooting — 3-Link Check]
  1. Confirm FlareVM is reachable on the host-only network (same subnet as REMnux).
  2. On FlareVM (Admin PowerShell), ensure sshd is running and allows your key:
       Start-Service sshd; Set-Service -Name sshd -StartupType Automatic
       Add-Content -Path C:\ProgramData\ssh\administrators_authorized_keys -Value '$pub_hint'
       icacls C:\ProgramData\ssh\administrators_authorized_keys /inheritance:r /grant "SYSTEM:F" /grant "Administrators:F"
       Restart-Service sshd
  3. Confirm Windows Firewall permits inbound TCP/$FLARE_SSH_PORT from this REMnux host.
EOF
}

_install_winre_clone() {
  if [[ -f "$WINRE_DIR/winre/pipeline.py" ]]; then
    ok "WinRE control plane already present at $WINRE_DIR"
    return 0
  fi
  local _winre_ok=0
  local _ref="${REVAI_WINRE_REF:-v3.1.2}"
  if [[ -f "$REPO_ROOT/internal/winre.zip" ]]; then
    mkdir -p "$WINRE_DIR"
    if unzip -o -q "$REPO_ROOT/internal/winre.zip" -d "$WINRE_DIR"; then _winre_ok=1; fi
  elif command -v git >/dev/null 2>&1; then
    local _repo_url="${REVAI_WINRE_REPO:-https://github.com/Ganron007/WinRE.git}"
    if [[ -n "$_ref" ]]; then
      if git clone --depth 1 --branch "$_ref" "$_repo_url" "$WINRE_DIR" >/dev/null 2>&1; then
        _winre_ok=1
      else
        warn "Failed to clone WinRE ref '$_ref' — retrying default branch 'master'"
        rm -rf "$WINRE_DIR"
      fi
    fi
    if [[ "$_winre_ok" != "1" ]]; then
      if git clone --depth 1 --branch master "$_repo_url" "$WINRE_DIR" >/dev/null 2>&1; then
        _winre_ok=1
      fi
    fi
  fi
  if [[ "$_winre_ok" != "1" ]]; then
    warn "WinRE install failed (optional) — static-only; see docs/WINRE-REMOTE.md"
    return 1
  fi
  python3 -m venv --system-site-packages "$WINRE_DIR/venv" >/dev/null 2>&1 || true
  if [[ -x "$WINRE_DIR/venv/bin/pip" ]]; then
    if [[ -f "$WINRE_DIR/requirements-host.txt" ]]; then
      "$WINRE_DIR/venv/bin/pip" install -q -r "$WINRE_DIR/requirements-host.txt" >/dev/null 2>&1 \
        || {
          warn "WinRE requirements-host.txt install failed — retrying core agentic subset"
          "$WINRE_DIR/venv/bin/pip" install -q langgraph langchain-openai \
            langchain-core pydantic >/dev/null 2>&1 || warn "WinRE venv dependency install failed"
        }
    else
      "$WINRE_DIR/venv/bin/pip" install -q langgraph langchain-openai \
        langchain-core pydantic >/dev/null 2>&1 || warn "WinRE venv dependency install failed"
    fi
  fi
  mkdir -p "$WINRE_DIR/config"
  if [[ ! -f "$WINRE_DIR/config/llm.env" && -f "$WINRE_DIR/config/llm.env.template" ]]; then
    cp "$WINRE_DIR/config/llm.env.template" "$WINRE_DIR/config/llm.env"
    chmod 600 "$WINRE_DIR/config/llm.env" 2>/dev/null || true
  fi
  if [[ ! -f "$WINRE_DIR/config/lab.env" && -f "$WINRE_DIR/config/lab.env.template" ]]; then
    cp "$WINRE_DIR/config/lab.env.template" "$WINRE_DIR/config/lab.env"
    chmod 600 "$WINRE_DIR/config/lab.env" 2>/dev/null || true
  fi
  if [[ ! -f "$WINRE_DIR/.env" && ! -f "$WINRE_DIR/config/llm.env" && -f "$WINRE_DIR/.env.template" ]]; then
    cp "$WINRE_DIR/.env.template" "$WINRE_DIR/.env"
    chmod 600 "$WINRE_DIR/.env" 2>/dev/null || true
  fi
  chown -R "${_INVOKING_USER}:${_INVOKING_USER}" "$WINRE_DIR" 2>/dev/null || true
  ok "WinRE installed at $WINRE_DIR (config: $WINRE_DIR/config/{llm,lab}.env)"
  return 0
}

_configure_winre_link() {
  hdr "WinRE Companion Linking (Order A / Order B Auto-Detection)"
  _install_winre_clone || return 0

  local _lab_env="$WINRE_DIR/config/lab.env"
  local _llm_env="$WINRE_DIR/config/llm.env"
  local _legacy_env="$WINRE_DIR/.env"
  local _read_target="$_lab_env"
  if [[ ! -f "$_lab_env" && -f "$_legacy_env" ]]; then
    _read_target="$_legacy_env"
    warn "Deprecation notice: reading legacy $_legacy_env; canonical path is $_lab_env"
  fi
  [[ -z "$FLARE_HOST" ]] && FLARE_HOST="$(_read_env_val "$_read_target" "FLARE_HOST")"
  local _eu; _eu="$(_read_env_val "$_read_target" "FLARE_USER")"
  [[ -n "$_eu" && "$FLARE_USER" == "FLARE-VM" ]] && FLARE_USER="$_eu"
  local _ep; _ep="$(_read_env_val "$_read_target" "FLARE_SSH_PORT")"
  [[ -n "$_ep" && "$FLARE_SSH_PORT" == "22" ]] && FLARE_SSH_PORT="$_ep"
  [[ -z "$FLARE_SSH_KEY" ]] && FLARE_SSH_KEY="$(_read_env_val "$_read_target" "FLARE_SSH_KEY")"
  [[ -z "$FLARE_SSH_KEY" ]] && FLARE_SSH_KEY="${_INVOKING_HOME}/.ssh/winre_ed25519"

  while true; do
    if [[ "$NON_INTERACTIVE" != "1" && -t 0 ]]; then
      echo "  [NOTE] If FlareVM has both NAT and Host-Only NICs during setup, enter the Host-Only VMnet IP (not NAT)."
      read -r -p "  FlareVM host-only IP [${FLARE_HOST:-none}]: " _in_host || true
      [[ -n "${_in_host:-}" ]] && FLARE_HOST="$_in_host"
      read -r -p "  FlareVM SSH user [${FLARE_USER}]: " _in_user || true
      [[ -n "${_in_user:-}" ]] && FLARE_USER="$_in_user"
      read -r -p "  FlareVM SSH port [${FLARE_SSH_PORT}]: " _in_port || true
      [[ -n "${_in_port:-}" ]] && FLARE_SSH_PORT="$_in_port"
      read -r -p "  SSH private key path [${FLARE_SSH_KEY}]: " _in_key || true
      [[ -n "${_in_key:-}" ]] && FLARE_SSH_KEY="$_in_key"
    fi

    if [[ -z "$FLARE_HOST" ]]; then
      warn "FLARE_HOST not provided — deferring WinRE linking. Re-run later with:"
      warn "  sudo ./install/setup-remnux.sh --link-winre --flare-host <FLARE_IP>"
      return 0
    fi

    if [[ ! -f "$FLARE_SSH_KEY" ]]; then
      if [[ "$NON_INTERACTIVE" != "1" && -t 0 ]]; then
        read -r -p "  SSH key '$FLARE_SSH_KEY' not found. Generate an ed25519 key now? [Y/n]: " _gen_k || true
        case "${_gen_k:-Y}" in
          [Nn]*) warn "Continuing without key generation — linking deferred." ; return 0 ;;
          *)
            mkdir -p "$(dirname "$FLARE_SSH_KEY")"
            ssh-keygen -t ed25519 -N "" -f "$FLARE_SSH_KEY" >/dev/null
            chown "${_INVOKING_USER}:${_INVOKING_USER}" "$FLARE_SSH_KEY" "${FLARE_SSH_KEY}.pub" 2>/dev/null || true
            chmod 600 "$FLARE_SSH_KEY"
            ok "Generated SSH key: $FLARE_SSH_KEY"
            _print_winre_ssh_help "$(cat "${FLARE_SSH_KEY}.pub")"
            read -r -p "  Press Enter once the key is added to FlareVM (or type 'skip' to defer): " _wait_k || true
            [[ "${_wait_k:-}" == "skip" ]] && return 0
            ;;
        esac
      else
        warn "SSH key '$FLARE_SSH_KEY' missing — deferring WinRE live check"
        _print_winre_ssh_help "<your public key>"
        _upsert_env_kv "$_lab_env" "FLARE_HOST" "$FLARE_HOST"
        _upsert_env_kv "$_lab_env" "FLARE_USER" "$FLARE_USER"
        _upsert_env_kv "$_lab_env" "FLARE_SSH_PORT" "$FLARE_SSH_PORT"
        _upsert_env_kv "$_lab_env" "FLARE_SSH_KEY" "$FLARE_SSH_KEY"
        return 0
      fi
    fi

    _upsert_env_kv "$_lab_env" "FLARE_HOST" "$FLARE_HOST"
    _upsert_env_kv "$_lab_env" "FLARE_USER" "$FLARE_USER"
    _upsert_env_kv "$_lab_env" "FLARE_SSH_PORT" "$FLARE_SSH_PORT"
    _upsert_env_kv "$_lab_env" "FLARE_SSH_KEY" "$FLARE_SSH_KEY"
    chown "${_INVOKING_USER}:${_INVOKING_USER}" "$_lab_env" 2>/dev/null || true

    echo -e "  ${CYAN}[TEST]${NC} Probing SSH ${FLARE_USER}@${FLARE_HOST}:${FLARE_SSH_PORT} ..."
    _probe_out="$(ssh -p "$FLARE_SSH_PORT" -i "$FLARE_SSH_KEY" \
      -o BatchMode=yes -o ConnectTimeout=8 -o StrictHostKeyChecking=accept-new \
      "${FLARE_USER}@${FLARE_HOST}" \
      'powershell -NoProfile -Command "if (Test-Path C:\WinRE\winre\pipeline.py) { \"HAS_WINRE\" } else { \"NO_WINRE\" }; if (Test-Path C:\WinRE\.clean_snapshot) { \"HAS_MARKER\" } else { \"NO_MARKER\" }"' \
      2>/dev/null || true)"

    if grep -q 'HAS_WINRE' <<<"$_probe_out"; then
      ok "Order A detected: WinRE is already installed on FlareVM ($FLARE_HOST)"
      if grep -q 'HAS_MARKER' <<<"$_probe_out"; then
        ok "FlareVM clean-snapshot marker present (C:\\WinRE\\.clean_snapshot)"
      else
        warn "C:\\WinRE\\.clean_snapshot missing — finish setup-flarevm.ps1 and take a clean GOLD snapshot"
      fi
      # Flare keeps its own route, DNS, FakeNet, and peer access;
      # REMnux does not act as its gateway or modify the guest-facing firewall.
      if [[ -x "$REPO_ROOT/install/setup-winre-capture.sh" ]]; then
        local _cap_err=""
        if _cap_err="$("$REPO_ROOT/install/setup-winre-capture.sh" --guest-ip "$FLARE_HOST" 2>&1)"; then
          ok "Passive tcpdump capture configured for $FLARE_HOST"
        else
          warn "Passive capture setup failed: ${_cap_err}"
        fi
      fi
      if [[ -x "$WINRE_DIR/venv/bin/python" && -f "$WINRE_DIR/ops/smoke_flare.py" ]]; then
        (cd "$WINRE_DIR" && "$WINRE_DIR/venv/bin/python" ops/smoke_flare.py) \
          && ok "WinRE smoke_flare.py passed" \
          || warn "smoke_flare.py reported warnings/failures — review output above"
      fi
      break
    elif grep -q 'NO_WINRE' <<<"$_probe_out"; then
      ok "Order B detected: FlareVM is reachable, but C:\\WinRE is not provisioned yet"
      # Flare keeps its own route, DNS, FakeNet, and peer access;
      # REMnux does not act as its gateway or modify the guest-facing firewall.
      if [[ -x "$REPO_ROOT/install/setup-winre-capture.sh" ]]; then
        local _cap_err=""
        if _cap_err="$("$REPO_ROOT/install/setup-winre-capture.sh" --guest-ip "$FLARE_HOST" 2>&1)"; then
          ok "Passive tcpdump capture pre-configured for $FLARE_HOST"
        else
          warn "Passive capture setup failed: ${_cap_err}"
        fi
      fi
      warn "Next step on your Windows Host: run  powershell -ExecutionPolicy Bypass -File install\\setup-winre.ps1"
      warn "Then re-link here with:  sudo ./install/setup-remnux.sh --link-winre"
      break
    else
      warn "Could not reach ${FLARE_USER}@${FLARE_HOST}:${FLARE_SSH_PORT} via BatchMode SSH."
      local _pub="<your public key>"
      [[ -f "${FLARE_SSH_KEY}.pub" ]] && _pub="$(cat "${FLARE_SSH_KEY}.pub")"
      _print_winre_ssh_help "$_pub"
      if [[ "$NON_INTERACTIVE" == "1" || ! -t 0 ]]; then
        warn "Deferring WinRE linking (RevAI static setup continues normally)."
        break
      fi
      read -r -p "  Retry FlareVM connection (re-enter IP/user/key)? [y/N]: " _retry || true
      case "${_retry:-N}" in
        [Yy]*) continue ;;
        *) warn "Deferred WinRE linking. Re-run later with: sudo ./install/setup-remnux.sh --link-winre" ; break ;;
      esac
    fi
  done

  if [[ "$NON_INTERACTIVE" == "1" ]]; then
    local _w_url=""
    [[ -f "$_llm_env" ]] && _w_url="$(_read_env_val "$_llm_env" "WINRE_LLM_BASE_URL")"
    [[ -z "$_w_url" && -f "$_legacy_env" ]] && _w_url="$(_read_env_val "$_legacy_env" "WINRE_LLM_BASE_URL")"
    if [[ -z "$_w_url" ]]; then
      warn "WINRE_LLM_* not yet configured in $_llm_env (leave blank for static-only, or fill in WINRE_LLM_BASE_URL / MODEL / API_KEY)."
    fi
  fi
}

# Derive invoking user & home dir (avoid hardcoded /home/remnux).
_INVOKING_USER="${SUDO_USER:-$(id -un)}"
_INVOKING_HOME="$(getent passwd "$_INVOKING_USER" 2>/dev/null | cut -d: -f6 || true)"
[[ -z "$_INVOKING_HOME" ]] && _INVOKING_HOME="$HOME"

# =========================================================================
# Upfront Pre-Flight Check (Objective 1 Gate)
# =========================================================================
hdr "Pre-Flight Check"
[[ $EUID -eq 0 ]] || fail "Run as root: sudo ./install/setup-remnux.sh"
if [[ -f /etc/os-release ]]; then
  _os_id="$(. /etc/os-release && echo "${PRETTY_NAME:-$ID}")"
  if grep -qiE 'ubuntu 24\.04|remnux' /etc/os-release; then ok "OS: $_os_id"
  else warn "OS '$_os_id' (tested target: Ubuntu 24.04 / REMnux)"
  fi
fi
_mem_gb="$(awk '/MemTotal/ {printf "%d", $2/1024/1024}' /proc/meminfo 2>/dev/null || echo 0)"
if [[ "${_mem_gb:-0}" -ge 8 ]]; then ok "RAM: ${_mem_gb} GB"
else warn "RAM: ${_mem_gb} GB (< 8 GB recommended for Ghidra/SQL)"
fi
_disk_gb="$(df -BG /opt 2>/dev/null | awk 'NR==2 {gsub(/G/,"",$4); print $4}' || echo 0)"
if [[ "${_disk_gb:-0}" -ge 40 ]]; then ok "Free disk (/opt): ${_disk_gb} GB"
else warn "Free disk (/opt): ${_disk_gb} GB (< 40 GB recommended)"
fi
if command -v python3 >/dev/null 2>&1; then
  _pyv="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
  if [[ "$_pyv" == "3.12" || "$_pyv" == "3.13" ]]; then ok "Python: $_pyv"
  else warn "Python $_pyv detected (tested: 3.12 / 3.13)"
  fi
else
  warn "python3 not found (fix: sudo apt-get update && sudo apt-get install -y python3 python3-venv python3-pip)"
fi
if command -v node >/dev/null 2>&1; then
  _nv="$(node -v | sed 's/^v//;s/\..*//')"
  if [[ "${_nv:-0}" -ge 18 ]]; then ok "Node.js: $(node -v)"
  else warn "Node.js $(node -v) (< 18; Step 1 will attempt Node 20 upgrade)"
  fi
else
  warn "Node.js missing (Step 1 will install Node 20 for the Console UI)"
fi
if command -v timedatectl >/dev/null 2>&1; then
  if timedatectl status 2>/dev/null | grep -qi 'System clock synchronized: yes'; then ok "Clock synchronized"
  else warn "Clock not synchronized (fix: sudo timedatectl set-ntp true)"
  fi
fi
if curl -fsSL --max-time 5 https://github.com >/dev/null 2>&1; then ok "Internet reachable"
else warn "Internet unreachable — apt/pip/git downloads may fail (offline caches still work)"
fi

# Fast idempotent --link-winre re-entry (Order B)
if [[ "$LINK_WINRE_ONLY" == "1" ]]; then
  _configure_winre_link
  exit 0
fi

# Interactive Deployment Topology Prompt (Objective 2 Gate)
if [[ -z "$SETUP_MODE" && "$NON_INTERACTIVE" != "1" && -t 0 ]]; then
  hdr "What This Wizard Will Ask You"
  echo "  1. Deployment mode (RevAI Standalone vs Combined RevAI + WinRE)"
  echo "  2. Optional commercial tool dirs (IDA Pro / Malcat — skip if absent)"
  echo "  3. Optional FlareVM SSH info (if Combined; use Host-Only VMnet IP)"
  echo "  4. Optional 3 LLM values (base URL, model, hidden API key — zero-sample setup)"
  hdr "Deployment Topology"
  echo "  [1] RevAI Standalone Only (REMnux static RE, Web UI :5000)"
  echo "  [2] Combined RevAI + WinRE (REMnux static RE + FlareVM dynamic companion)"
  _def_mode="1"
  if [[ -f "$WINRE_DIR/winre/pipeline.py" || "$WITH_WINRE" == "1" ]]; then _def_mode="2"; fi
  read -r -p "  Choose mode [${_def_mode}]: " _mode_in || true
  case "${_mode_in:-$_def_mode}" in
    2|combined) SETUP_MODE="combined"; WITH_WINRE=1 ;;
    *) SETUP_MODE="revai-only"; WITH_WINRE=0 ;;
  esac
  ok "Selected topology: $SETUP_MODE"
elif [[ -z "$SETUP_MODE" ]]; then
  if [[ "$WITH_WINRE" == "1" || -f "$WINRE_DIR/winre/pipeline.py" ]]; then
    SETUP_MODE="combined"; WITH_WINRE=1
  else
    SETUP_MODE="revai-only"
  fi
fi

# =========================================================================
hdr "Tool & Companion Inventory"
# =========================================================================
_inv_line() {
  local label="$1" status="$2"
  printf "  %-28s %s\n" "$label" "$status"
}
_has_ghidra="MISSING (will install/normalize)"
if [[ -x "$GHIDRA_INSTALL_DIR/support/analyzeHeadless" || -x /opt/ghidra/support/analyzeHeadless ]]; then
  _has_ghidra="PRESENT"
fi
_inv_line "Ghidra (primary free)" "$_has_ghidra"
for _cmd in python3 radare2 yara tshark tcpdump node npm pipx ghidrasql; do
  if command -v "$_cmd" >/dev/null 2>&1; then _inv_line "$_cmd (free)" "PRESENT"
  else _inv_line "$_cmd (free)" "MISSING (will install/attempt)"
  fi
done
if [[ -x /home/remnux/.local/share/pipx/venvs/angr/bin/python ]]; then _inv_line "angr pipx venv (free)" "PRESENT"
else _inv_line "angr pipx venv (free)" "MISSING (will attempt)"
fi
if [[ -x /opt/goresym/GoReSym ]]; then _inv_line "GoReSym (free)" "PRESENT"
else _inv_line "GoReSym (free)" "MISSING (soft-fail install)"
fi
if [[ -f /opt/rift/rift_cli.py ]]; then _inv_line "RIFT (free)" "PRESENT"
else _inv_line "RIFT (free)" "MISSING (soft-fail install)"
fi
if [[ -f /opt/ghidra/Ghidra/Features/BytePatterns/ghidra_scripts/FindCrypt.java ]]; then _inv_line "FindCrypt (free)" "PRESENT"
else _inv_line "FindCrypt (free)" "MISSING (soft-fail install)"
fi
if [[ -d /opt/capa-rules ]]; then _inv_line "capa-rules (free)" "PRESENT"
else _inv_line "capa-rules (free)" "MISSING (will clone)"
fi

echo ""
echo "  Optional commercial tools (Ghidra-primary works fully without them):"
if [[ -d "$IDA_DIR" ]]; then
  _inv_line "IDA Pro (commercial)" "PRESENT ($IDA_DIR)"
elif [[ "$NON_INTERACTIVE" != "1" && -t 0 ]]; then
  read -r -p "  IDA Pro not found at $IDA_DIR. Enter custom IDA dir (or press Enter to skip): " _ida_in || true
  if [[ -n "${_ida_in:-}" && -d "$_ida_in" ]]; then
    IDA_DIR="$_ida_in"
    _inv_line "IDA Pro (commercial)" "PRESENT ($IDA_DIR)"
  else
    [[ -n "${_ida_in:-}" ]] && warn "Custom IDA dir not found: $_ida_in — skipping"
    _inv_line "IDA Pro (commercial)" "SKIPPED (Ghidra-primary)"
  fi
else
  _inv_line "IDA Pro (commercial)" "ABSENT (skipping idasql; Ghidra-primary)"
fi
INSTALL_IDASQL=0
[[ -d "$IDA_DIR" ]] && INSTALL_IDASQL=1

if [[ -f "$MALCAT_DIR/bin/malcat.mcp.py" || -f "$REPO_ROOT/internal/malcat.zip" ]]; then
  _inv_line "Malcat (commercial)" "PRESENT ($MALCAT_DIR)"
elif [[ "$NON_INTERACTIVE" != "1" && -t 0 ]]; then
  read -r -p "  Malcat not found at $MALCAT_DIR. Enter custom Malcat dir (or press Enter to skip): " _mc_in || true
  if [[ -n "${_mc_in:-}" && -f "$_mc_in/bin/malcat.mcp.py" ]]; then
    MALCAT_DIR="$_mc_in"
    _inv_line "Malcat (commercial)" "PRESENT ($MALCAT_DIR)"
  else
    [[ -n "${_mc_in:-}" ]] && warn "malcat.mcp.py not found under $_mc_in/bin — skipping"
    _inv_line "Malcat (commercial)" "SKIPPED (capa/FLOSS fallback)"
  fi
else
  _inv_line "Malcat (commercial)" "ABSENT (skipping; capa/FLOSS fallback)"
fi
INSTALL_MALCAT=0
[[ -f "$MALCAT_DIR/bin/malcat.mcp.py" || -f "$REPO_ROOT/internal/malcat.zip" ]] && INSTALL_MALCAT=1

echo ""
if [[ -f "$WINRE_DIR/winre/pipeline.py" ]]; then
  _inv_line "WinRE companion (optional)" "PRESENT ($WINRE_DIR)"
elif [[ "$WITH_WINRE" == "1" || -f "$REPO_ROOT/internal/winre.zip" ]]; then
  WITH_WINRE=1
  _inv_line "WinRE companion (optional)" "ENABLED ($WINRE_DIR)"
elif [[ "$NON_INTERACTIVE" != "1" && -t 0 ]]; then
  read -r -p "  Enable optional WinRE dynamic companion (installs control plane at $WINRE_DIR)? [y/N]: " _w_in || true
  case "${_w_in:-}" in
    [Yy]|[Yy][Ee][Ss]) WITH_WINRE=1; _inv_line "WinRE companion (optional)" "ENABLED" ;;
    *) WITH_WINRE=0; _inv_line "WinRE companion (optional)" "SKIPPED (static-only)" ;;
  esac
else
  _inv_line "WinRE companion (optional)" "SKIPPED (pass REVAI_WITH_WINRE=1 to enable)"
fi

if [[ "$NON_INTERACTIVE" != "1" && -t 0 ]]; then
  hdr "Confirmation Summary"
  echo "  Mode:          ${SETUP_MODE:-revai-only}"
  echo "  Ghidra:        $GHIDRA_INSTALL_DIR"
  echo "  IDA Pro:       $([[ "$INSTALL_IDASQL" == "1" ]] && echo "enabled ($IDA_DIR)" || echo "skipped (Ghidra-primary)")"
  echo "  Malcat:        $([[ "$INSTALL_MALCAT" == "1" ]] && echo "enabled ($MALCAT_DIR)" || echo "skipped (capa/FLOSS fallback)")"
  echo "  WinRE:         $([[ "$WITH_WINRE" == "1" || -f "$WINRE_DIR/winre/pipeline.py" ]] && echo "enabled ($WINRE_DIR)" || echo "skipped (static-only)")"
  if [[ -f /opt/revai/config/llm.env ]]; then
    _sum_url="$(_read_env_val /opt/revai/config/llm.env "REVAI_LLM_API_URL")"
    _sum_key="$(_read_env_val /opt/revai/config/llm.env "REVAI_LLM_API_KEY")"
    echo "  LLM config:    ${_sum_url:-<unset>} (existing /opt/revai/config/llm.env preserved; key: $([[ -n "${_sum_key:-}" ]] && echo "set" || echo "blank"))"
  else
    echo "  LLM config:    will prompt (optional) after tool install"
  fi
  echo "  Zero-sample:   setup installs tools & services only (no malware executed)."
  read -r -p "  Proceed with installation? [Y/n]: " _go || true
  case "${_go:-Y}" in
    [Nn]*) echo "Aborted by operator (no changes made)."; exit 0 ;;
  esac
fi

# =========================================================================
hdr "Step 1/13 — apt packages"
# =========================================================================
export DEBIAN_FRONTEND=noninteractive
# Avoid needrestart bouncing systemd-resolved/networkd mid-install.
export NEEDRESTART_MODE=l
apt-get update -qq
apt-get install -y --no-install-recommends \
  nmap foremost dcfldd stegsnow testdisk poppler-utils \
  dex2jar curl wget git unzip build-essential cmake ninja-build pkg-config \
  libssl-dev libffi-dev zlib1g-dev python3-dev \
  python3-venv python3-pip python3-olefile python3-requests python3-yaml \
  radare2 yara upx-ucl openjdk-21-jdk gradle \
  ghidra inetsim dnsmasq-base nftables tcpdump tshark libcap2-bin || true
# Note: oletools installs via pip (requirements.txt). pdfid/oledump are not in
# standard Ubuntu 24.04 apt repos; attempt optional pip check silently only if absent.
command -v pdfid >/dev/null 2>&1 || pip install --break-system-packages -q pdfid >/dev/null 2>&1 || true
# ghidra apt package may place files outside /opt/ghidra — normalize below
ok "apt packages installed"

# Node.js >= 18 for the Console UI build (scripts/deploy.sh runs `npm ci` +
# `npm run build`; without Node a fresh VM silently skips the Console with
# only a warning — 2026-11-07 review). NodeSource for >= 18; the distro
# package is the fallback.
if ! command -v npm >/dev/null 2>&1; then
  if command -v curl >/dev/null 2>&1; then
    (curl -fsSL https://deb.nodesource.com/setup_20.x | bash - \
       && apt-get install -y nodejs) \
      || apt-get install -y nodejs npm \
      || warn "Node.js not installed — the Console UI build will be skipped"
  else
    apt-get install -y nodejs npm || warn "Node.js not installed — the Console UI build will be skipped"
  fi
fi
command -v npm >/dev/null 2>&1 && ok "Node.js present: $(node --version)" || true

# =========================================================================
hdr "Step 2/13 — Locate / normalize Ghidra → /opt/ghidra"
# =========================================================================
if [[ ! -x /opt/ghidra/support/analyzeHeadless ]]; then
  FOUND=""
  for candidate in /opt/ghidra /usr/share/ghidra /usr/lib/ghidra \
    /opt/ghidra_* /opt/ghidra-* /usr/local/ghidra*; do
    if [[ -d "$candidate" ]] && [[ -x "$candidate/support/analyzeHeadless" || -x "$candidate/support/ghidraRun" ]]; then
      FOUND="$candidate"
      break
    fi
  done
  if [[ -n "$FOUND" && "$FOUND" != "/opt/ghidra" ]]; then
    ln -sfn "$FOUND" /opt/ghidra
    ok "symlinked $FOUND → /opt/ghidra"
  fi
fi

if [[ -x /opt/ghidra/support/analyzeHeadless || -x /opt/ghidra/support/ghidraRun ]]; then
  export GHIDRA_INSTALL_DIR=/opt/ghidra
  ok "GHIDRA_INSTALL_DIR=$GHIDRA_INSTALL_DIR"
else
  warn "Ghidra not found at /opt/ghidra — install Ghidra and re-run, or set GHIDRA_INSTALL_DIR"
fi

ENV_FILE="${_INVOKING_HOME}/.cadre-env"
if [[ -d "$_INVOKING_HOME" ]]; then
  if [[ ! -f "$ENV_FILE" ]]; then
    cat > "$ENV_FILE" <<EOF
# RevAI environment
export GHIDRA_INSTALL_DIR="${GHIDRA_INSTALL_DIR}"
export PATH="\$HOME/.local/bin:/usr/local/bin:\$PATH"
EOF
    ok "Created $ENV_FILE"
  else
    # Preserve existing custom lines; only ensure GHIDRA_INSTALL_DIR is present.
    if grep -q '^export GHIDRA_INSTALL_DIR=' "$ENV_FILE"; then
      sed -i "s|^export GHIDRA_INSTALL_DIR=.*|export GHIDRA_INSTALL_DIR=\"${GHIDRA_INSTALL_DIR}\"|" "$ENV_FILE"
    else
      echo "export GHIDRA_INSTALL_DIR=\"${GHIDRA_INSTALL_DIR}\"" >> "$ENV_FILE"
    fi
    ok "Updated GHIDRA_INSTALL_DIR in existing $ENV_FILE (custom lines preserved)"
  fi
  chown "${_INVOKING_USER}:${_INVOKING_USER}" "$ENV_FILE" 2>/dev/null || true
fi

# =========================================================================
hdr "Step 3/13 — Python packages (LLM-only core)"
# =========================================================================
PIP_FLAGS=""
if pip install --help 2>&1 | grep -q "break-system-packages"; then
  PIP_FLAGS="--break-system-packages --ignore-installed pip"
fi
pip install $PIP_FLAGS -r "$REPO_ROOT/requirements.txt"
ok "Python packages from requirements.txt"

# =========================================================================
hdr "Step 4/13 — pipx + angr (deobfuscation / symbolic execution)"
# =========================================================================
# The deobfuscation wrapper (extensions/deobfuscation/invoke_z3_or_angr.py)
# invokes angr through its pipx venv:
#   /home/remnux/.local/share/pipx/venvs/angr/bin/python
if ! command -v pipx >/dev/null 2>&1; then
  apt-get install -y --no-install-recommends pipx >/dev/null 2>&1 || true
fi
if command -v pipx >/dev/null 2>&1; then
  if [[ -x /home/remnux/.local/share/pipx/venvs/angr/bin/python ]]; then
    ok "angr already installed (pipx venv)"
  else
    warn "Installing angr via pipx (heavy; may take several minutes)..."
    if sudo -u remnux -H bash -lc 'pipx install angr' >/tmp/revai-angr-install.log 2>&1; then
      ok "angr installed for remnux (pipx)"
    else
      warn "angr install failed — see /tmp/revai-angr-install.log (deobfuscation pass degrades honestly)"
    fi
  fi
else
  warn "pipx unavailable — angr not installed (deobfuscation pass degrades honestly)"
fi

# =========================================================================
hdr "Step 5/13 — capa rules + YARA flat rules"
# =========================================================================
if [[ ! -d /opt/capa-rules ]]; then
  git clone --depth 1 https://github.com/mandiant/capa-rules.git /opt/capa-rules
  chown -R remnux:remnux /opt/capa-rules 2>/dev/null || true
  ok "capa-rules cloned"
else
  ok "capa-rules already present"
fi
mkdir -p /opt/samples/rules/flat /opt/samples/rules/quarantine
if [[ -d /usr/local/yara-rules ]]; then
  skipped_yr=0
  find /usr/local/yara-rules -name "*.yar" -not -name "*_index.yar" -not -name "index.yar" 2>/dev/null | \
  while read -r f; do
    bn=$(basename "$f")
    # Quarantine rules requiring unsupported yara-x modules (e.g. androguard)
    # or failing yara_x compile validation so fresh installs have 0 compile errors.
    if grep -qE '^\s*import\s+"androguard"' "$f" 2>/dev/null; then
      cp "$f" "/opt/samples/rules/quarantine/$bn" 2>/dev/null || true
      skipped_yr=$((skipped_yr + 1))
      continue
    fi
    if command -v python3 >/dev/null 2>&1 && python3 -c 'import yara_x' >/dev/null 2>&1; then
      if ! python3 -c 'import sys, yara_x; yara_x.compile(open(sys.argv[1], "r", encoding="utf-8", errors="ignore").read())' "$f" >/dev/null 2>&1; then
        cp "$f" "/opt/samples/rules/quarantine/$bn" 2>/dev/null || true
        skipped_yr=$((skipped_yr + 1))
        continue
      fi
    fi
    if [[ ! -f "/opt/samples/rules/flat/$bn" ]]; then
      cp "$f" "/opt/samples/rules/flat/$bn"
    fi
  done
  ok "YARA flat rules: $(ls /opt/samples/rules/flat 2>/dev/null | wc -l) (quarantined: $(ls /opt/samples/rules/quarantine 2>/dev/null | wc -l))"
else
  warn "/usr/local/yara-rules not found; add rules under /opt/samples/rules/flat/ later"
fi
chown -R remnux:remnux /opt/samples/rules 2>/dev/null || true

# =========================================================================
hdr "Step 6/13 — Lab directories"
# =========================================================================
mkdir -p /opt/samples/incoming/{manual-drop,vr-hunt-pull,cadre-push}
mkdir -p /opt/samples/{corpus,shortlist,logs,sessions}
mkdir -p /opt/scripts
# RevAI runtime home: config (llm.env), bin (capa-rs), hitl, signatures, extensions.
mkdir -p /opt/revai/{config,bin,hitl,signatures,deobfuscation,cff-deflatten}
chown -R remnux:remnux /opt/samples /opt/scripts /opt/revai 2>/dev/null || true
ok "lab dirs ready"

# =========================================================================
hdr "Step 7/13 — Build and install ghidrasql"
# =========================================================================
if command -v ghidrasql >/dev/null 2>&1 || [[ -x /usr/local/bin/ghidrasql ]]; then
  ok "ghidrasql already installed: $(command -v ghidrasql || echo /usr/local/bin/ghidrasql)"
elif [[ -x /opt/ghidra/support/analyzeHeadless || -x /opt/ghidra/support/ghidraRun ]]; then
  bash "$REPO_ROOT/install/install-ghidrasql.sh"
else
  warn "Skipping ghidrasql build (Ghidra missing). Install Ghidra, then: sudo ./install/install-ghidrasql.sh"
fi

# =========================================================================
hdr "Step 8/13 — Extensions and tools"
# =========================================================================
# deobfuscation / CFF-deflatten / force_pe_imports / capa-signatures / CADRE PE Loader
REPO_EXT="$REPO_ROOT/extensions"

# Deobfuscation tools (z3 MBA / angr) — used by deep_dive_agentic z3_solve tool
if [[ -d "$REPO_EXT/deobfuscation" ]]; then
  mkdir -p /opt/revai/deobfuscation
  cp -r "$REPO_EXT/deobfuscation/"* /opt/revai/deobfuscation/
  chown -R remnux:remnux /opt/revai/deobfuscation 2>/dev/null || true
  ok "deobfuscation tools installed to /opt/revai/deobfuscation"
else
  warn "extensions/deobfuscation not found in repo"
fi

# CFF-deflatten (angr-based control-flow-flattening recovery)
if [[ -f /opt/rift/rift_config_linux.cfg ]] && [[ -x /opt/ghidra/support/analyzeHeadless ]]; then
  if grep -q "AnalyzeHeadlessPath\s*=\s*NOT_SET" /opt/rift/rift_config_linux.cfg 2>/dev/null; then
    sed -i 's|AnalyzeHeadlessPath *= *NOT_SET|AnalyzeHeadlessPath = /opt/ghidra/support/analyzeHeadless|' /opt/rift/rift_config_linux.cfg \
      && ok "rift_config_linux.cfg: AnalyzeHeadlessPath wired to /opt/ghidra/support/analyzeHeadless" || true
  fi
fi
if [[ -d "$REPO_EXT/cff-deflatten" ]]; then
  mkdir -p /opt/revai/cff-deflatten
  cp -r "$REPO_EXT/cff-deflatten/"* /opt/revai/cff-deflatten/
  chown -R remnux:remnux /opt/revai/cff-deflatten 2>/dev/null || true
  ok "cff-deflatten installed to /opt/revai/cff-deflatten"

  # PyGhidra. Ghidra ships it as SOURCE (Features/PyGhidra/pypkg/src), not as
  # an installed package, so `import pyghidra` fails on a stock interpreter.
  # That is why the deobfuscation leg was a silent no-op on every run from
  # 2026-09-28: cff_deflatten.py died on import, the stage still exited rc=0,
  # and function_recovery.json recorded the traceback without anything flagging
  # the leg as dead.
  #
  # cff_deflatten.py now locates Ghidra's bundled copy itself, so this step is
  # about jpype (the JPype bridge) rather than pyghidra itself. An editable
  # install of Ghidra's package is impossible here -- the Ghidra tree is not
  # writable and pip needs to write egg-info beside the source -- so the
  # bundled-source path is the supported route.
  CFF_VENV=/opt/revai/cff-deflatten/venv
  GHIDRA_SRC=/opt/ghidra/Ghidra/Features/PyGhidra/pypkg
  if [[ -d "$GHIDRA_SRC" ]]; then
    python3 -m venv --system-site-packages "$CFF_VENV" 2>/dev/null || true
    if [[ -x "$CFF_VENV/bin/python" ]]; then
      # Prefer Ghidra's own jpype wheel (version-matched, no network needed).
      if ! "$CFF_VENV/bin/pip" install -q --no-index \
              --find-links "$GHIDRA_SRC/dist" jpype1 2>/dev/null; then
        "$CFF_VENV/bin/pip" install -q jpype1 2>/dev/null \
          || warn "cff-deflatten: jpype1 install failed"
      fi
      ok "cff-deflatten venv ready at $CFF_VENV"
    else
      warn "cff-deflatten venv creation failed; leg will report unavailable"
    fi
  else
    warn "Ghidra PyGhidra sources not found at $GHIDRA_SRC; cff-deflatten will fall back to angr CFGFast via ANGR_PYTHON when available"
  fi
  if ! python3 -c "import jpype" >/dev/null 2>&1; then
    warn "system python3 lacks jpype1; cff_deflatten will report unavailable (angr CFGFast fallback remains active)"
  fi
else
  warn "extensions/cff-deflatten not found in repo"
fi

# force_pe_imports GhidraScript (re-runs PE ImportTable analyzer when stock
# analysis skips it — e.g. VB6 / mixed-mode .NET PEs)
for f in force_pe_imports.py force_pe_imports.java; do
  if [[ -f "$REPO_ROOT/scripts/$f" ]]; then
    cp "$REPO_ROOT/scripts/$f" /opt/scripts/"$f"
    ok "$f deployed to /opt/scripts/"
  fi
done

# capa-signatures (empty dir so standalone capa does not error on missing sigs)
mkdir -p /opt/capa-signatures
chown remnux:remnux /opt/capa-signatures 2>/dev/null || true
ok "/opt/capa-signatures ready"

# CADRE PE Loader Ghidra extension (robust PE import loader — forces external
# references for packed / compound / VB6 binaries)
CADRE_EXT="$REPO_EXT/cadre-pe-loader"
GHIDRA_EXT="${GHIDRA_INSTALL_DIR:-/opt/ghidra}/Ghidra/Extensions/CADRE"
if [[ -f "$CADRE_EXT/lib/CADRE.jar" ]]; then
  mkdir -p "$GHIDRA_EXT/lib" "$GHIDRA_EXT/data/languages"
  cp "$CADRE_EXT/lib/CADRE.jar" "$GHIDRA_EXT/lib/"
  cp "$CADRE_EXT/Module.manifest" "$GHIDRA_EXT/"
  cp "$CADRE_EXT/extension.properties" "$GHIDRA_EXT/"
  [[ -f "$CADRE_EXT/data/languages/CADRE.opinion" ]] && \
    cp "$CADRE_EXT/data/languages/CADRE.opinion" "$GHIDRA_EXT/data/languages/"
  ok "CADRE PE Loader installed to $GHIDRA_EXT"
else
  warn "extensions/cadre-pe-loader/lib/CADRE.jar not found"
fi

# LibGhidraHost patch: include external symbols in ListSymbols RPC so
# ghidrasql `imports` and `functions` tables see what the CADRE PE Loader
# created (essential for VB6 / packed PE — stock symbols runtime omits them).
LIBGHIDRA_JAR="${GHIDRA_INSTALL_DIR:-/opt/ghidra}/Ghidra/Extensions/LibGhidraHost/lib/LibGhidraHost.jar"
PATCH_SRC="$REPO_EXT/libghidra-patch/SymbolsRuntime.java"
if [[ -f "$LIBGHIDRA_JAR" && -f "$PATCH_SRC" ]]; then
  # compile patched SymbolsRuntime against Ghidra classpath
  _CP=""
  while IFS= read -r -d '' _jar; do
    _CP="$_CP:$_jar"
  done < <(find "${GHIDRA_INSTALL_DIR:-/opt/ghidra}" -name "*.jar" -print0)
  _TMPDIR=$(mktemp -d)
  javac -cp "$_CP" -d "$_TMPDIR" "$PATCH_SRC" >/dev/null 2>&1 || warn "LibGhidraHost patch compile failed (SymbolsRuntime)"
  if [[ -f "$_TMPDIR/libghidra/host/runtime/SymbolsRuntime.class" ]]; then
    cp "$LIBGHIDRA_JAR" "$LIBGHIDRA_JAR.pre-patch"
    jar uf "$LIBGHIDRA_JAR" -C "$_TMPDIR" libghidra/host/runtime/SymbolsRuntime.class
    ok "LibGhidraHost patched (external symbols in ListSymbols)"
  fi
  rm -rf "$_TMPDIR"
else
  warn "LibGhidraHost patch skipped — jar=$LIBGHIDRA_JAR patch=$PATCH_SRC"
fi

# =========================================================================
hdr "Step 9/13 — Extended RE tool stack (optional, soft-fail)"
# =========================================================================
# GoReSym (Go symbol recovery) → /opt/goresym/GoReSym
if [[ -x /opt/goresym/GoReSym ]]; then
  ok "GoReSym already installed"
else
  _tmp="$(mktemp -d)"
  if curl -fsSL -o "$_tmp/goresym.zip" \
      https://github.com/mandiant/GoReSym/releases/download/v3.4.1/GoReSym-linux.zip \
     && echo "a557124857f95a589f8ce3525119c2d18c7c7fc7c4225c92ff94e3effb38748d  $_tmp/goresym.zip" | sha256sum -c - >/dev/null 2>&1
  then
    unzip -o -q "$_tmp/goresym.zip" -d "$_tmp/x" 2>/dev/null || true
    _bin="$(find "$_tmp/x" -type f -name 'GoReSym*' -print -quit 2>/dev/null || true)"
    if [[ -n "$_bin" ]]; then
      mkdir -p /opt/goresym
      install -m 0755 "$_bin" /opt/goresym/GoReSym
      ok "GoReSym installed to /opt/goresym/GoReSym"
    else
      warn "GoReSym archive layout unexpected — install manually to /opt/goresym/"
    fi
  else
    warn "GoReSym download/verify failed (optional) — skipping"
  fi
  rm -rf "$_tmp"
fi

# RIFT (Rust metadata) → /opt/rift/rift_cli.py
if [[ -f /opt/rift/rift_cli.py ]]; then
  ok "RIFT already installed"
else
  if git clone --depth 1 https://github.com/microsoft/RIFT.git /opt/rift >/dev/null 2>&1; then
    pip install $PIP_FLAGS ar lief Requests >/dev/null 2>&1 || warn "RIFT python deps install failed"
    cat > /opt/rift/rift_config_linux.cfg <<'CFG'
[Default]
PcfPath = /opt/ida/pcf
SigmakePath = /opt/ida/sigmake
WorkFolder = /opt/rift/work
CargoProjFolder = /opt/rift/tmp
RustcHashes = /opt/rift/data/rustc_hashes.json
StringsTool = /usr/bin/strings

[RiftServer]
server_mode = local
Ip = 127.0.0.1
Port = 5001
flirt_dir = /opt/rift/ServerStorage
ApiKey =
TlsCert =
TlsKey =
CFG
    mkdir -p /opt/rift/work /opt/rift/tmp /opt/rift/ServerStorage
    chown -R remnux:remnux /opt/rift 2>/dev/null || true
    ok "RIFT installed to /opt/rift (metadata mode; FLIRT gen needs IDA pcf/sigmake)"
  else
    warn "RIFT clone failed (optional) — skipping"
  fi
fi

# FindCrypt (crypto constants via a Ghidra postScript) — script + signature DB
_FC_SCRIPTS="${GHIDRA_INSTALL_DIR:-/opt/ghidra}/Ghidra/Features/BytePatterns/ghidra_scripts"
if [[ -f "$_FC_SCRIPTS/FindCrypt.java" && -d /home/remnux/findcrypt_ghidra ]]; then
  ok "FindCrypt already installed"
else
  _tmp="$(mktemp -d)"
  if git clone --depth 1 https://github.com/d3v1l401/FindCrypt-Ghidra.git "$_tmp/fc" >/dev/null 2>&1; then
    if [[ -d "$_FC_SCRIPTS" ]]; then
      if cp "$_tmp/fc/FindCrypt.java" "$_FC_SCRIPTS/"; then
        ok "FindCrypt.java installed to Ghidra scripts"
      else
        warn "FindCrypt.java copy failed ($_FC_SCRIPTS)"
      fi
    else
      warn "Ghidra scripts dir not found ($_FC_SCRIPTS) — FindCrypt skipped"
    fi
    if cp -r "$_tmp/fc/findcrypt_ghidra" /home/remnux/ 2>/dev/null; then
      chown -R remnux:remnux /home/remnux/findcrypt_ghidra 2>/dev/null || true
      ok "FindCrypt signature DB at /home/remnux/findcrypt_ghidra"
    else
      warn "FindCrypt DB copy failed (optional)"
    fi
  else
    warn "FindCrypt clone failed (optional) — skipping"
  fi
  rm -rf "$_tmp"
fi

# =========================================================================
hdr "Step 10/13 — IDA Pro (optional): idasql CLI + plugin"
# =========================================================================
# Only when IDA Pro is installed. idasql is by Elias Bachaalany
# (github.com/allthingsida/idasql), Human-Origin Source License v1.0.
# The pipeline uses the CLI alongside ghidrasql; absence is a documented
# soft-fail (Ghidra SQL only).
if [[ "$INSTALL_IDASQL" != "1" || ! -d "$IDA_DIR" ]]; then
  ok "IDA Pro not installed — Ghidra SQL only (documented soft-fail)"
elif command -v idasql >/dev/null 2>&1; then
  ok "idasql already installed: $(command -v idasql)"
else
  _ida_ver=""
  for _f in "$IDA_DIR"/Uninstall*Professional*.desktop; do
    if [[ -e "$_f" ]]; then
      _ida_ver="${_f##*Professional }"
      _ida_ver="${_ida_ver%.desktop}"
      break
    fi
  done
  case "${_ida_ver:-}" in
    9.2) _tag=ida92; _sha=a8d06205867fbd2eb89d2e9e5909bcb9ef67eff6c8fe35e4cd0cee512fed4fe0 ;;
    9.3) _tag=ida93; _sha=aedb99178ad83351a63616cff00d5e41b2aa5295dec1e55ac13e4a350fbe476a ;;
    9.4) _tag=ida94; _sha=5a6f2f15c6604f8d54f510ce92a35ea93fbab9a6162152e7c56b18f8bce9e8cc ;;
    *)   _tag=ida93; _sha=aedb99178ad83351a63616cff00d5e41b2aa5295dec1e55ac13e4a350fbe476a
         warn "IDA version '${_ida_ver:-unknown}' not in the idasql build matrix — defaulting to the IDA 9.3 build" ;;
  esac
  _tmp="$(mktemp -d)"
  if curl -fsSL -o "$_tmp/idasql.zip" \
      "https://github.com/allthingsida/idasql/releases/download/v0.0.18.1/idasql-v0.0.18.1-${_tag}.zip" \
     && echo "$_sha  $_tmp/idasql.zip" | sha256sum -c - >/dev/null 2>&1
  then
    unzip -o -q "$_tmp/idasql.zip" -d "$_tmp/x" 2>/dev/null || true
    _cli="$(find "$_tmp/x" -type f -path '*linux-x86_64/cli/idasql' -print -quit 2>/dev/null || true)"
    if [[ -n "$_cli" ]]; then
      # The CLI has RUNPATH $ORIGIN and NEEDS libida.so/libidalib.so — keep the
      # real binary next to the IDA install and expose it on PATH via symlink.
      install -m 0755 "$_cli" "$IDA_DIR/idasql"
      ln -sfn "$IDA_DIR/idasql" /usr/local/bin/idasql
      if idasql --version >/dev/null 2>&1; then
        ok "idasql CLI installed (/usr/local/bin/idasql -> $IDA_DIR/idasql, ${_tag})"
      else
        warn "idasql installed but 'idasql --version' failed — check libida.so in $IDA_DIR"
      fi
    else
      warn "idasql CLI not found in the archive — install manually (docs/PREREQUISITES.md)"
    fi
    if [[ -d "$IDA_DIR/plugins" ]]; then
      _plug="$(find "$_tmp/x" -type f -path '*linux-x86_64/plugin/idasql.so' -print -quit 2>/dev/null || true)"
      _pj="$(find "$_tmp/x" -type f -path '*linux-x86_64/plugin/ida-plugin.json' -print -quit 2>/dev/null || true)"
      if [[ -n "$_plug" ]]; then
        cp "$_plug" "$IDA_DIR/plugins/"
        if [[ -n "$_pj" ]]; then cp "$_pj" "$IDA_DIR/plugins/"; fi
        ok "idasql IDA plugin installed to $IDA_DIR/plugins/"
      fi
    fi
  else
    warn "idasql download/verify failed — install manually (docs/PREREQUISITES.md)"
  fi
  rm -rf "$_tmp"
fi

# =========================================================================
hdr "Step 11/13 — Dynamic companion (WinRE — OPTIONAL, soft-fail)"
# =========================================================================
# RevAI is static-first. WinRE (github.com/Ganron007/WinRE) adds optional
# Windows detonation on an isolated FlareVM; without it the pipeline and the
# reports are unchanged (dynamic corroboration is presence-gated).
if [[ "$WITH_WINRE" == "1" || -f "$WINRE_DIR/winre/pipeline.py" || -f "$REPO_ROOT/internal/winre.zip" ]]; then
  _configure_winre_link
  warn "LLM:   WinRE keeps its own configuration in $WINRE_DIR/config/llm.env (chmod 600; legacy .env still read)."
  warn "       The FlareVM itself must NOT hold any LLM configuration."
else
  warn "WinRE not installed (optional) — static-only reports"
  warn "Enable later with: sudo ./install/setup-remnux.sh --link-winre --flare-host <FLARE_IP>"
fi

# =========================================================================
hdr "Step 12/13 — Malcat (vendor — OPTIONAL, soft-fail)"
# =========================================================================
# Malcat is optional. The pipeline soft-fails (falls back to Mandiant capa +
# FLOSS + pe_imports) when it is absent. If a Malcat archive ships with the
# repo at internal/malcat.zip we auto-install it; otherwise we warn and
# continue. Licensing is the user's responsibility (activate via the Malcat
# GUI once after install).
if [[ "$INSTALL_MALCAT" != "1" && ! -f "$MALCAT_DIR/bin/malcat.mcp.py" && ! -f "$REPO_ROOT/internal/malcat.zip" ]]; then
  ok "Malcat skipped (optional commercial tool — pipeline uses Mandiant capa + FLOSS + pe_imports fallback)"
elif [[ -f "$MALCAT_DIR/bin/malcat.mcp.py" ]]; then
  ok "Malcat present at $MALCAT_DIR (native capa engine available)"
  # Ensure python deps + module registration even for an existing install
  # (idempotent; a manually extracted package may lack either).
  if [[ -f "$MALCAT_DIR/requirements.txt" ]]; then
    if pip install $PIP_FLAGS -q -r "$MALCAT_DIR/requirements.txt" >/dev/null 2>&1; then
      ok "Malcat python deps present"
    else
      warn "Malcat python deps install failed — check $MALCAT_DIR/requirements.txt"
    fi
  fi
  if [[ -f /usr/lib/python3/dist-packages/malcat.pth ]]; then
    ok "Malcat module registered (malcat.pth)"
  else
    echo "$MALCAT_DIR/bin" > /usr/lib/python3/dist-packages/malcat.pth 2>/dev/null || true
    ok "Malcat registered via malcat.pth"
  fi
  ok "Activate the Malcat license once via the GUI if not already done"
elif [[ -f "$REPO_ROOT/internal/malcat.zip" ]]; then
  MALCAT_ZIP="$REPO_ROOT/internal/malcat.zip"
  warn "Malcat archive found ($MALCAT_ZIP) — installing (optional)..."
  mkdir -p "$MALCAT_DIR"
  if unzip -o -q "$MALCAT_ZIP" -d "$MALCAT_DIR"; then
    chmod +x "$MALCAT_DIR/bin/malcat" "$MALCAT_DIR/bin/"*.py "$MALCAT_DIR/bin/"*.so 2>/dev/null || true
    pip install $PIP_FLAGS -r "$MALCAT_DIR/requirements.txt" >/dev/null 2>&1 || true
    if python3 - <<'PY' 2>/dev/null
import importlib.util, sys
sys.exit(0 if importlib.util.find_spec("malcat") else 1)
PY
    then
      ok "Malcat python module importable (system path)"
    else
      echo "$MALCAT_DIR/bin" > /usr/lib/python3/dist-packages/malcat.pth 2>/dev/null || true
      ok "Malcat registered via malcat.pth"
    fi
    chown -R remnux:remnux "$MALCAT_DIR" 2>/dev/null || true
    ok "Malcat files installed to $MALCAT_DIR — activate your license via the GUI"
    ok "Verify: python3 $MALCAT_DIR/bin/malcat.mcp.py --help"
  else
    warn "Malcat unzip failed — skipping (pipeline soft-fails without it)"
  fi
else
  warn "Malcat NOT installed and no internal/malcat.zip found"
  warn "Pipeline runs without it (soft-fail: Mandiant capa fallback)."
  warn "Optional: download from https://malcat.fr/download.html, rename the"
  warn "         package to malcat.zip, place it at internal/malcat.zip, and"
  warn "         re-run the installer."
fi

# =========================================================================
hdr "Step 13/13 — Core Python import check"
# =========================================================================
python3 - <<'PY' || fail "core Python imports failed"
import flask, requests, yaml, pefile, lief, frida, capa, speakeasy, oletools, yara_x
import langgraph, langchain_core, langchain_openai, z3
print("core imports OK")
PY
ok "core imports OK (including z3)"

_probe_llm_1tok() {
  local url="$1" model="$2" key="$3"
  [[ -n "$url" && -n "$model" ]] || return 0
  python3 - "$url" "$model" "$key" <<'PY'
import json, sys, urllib.request
base = sys.argv[1].rstrip("/")
endpoint = base if base.endswith("/chat/completions") else base + "/chat/completions"
payload = {"model": sys.argv[2], "messages": [{"role": "user", "content": "ping"}], "max_tokens": 1}
headers = {"Content-Type": "application/json"}
if sys.argv[3]:
    headers["Authorization"] = f"Bearer {sys.argv[3]}"
req = urllib.request.Request(endpoint, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")
try:
    with urllib.request.urlopen(req, timeout=15) as r:
        print(f"PROBE_OK status={r.status}")
except Exception as exc:
    print(f"PROBE_WARN {type(exc).__name__}: {exc}")
PY
}

# Non-destructive LLM configuration (preserve existing llm.env; chmod 600; never print secrets)
if [[ -f /opt/revai/config/llm.env ]]; then
  _ex_url="$(_read_env_val /opt/revai/config/llm.env "REVAI_LLM_API_URL")"
  _ex_mod="$(_read_env_val /opt/revai/config/llm.env "REVAI_LLM_MODEL")"
  _ex_key="$(_read_env_val /opt/revai/config/llm.env "REVAI_LLM_API_KEY")"
  ok "Preserving existing /opt/revai/config/llm.env (not overwritten)"
  if [[ -n "$_ex_url" && -n "$_ex_mod" ]]; then
    _pout="$(_probe_llm_1tok "$_ex_url" "$_ex_mod" "$_ex_key")"
    [[ "$_pout" == PROBE_OK* ]] && ok "LLM 1-token probe: $_pout" || warn "LLM 1-token probe: $_pout"
  fi
elif [[ "$NON_INTERACTIVE" != "1" && -t 0 ]]; then
  hdr "Optional LLM Configuration (/opt/revai/config/llm.env)"
  echo "  Press Enter on any field to leave blank and edit /opt/revai/config/llm.env later."
  read -r -p "  REVAI_LLM_API_URL (base URL or full /chat/completions): " _llm_url || true
  read -r -p "  REVAI_LLM_MODEL: " _llm_model || true
  read -r -s -p "  REVAI_LLM_API_KEY (hidden; blank OK for local Ollama/vLLM): " _llm_key || true
  echo ""
  mkdir -p /opt/revai/config
  [[ -f "$REPO_ROOT/config/llm.env.template" ]] && cp "$REPO_ROOT/config/llm.env.template" /opt/revai/config/llm.env
  chmod 600 /opt/revai/config/llm.env 2>/dev/null || true
  if [[ -n "${_llm_url:-}" && -n "${_llm_model:-}" ]]; then
    _upsert_env_kv /opt/revai/config/llm.env "REVAI_LLM_API_URL" "$_llm_url"
    _upsert_env_kv /opt/revai/config/llm.env "REVAI_LLM_MODEL" "$_llm_model"
    [[ -n "${_llm_key:-}" ]] && _upsert_env_kv /opt/revai/config/llm.env "REVAI_LLM_API_KEY" "$_llm_key"
    chown "${_INVOKING_USER}:${_INVOKING_USER}" /opt/revai/config/llm.env 2>/dev/null || true
    ok "Wrote /opt/revai/config/llm.env (mode 600)"
    _pout="$(_probe_llm_1tok "$_llm_url" "$_llm_model" "${_llm_key:-}")"
    [[ "$_pout" == PROBE_OK* ]] && ok "LLM 1-token probe: $_pout" || warn "LLM 1-token probe: $_pout"
    if [[ -f "$WINRE_DIR/winre/pipeline.py" ]]; then
      read -r -p "  Mirror these 3 LLM values into $WINRE_DIR/config/llm.env? [y/N]: " _llm_mir || true
      case "${_llm_mir:-N}" in
        [Yy]*)
          _upsert_env_kv "$WINRE_DIR/config/llm.env" "WINRE_LLM_BASE_URL" "$_llm_url"
          _upsert_env_kv "$WINRE_DIR/config/llm.env" "WINRE_LLM_MODEL" "$_llm_model"
          [[ -n "${_llm_key:-}" ]] && _upsert_env_kv "$WINRE_DIR/config/llm.env" "WINRE_LLM_API_KEY" "$_llm_key"
          chown "${_INVOKING_USER}:${_INVOKING_USER}" "$WINRE_DIR/config/llm.env" 2>/dev/null || true
          ok "Mirrored LLM settings into $WINRE_DIR/config/llm.env (mode 600)"
          ;;
      esac
    fi
  else
    ok "Scaffolded template /opt/revai/config/llm.env (mode 600) — fill in values later"
  fi
fi

# =========================================================================
hdr "Setup summary"
# =========================================================================
cat <<EOF

============================================================
  SETUP COMPLETE — RevAI
============================================================

Installed / Configured:
  - Ghidra + ghidrasql + CADRE PE Loader extension
  - LibGhidraHost patch (external symbols for VB6/packed PE)
  - Deobfuscation tools (z3 MBA, angr via pipx, force_pe_imports)
  - Extended tool stack: GoReSym, RIFT, FindCrypt (soft-fail)
  - capa rules + empty capa-signatures (standalone capa ready)
  - LLM stack (flask, langgraph, langchain-openai)
  - idasql + IDA plugin: $([[ "$INSTALL_IDASQL" == "1" ]] && echo "enabled ($IDA_DIR)" || echo "skipped (Ghidra-primary)")
  - Malcat (optional):   $([[ "$INSTALL_MALCAT" == "1" ]] && echo "enabled ($MALCAT_DIR)" || echo "skipped (capa/FLOSS fallback)")
  - WinRE companion:     $([[ -f "$WINRE_DIR/winre/pipeline.py" ]] && echo "installed ($WINRE_DIR)" || echo "skipped (static-only)")

Launch guide:
  1. source \$HOME/.cadre-env   (or add to ~/.bashrc)
  2. Configure LLM credentials (never commit):
       sudo mkdir -p /opt/revai/config
       sudo cp config/llm.env.template /opt/revai/config/llm.env
       sudo chmod 600 /opt/revai/config/llm.env
       sudo nano /opt/revai/config/llm.env
  3. Deploy runtime + Console UI:
       ./scripts/deploy.sh --restart
  4. Verify deployment:
       ./install/verify-remnux.sh
  5. Open Console UI:
       http://<host>:5000
EOF
if [[ -f "$WINRE_DIR/winre/pipeline.py" ]]; then
  cat <<'WINRE_NEXT'

WinRE companion reminder (manual operator steps):
  - Set up the FlareVM guest (WinRE install/setup-flarevm.ps1) and configure
    FLARE_HOST / FLARE_USER / FLARE_SSH_KEY in /opt/winre/config/lab.env and
    WINRE_LLM_* in /opt/winre/config/llm.env (chmod 600; legacy /opt/winre/.env
    is still read as a fallback) or via Console -> Settings -> Dynamic analysis (WinRE).
  - Never put LLM keys on the FlareVM guest.
  - ALWAYS revert FlareVM to its clean GOLD snapshot immediately after every
    detonation/debugger run, then resync local patches and attest before the
    next sample run (docs/WINRE-REMOTE.md).
WINRE_NEXT
else
  cat <<'WINRE_OPT'

Optional dynamic analysis (add later without reinstalling RevAI):
  sudo ./install/setup-remnux.sh --link-winre --flare-host <FLARE_IP> --flare-user <FLARE_USER>
  (see docs/WINRE-REMOTE.md for the two-machine setup guide)
WINRE_OPT
fi
echo ""
