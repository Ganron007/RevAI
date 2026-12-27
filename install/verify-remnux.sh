#!/usr/bin/env bash
# verify-remnux.sh — verify a RevAI REMnux deployment (read-only)
#
# Usage:
#   ./install/verify-remnux.sh

set -euo pipefail

ERR=0
WARN=0
ok()   { echo "  [OK]   $1"; }
warn() { echo "  [WARN] $1"; ((WARN++)) || true; }
fail() { echo "  [FAIL] $1"; ((ERR++)) || true; }
echo "=== RevAI / REMnux verification ==="

echo ""
echo "--- OS ---"
if [[ -f /etc/os-release ]]; then
  grep -E '^PRETTY_NAME=' /etc/os-release || true
else
  warn "/etc/os-release not found"
fi

echo ""
echo "--- Required system tools ---"
for cmd in python3 r2 yara; do
  if command -v "$cmd" >/dev/null 2>&1; then ok "$cmd present"; else fail "$cmd missing"; fi
done

echo ""
echo "--- Ghidra ---"
if [[ -x /opt/ghidra/support/analyzeHeadless ]]; then
  ok "analyzeHeadless at /opt/ghidra"
elif [[ -x /opt/ghidra/support/ghidraRun ]]; then
  ok "ghidraRun at /opt/ghidra (analyzeHeadless missing — check install)"
else
  fail "Ghidra missing at /opt/ghidra (see docs/PREREQUISITES.md)"
fi

echo ""
echo "--- CADRE PE Loader (required for intake) ---"
if [[ -f /opt/ghidra/Ghidra/Extensions/CADRE/lib/CADRE.jar ]]; then
  ok "CADRE PE Loader at /opt/ghidra/Ghidra/Extensions/CADRE/"
else
  fail "CADRE PE Loader missing — install from extensions/cadre-pe-loader/ (see docs/PREREQUISITES.md)"
fi

echo ""
echo "--- ghidrasql ---"
if command -v ghidrasql >/dev/null 2>&1 || [[ -x /usr/local/bin/ghidrasql ]]; then
  BIN="$(command -v ghidrasql 2>/dev/null || echo /usr/local/bin/ghidrasql)"
  if "$BIN" --help >/dev/null 2>&1; then ok "ghidrasql OK ($BIN)"; else fail "ghidrasql present but --help failed"; fi
else
  fail "ghidrasql missing — run: sudo ./install/install-ghidrasql.sh"
fi

echo ""
echo "--- Console service (primary interface) ---"
if systemctl is-enabled revai >/dev/null 2>&1; then
  ok "revai service enabled at boot"
else
  warn "revai service not enabled — run: sudo systemctl enable revai"
fi
if systemctl is-active revai >/dev/null 2>&1; then
  ok "revai service active"
else
  fail "revai service not running — run: sudo systemctl restart revai"
fi

echo ""
echo "--- Malcat (optional commercial — pipeline uses capa/FLOSS fallback when absent) ---"
if [[ -f /opt/malcat/bin/malcat.mcp.py ]]; then
  ok "Malcat MCP at /opt/malcat/bin/malcat.mcp.py"
else
  warn "Malcat not installed (optional commercial) — pipeline runs with --skip-malcat (see docs/PREREQUISITES.md)"
fi

echo ""
echo "--- Dynamic companion (WinRE — optional) ---"
if [[ -f /opt/winre/winre/pipeline.py ]]; then
  ok "WinRE installed at /opt/winre"
  if [[ -x /opt/winre/venv/bin/python ]]; then
    ok "WinRE venv present"
  else
    warn "WinRE venv missing — python3 -m venv --system-site-packages /opt/winre/venv"
  fi
  if [[ -f /opt/winre/config/llm.env || -f /opt/winre/config/lab.env ]]; then
    ok "WinRE split config present (/opt/winre/config/{llm,lab}.env)"
  elif [[ -f /opt/winre/.env ]]; then
    ok "WinRE legacy .env present (/opt/winre/.env; consider migrating to config/{llm,lab}.env)"
  else
    warn "WinRE config missing — cp /opt/winre/config/*.template /opt/winre/config/ (fill, never commit)"
  fi
  if grep -qE "^FLARE_HOST=.+" /opt/winre/config/lab.env 2>/dev/null; then
    ok "FlareVM address configured in /opt/winre/config/lab.env"
  elif grep -qE "^FLARE_HOST=.+" /opt/winre/.env 2>/dev/null; then
    ok "FlareVM address configured in legacy /opt/winre/.env"
  else
    warn "FlareVM address not in /opt/winre/config/lab.env (or legacy .env) — set FLARE_HOST or use Console Settings"
  fi
else
  warn "WinRE not installed (optional) — static-only reports"
  warn "Enable with: REVAI_WITH_WINRE=1 sudo -E ./install/setup-remnux.sh (see docs/WINRE-REMOTE.md)"
fi

echo ""
echo "--- WinRE passive off-box capture ---"
if [[ -f /opt/winre/winre/pipeline.py ]]; then
  if [[ -f /etc/revai/winre-capture.json ]]; then
    if python3 - <<'PY'
import json
import ipaddress
import subprocess
from pathlib import Path
cfg = json.loads(Path('/etc/revai/winre-capture.json').read_text())
assert cfg.get('enabled') is True and cfg.get('mode') == 'passive'
assert cfg.get('promiscuous') is True and cfg.get('forwarding') is False
assert cfg.get('interface')
host = str(ipaddress.IPv4Address(cfg['host_ip']))
guest = str(ipaddress.IPv4Address(cfg['guest_ip']))
assert host != guest
assert cfg.get('capture_filter') == f'host {guest}'
addr = subprocess.run(['ip', '-o', '-4', 'addr', 'show', 'dev', cfg['interface']],
                      capture_output=True, text=True, check=False)
assert addr.returncode == 0 and host in addr.stdout
print('passive capture config OK:', cfg['interface'], cfg['capture_filter'])
PY
    then ok "WinRE capture is passive, promiscuous, and filtered to .42"
    else fail "WinRE capture config invalid — rerun install/setup-winre-capture.sh"
    fi
  else
    fail "WinRE installed but capture config missing — rerun install/setup-remnux.sh"
  fi
  if command -v tcpdump >/dev/null 2>&1; then
    TCPDUMP_CAPS="$(getcap "$(command -v tcpdump)" 2>/dev/null || true)"
    if grep -q 'cap_net_admin,cap_net_raw' <<<"$TCPDUMP_CAPS"; then
      ok "tcpdump can open packet sockets and request promiscuous capture"
    else
      fail "tcpdump capture capabilities missing — rerun install/setup-winre-capture.sh"
    fi
  else
    fail "tcpdump missing"
  fi
  for key in net.ipv4.ip_forward net.ipv6.conf.all.forwarding net.ipv6.conf.default.forwarding; do
    if [[ "$(sysctl -n "$key" 2>/dev/null || echo unknown)" == "0" ]]; then
      ok "$key disabled"
    else
      fail "$key must remain 0; REMnux is a sensor, not a router"
    fi
  done
  if nft_read list table inet winre_guest_guard >/dev/null 2>&1 || \
     nft_read list table ip winre_guest_nat >/dev/null 2>&1; then
    fail "legacy WinRE gateway firewall tables still block guest traffic — rerun install/setup-winre-capture.sh"
  else
    ok "legacy WinRE gateway peer filters are absent"
  fi
    if systemctl is-active --quiet inetsim.service || \
       systemctl is-enabled --quiet inetsim.service; then
      fail "legacy WinRE INetSim responder is still active/enabled — rerun install/setup-winre-capture.sh"
    else
      ok "legacy WinRE INetSim responder is disabled; REMnux stays passive"
    fi
else
  warn "WinRE not installed (optional) — static-only reports"
fi

echo ""
echo "--- YARA engine (required for quick_scan) ---"
if python3 -c "import yara_x" >/dev/null 2>&1; then
  ok "yara_x Python module present (in-process scan engine)"
else
  fail "yara_x Python module missing — pip install yara-x (see requirements.txt)"
fi
if command -v yr >/dev/null 2>&1; then
  ok "yr CLI present (optional — in-process engine is primary)"
else
  warn "yr CLI not found (optional — pipeline uses the in-process yara_x engine)"
fi

echo ""
echo "--- Optional tools ---"
if command -v idasql >/dev/null 2>&1; then ok "idasql present"; else warn "idasql not found (IDA optional)"; fi
if command -v capa >/dev/null 2>&1 || python3 -c "import capa" 2>/dev/null; then ok "capa present"; else warn "capa missing"; fi
if command -v floss >/dev/null 2>&1 || python3 -c "import floss" 2>/dev/null; then ok "floss present"; else warn "floss missing"; fi
if command -v speakeasy >/dev/null 2>&1 || python3 -c "import speakeasy" 2>/dev/null; then ok "speakeasy present"; else warn "speakeasy missing"; fi
if [[ -x /home/remnux/.local/share/pipx/venvs/angr/bin/python ]]; then
  ok "angr pipx venv present (deobfuscation pass)"
else
  warn "angr pipx venv missing — deobfuscation pass degrades (run: pipx install angr)"
fi
DEOBF_DIR=""
for _d in /opt/revai/deobfuscation "$(dirname "$0")/../extensions/deobfuscation"; do
  if [[ -f "$_d/invoke_z3_or_angr.py" ]]; then DEOBF_DIR="$_d"; break; fi
done
if [[ -n "$DEOBF_DIR" ]]; then
  ok "deobfuscation dir present: $DEOBF_DIR"
else
  warn "deobfuscation dir missing — expected /opt/revai/deobfuscation/invoke_z3_or_angr.py (or REVAI_DEOBFUSCATION_DIR)"
fi
if [[ -x /opt/goresym/GoReSym ]]; then ok "GoReSym present"; else warn "GoReSym missing (Go symbol recovery off)"; fi
if [[ -f /opt/rift/rift_cli.py ]]; then ok "RIFT present"; else warn "RIFT missing (Rust metadata off)"; fi
if [[ -f /opt/ghidra/Ghidra/Features/BytePatterns/ghidra_scripts/FindCrypt.java ]]; then
  ok "FindCrypt present (crypto constants)"
else
  warn "FindCrypt missing (crypto-constant detection off)"
fi

echo ""
echo "--- Core Python imports (LLM-only product) ---"
if python3 - <<'PY'
import flask, requests, yaml, pefile, lief, frida, capa, speakeasy, oletools, yara_x
import langgraph, langchain_core, langchain_openai
print("ok")
PY
then
  ok "core Python imports"
else
  fail "core Python imports failed — pip install -r requirements.txt"
fi

echo ""
echo "--- Directory layout ---"
for d in /opt/samples /opt/scripts /opt/revai /opt/revai/config; do
  if [[ -d "$d" ]]; then ok "$d exists"; else fail "$d missing"; fi
done

echo ""
echo "--- Env files ---"
if [[ -f /opt/revai/config/llm.env ]]; then
  ok "llm.env exists (/opt/revai/config/llm.env)"
else
  fail "llm.env missing — cp config/llm.env.template /opt/revai/config/llm.env"
fi

echo ""
echo "--- Pipeline files ---"
for f in intake_v2.py quick_scan_v2.py deep_dive_v2.py deep_dive_agentic.py \
         yara_gen_v2.py section_publisher.py audit_pipeline.py \
         stage_orchestrator.py pipeline_single.py report_quality.py \
         app.py v2_lib.py agentic_langgraph.py v2_validate.py \
         core/tool_manifest.py routes/samples.py quality/gates.py; do
  if [[ -e "/opt/scripts/$f" ]]; then ok "$f deployed"; else fail "$f not deployed — run ./scripts/deploy.sh"; fi
done
if [[ -e /opt/scripts/ui/index.html ]]; then
  ok "Console UI deployed (ui/index.html)"
else
  warn "Console UI not built — run ./scripts/deploy.sh with Node.js installed"
fi

echo ""
echo "--- Core import sanity ---"
if python3 - <<'PY'
import sys
sys.path.insert(0, "/opt/scripts")
import app  # noqa: F401  # registers all routes/ Blueprints
import v2_lib  # noqa: F401
import core.tool_manifest  # noqa: F401
import core.process_util  # noqa: F401
import quality.gates  # noqa: F401
import report_quality  # noqa: F401
import stage_orchestrator  # noqa: F401
import section_publisher  # noqa: F401
print("core_imports_ok")
PY
then
  ok "core modules import (including app Blueprints, core, quality, orchestrator, publisher)"
else
  fail "core module import check failed"
fi

echo ""
echo "--- Smoke preflight ---"
if [[ -f /opt/scripts/v2_validate.py ]]; then
  if python3 /opt/scripts/v2_validate.py --smoke-only 2>&1 | tee /tmp/revai_smoke.out | grep -q "V2_SMOKE_OK"; then
    ok "v2_validate.py --smoke-only: V2_SMOKE_OK"
  else
    fail "v2_validate.py --smoke-only did not report V2_SMOKE_OK (see /tmp/revai_smoke.out)"
  fi
else
  fail "v2_validate.py not deployed"
fi

echo ""
echo "=== Verification complete ==="
if [[ $ERR -eq 0 ]]; then
  echo "Result: PASS ($WARN warnings, $ERR failures)"
else
  echo "Result: FAIL ($WARN warnings, $ERR failures)"
  exit 1
fi
