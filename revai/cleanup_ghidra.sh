#!/bin/bash
# cleanup_ghidra.sh — kill orphan analyzeHeadless + remove stale .lock files.
# Run on Remnux when Ghidra sessions leave locks behind.
set -euo pipefail
cleaned=0
for PID_DIR in "${REVAI_GHIDRA_SESSIONS:-}" "/opt/samples/sessions" "$HOME/ghidra-sessions"; do
  [[ -n "$PID_DIR" && -d "$PID_DIR" ]] || continue
  if compgen -G "$PID_DIR/*.lock*" > /dev/null; then
    rm -fv "$PID_DIR"/*.lock*
    cleaned=1
  fi
done
if [[ "$cleaned" -eq 0 ]]; then
  echo "cleanup_ghidra ran (no locks to clean)"
else
  echo "cleanup_ghidra ran (removed stale locks)"
fi
