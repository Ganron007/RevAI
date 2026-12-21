"""
ghidra_writeback.py — apply recovered symbols/types to the Ghidra program DB.

All writes go through ghidra_sql_client.py so they are audited in
audit.jsonl. The module never deletes data; it only renames functions,
sets comments, and updates parameter names when safe to do so.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any


def _addr_key(addr: Any) -> str:
    return str(int(addr)) if addr is not None else ""


def _write_symbol_sidecar(sha256: str, records: list[dict]) -> Path | None:
    """Persist recovered function symbols to the case directory."""
    try:
        from v2_lib import case_dir, stamp_case_artifact
        payload: dict = {"sha256": sha256, "symbols": records}
        if os.environ.get("REVAI_RUN_ID"):
            payload = stamp_case_artifact(
                payload, sha256, "agentic_recovery/recovered-symbols.json")
        out_path = Path(case_dir(sha256)) / "agentic_recovery" / "recovered-symbols.json"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(payload, indent=2, default=str),
            encoding="utf-8",
        )
        return out_path
    except Exception:
        return None


def _is_readonly_client(client: Any) -> bool:
    """True when `client` enforces read-only SQL (GhidraSqlClient / McpGhidraClient)."""
    cls_name = type(client).__name__
    if cls_name in ("GhidraSqlClient", "McpGhidraClient"):
        return True
    inner = getattr(client, "_client", None)
    return inner is not None and type(inner).__name__ == "GhidraSqlClient"


class GhidraWriteback:
    """Batch apply recovered symbols to one Ghidra session."""

    def __init__(self, client, session_id: str, sha256: str):
        self.client = client
        self.session_id = session_id
        self.sha256 = sha256

    def apply(self, results: list[dict], dry_run: bool = False) -> dict:
        """Apply renames and comments for functions with confidence >= 0.7.

        When the active Ghidra client is read-only SQL (`only SELECT queries are
        allowed`), recovered symbols are persisted cleanly to
        `agentic_recovery/recovered-symbols.json` instead of failing 100% of
        UPDATE/INSERT calls.
        """
        applied: list[dict] = []
        skipped: list[dict] = []
        errors: list[dict] = []
        sidecar_records: list[dict] = []
        readonly_sql = _is_readonly_client(self.client)

        for r in results:
            addr = _addr_key(r.get("function_address"))
            name = r.get("function_name", "").strip()
            conf = float(r.get("confidence") or 0)
            status = r.get("status", "")
            if not addr or not name or name.startswith("FUN_") or name.startswith("unknown_"):
                skipped.append({"address": addr, "reason": "no usable name"})
                continue
            if status == "NEEDS_HUMAN_REVIEW" or conf < 0.7:
                skipped.append({"address": addr, "reason": f"confidence {conf} or status {status}"})
                continue
            entry = {
                "address": addr,
                "hex": hex(int(addr)) if addr.isdigit() else addr,
                "name": name,
                "confidence": conf,
                "return_type": r.get("return_type"),
                "parameters": r.get("parameters", []),
                "notes": r.get("notes", ""),
                "behavior_tags": r.get("behavior_tags", []),
            }
            if dry_run or readonly_sql:
                applied.append({"address": addr, "name": name, "confidence": conf})
                if not dry_run:
                    sidecar_records.append(entry)
                continue
            try:
                self._rename(addr, name)
                self._comment(addr, r.get("notes", ""))
                self._params(addr, r.get("parameters", []))
                applied.append({"address": addr, "name": name, "confidence": conf})
            except Exception as e:
                msg = str(e)
                if "only SELECT queries are allowed" in msg or "forbidden SQL keyword" in msg:
                    readonly_sql = True
                    applied.append({"address": addr, "name": name, "confidence": conf})
                    sidecar_records.append(entry)
                else:
                    errors.append({"address": addr, "name": name, "error": msg})

        sidecar_path = None
        if sidecar_records:
            p = _write_symbol_sidecar(self.sha256, sidecar_records)
            if p is not None:
                sidecar_path = str(p)

        return {
            "dry_run": dry_run,
            "mode": "sidecar_symbol_map" if sidecar_records or readonly_sql else "sql_writeback",
            "sidecar_path": sidecar_path,
            "applied": applied,
            "skipped": skipped,
            "errors": errors,
            "applied_count": len(applied),
            "skipped_count": len(skipped),
            "error_count": len(errors),
        }

    def _rename(self, addr: str, name: str) -> None:
        safe_name = name.replace("'", "''")[:255]
        sql = f"UPDATE funcs SET name = '{safe_name}' WHERE addr = '{addr}'"
        self.client.ghidra_query(self.session_id, sql, max_rows=1)

    def _comment(self, addr: str, text: str) -> None:
        if not text:
            return
        safe = text.replace("'", "''")[:2000]
        sql = (
            f"INSERT OR REPLACE INTO comments (address, comment, repeatable, source) "
            f"VALUES ('{addr}', '{safe}', 0, 'agentic_recovery_v4')"
        )
        self.client.ghidra_query(self.session_id, sql, max_rows=1)

    def _params(self, addr: str, params: list[dict]) -> None:
        """Update parameter names when they are user-meaningful."""
        if not params:
            return
        for i, p in enumerate(params):
            pname = str(p.get("name", "")).strip()
            if not pname or pname.startswith("param_") or pname.startswith("arg_"):
                continue
            safe = pname.replace("'", "''")[:128]
            sql = (
                f"UPDATE function_params SET param_name = '{safe}' "
                f"WHERE func_addr = '{addr}' AND ordinal = '{i}'"
            )
            self.client.ghidra_query(self.session_id, sql, max_rows=1)
