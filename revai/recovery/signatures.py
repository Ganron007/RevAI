"""
signatures.py — load and match stdlib / crypto / Windows API signatures.

Signature DBs live in Tools/v4-deploy/signatures/*.json. Each entry describes
how strongly a function should be considered a known symbol. Matching uses:

  * import / external symbol names (substring match)
  * string references found in the function's address range
  * hard-coded constants (hex or decimal)
  * structural heuristics (size, cyclomatic complexity, call counts)

A function whose cumulative score reaches the configured threshold bypasses
LLM inference and is renamed directly.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

DEFAULT_THRESHOLD = 0.80


def _canonical_name(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", name)


class SignatureDB:
    """In-memory signature database with additive scoring."""

    def __init__(self, signature_dirs: list[Path] | None = None,
                 threshold: float = DEFAULT_THRESHOLD):
        self.threshold = threshold
        self.entries: list[dict] = []
        dirs = signature_dirs or [Path(__file__).parent.parent / "signatures"]
        seen_files: set[Path] = set()
        for d in dirs:
            if not d.exists():
                continue
            for path in sorted(d.glob("*.json")):
                resolved = path.resolve()
                if resolved in seen_files:
                    continue
                seen_files.add(resolved)
                try:
                    data = json.loads(path.read_text(encoding="utf-8"))
                    stem = path.stem
                    for entry in data.get("signatures", []):
                        rec = dict(entry)
                        rec.setdefault("_source_db", stem)
                        self.entries.append(rec)
                except Exception:
                    continue

    def match(self, func: dict, context: dict) -> dict | None:
        """Score `func` against all signatures and return the best match
        above threshold, or None.

        Args:
            func: funcs table row with at least 'address', 'name', 'size'.
            context: dict with keys:
                - 'strings': list of string contents referenced by the function
                - 'imports': list of import/external symbol names referenced
                - 'constants': list of int constants referenced
                - 'cyclomatic_complexity': int
                - 'call_in_count': int
                - 'call_out_count': int
        Returns:
            {'name': str, 'score': float, 'matched_rules': [str], 'notes': str}
            or None.
        """
        best: dict | None = None
        size = int(func.get("size") or 0)
        cc = int(context.get("cyclomatic_complexity") or 0)
        out_count = int(context.get("call_out_count") or 0)
        strings = {s.lower() for s in (context.get("strings") or [])}
        imports = {i for i in (context.get("imports") or [])}
        constants = set(context.get("constants") or [])

        for entry in self.entries:
            ind = entry.get("indicators", {})
            heur = entry.get("heuristics", {})
            available_weight = 0.0
            matched_weight = 0.0
            strong_hit = False
            hits: list[str] = []

            # Structural bounds
            min_size = ind.get("min_size")
            max_size = ind.get("max_size")
            if min_size is not None and size < min_size:
                continue
            if max_size is not None and size > max_size:
                continue

            # Import / external symbol matching (weight 0.45)
            ext = ind.get("external_symbol_contains", [])
            if ext:
                available_weight += 0.45
                if any(any(p.lower() in imp.lower() for p in ext) for imp in imports):
                    matched_weight += 0.45
                    strong_hit = True
                    hits.append("external_symbol")

            # String reference matching (weight 0.35; exact or substring for decorated strings)
            want_strings = {s.lower() for s in ind.get("string_refs", []) if s}
            if want_strings:
                available_weight += 0.35
                exact_hit = bool(strings & want_strings)
                sub_hit = (
                    not exact_hit
                    and any(len(w) >= 3 and any(w in s for s in strings) for w in want_strings)
                )
                if exact_hit or sub_hit:
                    matched_weight += 0.35
                    strong_hit = True
                    hits.append("string_ref")

            # Constant matching (weight 0.20; strong multi-constant or 32-bit magic boost)
            want_hex = ind.get("constants_hex", [])
            matched_consts: list[str] = []
            strong_const = False
            if want_hex:
                available_weight += 0.20
                for h in want_hex:
                    try:
                        val = int(h, 16)
                    except ValueError:
                        continue
                    if val in constants:
                        matched_consts.append(h)
                        if val >= 0x10000:
                            strong_const = True
                if matched_consts:
                    matched_weight += 0.20
                    strong_hit = True
                    hits.append(f"constant_{matched_consts[0]}")

            if not strong_hit or available_weight <= 0:
                continue

            # Normalized ratio over the indicator categories this entry defines
            score = matched_weight / available_weight
            if strong_const or len(matched_consts) >= 2:
                score = max(score, 0.90)

            # Heuristic adjustments (additive bonus when a strong indicator hit)
            h_cc_max = heur.get("cyclomatic_max")
            if h_cc_max is not None and cc <= h_cc_max:
                score += 0.10
            h_out_max = heur.get("call_out_max")
            if h_out_max is not None and out_count <= h_out_max:
                score += 0.10
            h_str = {s.lower() for s in heur.get("string_hints", []) if s}
            if h_str and (
                strings & h_str
                or any(len(w) >= 3 and any(w in s for s in strings) for w in h_str)
            ):
                score += 0.10

            # Clamp and compare to threshold
            score = min(score, entry.get("score", 0.85))
            if score >= self.threshold:
                if best is None or score > best["score"]:
                    best = {
                        "name": _canonical_name(entry["name"]),
                        "score": round(score, 3),
                        "matched_rules": hits,
                        "notes": ind.get("notes", ""),
                        "source_db": entry.get("_source_db", ""),
                    }
        return best

    def match_by_name(self, name: str) -> dict | None:
        """Direct name lookup (used when a function already has a non-FUN name)."""
        for entry in self.entries:
            if entry["name"].lower() == name.lower():
                return {
                    "name": _canonical_name(entry["name"]),
                    "score": entry.get("score", 0.85),
                    "matched_rules": ["exact_name"],
                    "notes": entry.get("indicators", {}).get("notes", ""),
                }
        return None
