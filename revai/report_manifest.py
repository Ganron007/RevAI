"""Report manifest generation and section row source mappings (RC-39, RC-62, RC-74).

Exposes deterministic section row manifests, frontier builders, and closed
citation-contract validators (D2) for technical and master reports.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from v2_lib import (
    SECTION_ROW_SOURCES,
    UPX_SECTION_ROW_SOURCES,
    PAYLOAD_SECTION_ROW_SOURCES,
    DYNAMIC_SECTION_ROW_SOURCES,
    SECTION_NAME_ALIASES,
    build_section_row_manifest,
    build_section_frontier,
)

CLOSED_CITATION_RULE = (
    "CLOSED CITATION CONTRACT: Every `row_or_rule` locator you cite MUST be "
    "copied verbatim from the allowed row-manifest IDs listed above. Do NOT "
    "invent, abbreviate, or synthesize new JSONPaths or row IDs; if no row "
    "supports a claim, place the limitation in an `assessment` or `note` block."
)

_MANIFEST_ROW_ID_RE = re.compile(r"row_or_rule\s*[:=]\s*`?([^`\s,)|;]+)`?", re.IGNORECASE)
_CITED_LOCATOR_RE = re.compile(r"row_or_rule\s*:\s*([^)\n;]+)", re.IGNORECASE)


def extract_manifest_locators(manifest_text: str) -> set[str]:
    """Return the closed set of verbatim `row_or_rule` IDs advertised in a manifest."""
    if not manifest_text:
        return set()
    return {m.group(1).strip().rstrip(".,;") for m in _MANIFEST_ROW_ID_RE.finditer(manifest_text) if m.group(1).strip()}


def find_out_of_manifest_locators(markdown: str, allowed_locators: set[str]) -> list[str]:
    """Return sorted cited `row_or_rule` locators absent from `allowed_locators`."""
    if not markdown or not allowed_locators:
        return []
    invalid: list[str] = []
    seen: set[str] = set()
    for m in _CITED_LOCATOR_RE.finditer(markdown):
        loc = m.group(1).strip().strip("`").rstrip(".,;")
        if loc and loc not in allowed_locators and loc not in seen:
            seen.add(loc)
            invalid.append(loc)
    return sorted(invalid)


def verified_decodings_manifest_entries(verified_doc: dict | None) -> list[dict]:
    """Return closed row-manifest entries for deterministically verified decodings (RE-3)."""
    if not isinstance(verified_doc, dict) or not verified_doc.get("verified"):
        return []
    outputs = verified_doc.get("decoded_outputs") or []
    entries: list[dict] = []
    for idx, val in enumerate(outputs):
        text = str(val).strip()
        if not text:
            continue
        entries.append({
            "source": "decoder_verify",
            "query_or_table": "verified_decodings.json",
            "row_or_rule": f"$.decoded_outputs[{idx}]",
            "value": text,
            "algorithm": verified_doc.get("algorithm"),
            "source_va": verified_doc.get("source_va"),
        })
    return entries


_ARTIFACT_JSONPATH_CITE_RE = re.compile(
    r"(query_or_table\s*:\s*`?function_recovery\.json`?\s*,\s*row_or_rule\s*:\s*`?)(\$\.[A-Za-z0-9_.\[\]]+)(`?)",
    re.IGNORECASE,
)


def _walk_dot_path(doc: object, path_expr: str) -> tuple[bool, object]:
    """Traverse a simple `$.a.b[0].c` JSONPath against `doc`."""
    cur = doc
    expr = path_expr.strip()
    if expr.startswith("$."):
        expr = expr[2:]
    elif expr.startswith("$"):
        expr = expr[1:]
    for seg in expr.split("."):
        if not seg:
            continue
        m = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_-]*)((?:\[\d+\])*)", seg)
        if not m:
            return False, None
        key, idxs = m.group(1), m.group(2)
        if not isinstance(cur, dict) or key not in cur:
            return False, None
        cur = cur[key]
        if idxs:
            for im in re.finditer(r"\[(\d+)\]", idxs):
                idx = int(im.group(1))
                if not isinstance(cur, list) or idx >= len(cur):
                    return False, None
                cur = cur[idx]
    return True, cur


def _suggest_fr_replacement(doc: dict, bad_path: str) -> str | None:
    """Suggest a canonical existing JSONPath inside `function_recovery.json`."""
    if bad_path in ("$.conflicts", "$.conflict_count"):
        if _walk_dot_path(doc, "$.synthesis.conflict_count")[0]:
            return "$.synthesis.conflict_count"
    if bad_path == "$.unified_names":
        if _walk_dot_path(doc, "$.synthesis.unified_names")[0]:
            return "$.synthesis.unified_names"
    # Detect a truncated leaf key (e.g. `func_coun` -> `func_count`) only when
    # there is a UNIQUE sibling key in the parent dict with that exact prefix.
    parent_expr, _, leaf = bad_path.rpartition(".")
    if parent_expr and leaf and len(leaf) >= 4:
        ok, parent = _walk_dot_path(doc, parent_expr)
        if ok and isinstance(parent, dict):
            matches = [k for k in parent.keys() if isinstance(k, str) and k.startswith(leaf) and k != leaf]
            if len(matches) == 1:
                return f"{parent_expr}.{matches[0]}"
    return None


def repair_and_find_invalid_fr_jsonpaths(
    markdown: str,
    case_root: Path | None,
) -> tuple[str, list[str], list[str]]:
    """Repair known/uniquely-truncated `function_recovery.json` JSONPaths and
    return `(updated_markdown, repaired_notes, still_invalid_paths)`."""
    if not markdown or case_root is None:
        return markdown, [], []
    fr_path = Path(case_root) / "function_recovery.json"
    if not fr_path.is_file():
        return markdown, [], []
    try:
        doc = json.loads(fr_path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return markdown, [], []
    if not isinstance(doc, dict):
        return markdown, [], []

    repaired: list[str] = []
    invalid: list[str] = []
    seen_invalid: set[str] = set()

    def _sub(match: re.Match[str]) -> str:
        prefix, expr, suffix = match.group(1), match.group(2), match.group(3)
        ok, _ = _walk_dot_path(doc, expr)
        if ok:
            return match.group(0)
        fixed = _suggest_fr_replacement(doc, expr)
        if fixed:
            repaired.append(f"{expr} -> {fixed}")
            return f"{prefix}{fixed}{suffix}"
        if expr not in seen_invalid:
            seen_invalid.add(expr)
            invalid.append(expr)
        return match.group(0)

    updated = _ARTIFACT_JSONPATH_CITE_RE.sub(_sub, markdown)
    return updated, repaired, sorted(invalid)


__all__ = [
    "SECTION_ROW_SOURCES",
    "UPX_SECTION_ROW_SOURCES",
    "PAYLOAD_SECTION_ROW_SOURCES",
    "DYNAMIC_SECTION_ROW_SOURCES",
    "SECTION_NAME_ALIASES",
    "build_section_row_manifest",
    "build_section_frontier",
    "CLOSED_CITATION_RULE",
    "extract_manifest_locators",
    "find_out_of_manifest_locators",
    "repair_and_find_invalid_fr_jsonpaths",
    "verified_decodings_manifest_entries",
]
