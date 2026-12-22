"""Report manifest generation and section row source mappings (RC-39, RC-62, RC-74).

Exposes deterministic section row manifests, frontier builders, and closed
citation-contract validators (D2) for technical and master reports.
"""
from __future__ import annotations

import re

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
    "verified_decodings_manifest_entries",
]
