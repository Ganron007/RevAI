"""revai/core/report_defs.py — report sections, row-manifest builders & evidence cards."""
from __future__ import annotations

#!/usr/bin/env python3
"""
v2_lib.py — shared helpers for pipeline agents and MCP façades on REMnux.

Session registry, audit logging, ghidra/ida SQL clients, subprocess tools
(capa, floss, yara), malcat_analyze façade, ghidra_decompile helper.
"""


import base64
import csv
import hashlib
import json
import os
import random
import re
import shutil
import time
import subprocess
import threading
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlsplit

# Imported at module level, not lazily: `run_packer_scan` was referenced in the
# packed-stub acceptance path (line ~4113) without ever being imported here, so
# the call raised NameError and the surrounding `except Exception` swallowed it.
# The effect was silent -- a packed stub could never be recognised as
# `packed_stub`, so it fell through to the Mandiant CLI that errors on
# intentionally-corrupt packed headers. Found by pyflakes during the 2026-10-02
# audit; packer_intake imports nothing from v2_lib, so this is not circular.
if __package__ and __package__.startswith("revai"):
    from revai.packer_intake import run_packer_scan
else:
    from packer_intake import run_packer_scan
if __package__ and __package__.startswith("revai"):
    from revai.report_schema import (
        ReportSchemaError,
        normalize_report_document,
        normalize_sections,
        render_report_document,
        report_writer_tool_schema,
    )
else:
    from report_schema import (
        ReportSchemaError,
        normalize_report_document,
        normalize_sections,
        render_report_document,
        report_writer_tool_schema,
    )

if __package__ and __package__.startswith("revai"):
    from revai.core.evidence_pack import (
        LOGS_DIR, PROV_OBSERVED, _DYNAMIC_SECTION_ENV, _GAP_SECTION_ENV, _NEGATION_PHRASES, _dynamic_citation, _format_frida_network_evidence,
        _network_observation_lines, analyze_unpack_artifact,
        _unpack_analysis_for_pack, case_dir,
        format_dynamic_analysis_section, load_dynamic_pack,
    )
    from revai.core.tool_manifest import _categorize_string, _is_ioc_shaped, _malcat_to_card, _revai_tools_to_card, _score_api
else:
    from core.evidence_pack import (
        LOGS_DIR, PROV_OBSERVED, _DYNAMIC_SECTION_ENV, _GAP_SECTION_ENV, _NEGATION_PHRASES, _dynamic_citation, _format_frida_network_evidence,
        _network_observation_lines, analyze_unpack_artifact,
        _unpack_analysis_for_pack, case_dir,
        format_dynamic_analysis_section, load_dynamic_pack,
    )
    from core.tool_manifest import _categorize_string, _is_ioc_shaped, _malcat_to_card, _revai_tools_to_card, _score_api

REPORT_MASTER_SECTIONS = [
    "Executive Summary",
    "1. Sample Identification",
    "2. Classification",
    "3. Background & Family Lineage",
    "4. Static Analysis",
    "5. Behavioral Analysis",
    "6. Network Analysis & C2",
    "7. Capability Assessment",
    "8. Attribution",
    "9. Indicators of Compromise",
    "10. Detection Rules",
    "11. MITRE ATT&CK Mapping",
    "12. Containment, Eradication, Recovery",
    "13. Recommendations",
    "14. Appendix A: Evidence Trail",
    "15. Appendix B: Module Inventory",
    "16. Author + Sign-off",
]

TECHNICAL_REPORT_SECTIONS = [
    "1. Executive Summary",
    "2. Sample Metadata",
    "3. File Layout & Structural Analysis",
    "4. Static Code Analysis",
    "5. Behavioral & Dynamic Analysis",
    "6. Network Indicators & C2",
    "7. Capabilities Assessment",
    "8. Indicators of Compromise",
    "9. Detection Engineering",
    "10. MITRE ATT&CK Mapping",
    "11. What We Don't Know",
    "12. Appendix A: Tool Evidence Trail",
    "13. Appendix B: Analysis Environment",
]


_HIGH_SIGNAL_STRING_RE = re.compile(
    r"encrypt|ransom|pubkey|crypt|http|https|mutex|bitcoin|onion|wallet|"
    r"virtualprotect|loadlibrary|getproc|kernel32|files?\s*encrypt|"
    r"upx|cmd\.exe|powershell|schtasks|\\\\|://",
    re.I,
)


def _rights_cell(row: dict) -> str:
    """Normalize section rights from Malcat layout (string or bool flags)."""
    rights = row.get("rights")
    if isinstance(rights, str) and rights.strip():
        return rights.strip()
    flags = []
    if row.get("read") or row.get("is_read"):
        flags.append("R")
    if row.get("write") or row.get("is_write"):
        flags.append("W")
    if row.get("execute") or row.get("is_exec") or row.get("exec"):
        flags.append("X")
    return "".join(flags) or "-"


def _layout_phys_size(row: dict):
    return row.get("physical_size", row.get("phys_size", row.get("size", "?")))


def _layout_virt_size(row: dict):
    return row.get("virtual_size", row.get("virt_size", row.get("vsize", "-")))


def format_sql_evidence_brief(sql_evidence: dict | None, *, max_rows: int = 40) -> str:
    """Render Ghidra/IDA SQL result sets for technical reports."""
    if not sql_evidence or not isinstance(sql_evidence, dict):
        return "(no SQL evidence pack)"
    lines: list[str] = []
    for eng in ("ghidra", "ida"):
        items = sql_evidence.get(eng)
        if not isinstance(items, list) or not items:
            continue
        lines.append(f"### {eng.upper()} SQL")
        for item in items:
            if not isinstance(item, dict):
                continue
            label = item.get("label") or "?"
            res = item.get("result") or {}
            rows = res.get("rows") or []
            cols = res.get("columns") or []
            if label in (
                "db_info",
                "all_imports_fallback",
                "exports",
                "string_refs",
                "crypto_net_xrefs",
                "suspicious_imports_data_items",
            ) and label != "all_imports":
                if label == "db_info" and rows:
                    lines.append(f"- **{label}**: {len(rows)} row(s)")
                    for row in rows[:8]:
                        if isinstance(row, dict):
                            lines.append(f"  - {json.dumps(row, default=str)[:200]}")
                continue
            interesting = label in (
                "all_imports",
                "suspicious_imports",
                "function_metrics",
                "top_complexity",
                "top_size",
                "memory_blocks",
                "segments",
                "entries",
                "ioc_strings",
                "all_strings",
                "callgraph_hot",
            )
            if not interesting and not rows:
                continue
            lines.append(f"- **{label}** (n={len(rows)})")
            show = rows[:max_rows] if interesting else rows[:5]
            for row in show:
                if not isinstance(row, dict):
                    continue
                if cols:
                    slim = {k: row.get(k) for k in cols[:8]}
                else:
                    slim = row
                lines.append(f"  - `{json.dumps(slim, default=str)[:220]}`")
        lines.append("")
    return "\n".join(lines) if lines else "(no SQL rows)"


def append_technical_evidence_appendix(narrative_md: str, technical_evidence: str) -> str:
    """Attach report-safe structured evidence so reports are not theory-only."""
    marker = "\n## Appendix: Structured Evidence\n"
    legacy_marker = "\n## Appendix: Full Structured Evidence Pack\n"
    body = (narrative_md or "").strip()
    for existing_marker in (marker.strip(), legacy_marker.strip()):
        if existing_marker in body:
            body = body.split(existing_marker)[0].rstrip()
    evidence = (technical_evidence or "").strip()
    if not evidence:
        return body + "\n"
    return f"{body}{marker}\n{evidence}\n"
PROV_INFERRED = "inferred"    # investigated, but no determination or no evidence
PROV_UNKNOWN = "unknown"      # not examined, or the node failed
PROVENANCE_TIERS = (PROV_OBSERVED, PROV_INFERRED, PROV_UNKNOWN)


def _dynamic_status_core(status: dict | None) -> dict:
    """Accept either the persisted record (`dynamic-analysis-status.json`) or
    its `status` member -- callers hold both shapes."""
    if isinstance(status, dict) and "winre" not in status \
            and isinstance(status.get("status"), dict):
        return status["status"]
    return status or {}


def dynamic_evidence_substantive(status: dict | None) -> bool:
    """Did a runtime path actually execute the sample and leave behavior to
    interpret?

    Today that is only the WinRE detonation (`winre.detonation_ran`). The
    Speakeasy oracle tool *running* is not sample behavior: its traces on the
    current runs are null-to-thin and the honest content for them is a
    deterministic rendering of the run status, not model interpretation. The
    RevAI Frida probe is static candidate analysis by its own definition and
    never executes the sample. When WinRE is integrated this flips to the LLM
    path automatically, because detonation is the condition.

    Operator decision 2026-10-27: report sections are evidence-conditioned
    like the pipeline stages -- a section whose evidence base does not exist
    is rendered deterministically, not authored from nothing.
    """
    return ((_dynamic_status_core(status).get("winre") or {})
            .get("detonation_ran") is True)


def deterministic_dynamic_section_md(status: dict | None, *,
                                     title: str = "5. Behavioral & Dynamic Analysis",
                                     heading_level: int = 2) -> str:
    """The no-execution Behavioral/Dynamic Analysis section, rendered here.

    An unconditional section template made the writer produce this section
    even when nothing observed the sample running (run `683066829c23`: WinRE
    absent, Frida static-only, no capture -- and both LLM attempts on the
    section stalled, publishing the whole technical report as a fallback).
    When `dynamic_evidence_substantive` is False, this block IS the section:
    it quotes the authoritative run status verbatim and cites it, so no model
    call is spent on prose whose only true sentence is 'not performed'.
    """
    hashes = "#" * max(1, int(heading_level))
    core = _dynamic_status_core(status)
    sentence = (str((status or {}).get("sentence") or "").strip()
                or str(core.get("sentence") or "").strip())
    cit = ("(source: dynamic_analysis_status, query_or_table: "
           "dynamic-analysis-status.json, row_or_rule: $.sentence)")
    lines = [
        f"{hashes} {title}",
        "",
        "No runtime-analysis mechanism observed this sample in this run, so "
        "this report contains no behavioral or network-activity evidence to "
        f"interpret. {cit}",
        "",
    ]
    if sentence:
        lines += [
            "The run-scoped dynamic-analysis status, read from this run's own "
            f"artifacts, records: {sentence} {cit}",
            "",
        ]
    lines += [
        "Capability and detection findings rest on static analysis and are "
        f"covered in their own sections. {cit}",
        "",
        "Behavioral and network observations are absent by evidence absence, "
        f"not by omission. {cit}",
        "",
    ]
    return "\n".join(lines)


#: The iocs.json indicator kinds the deterministic IoC section renders, in
#: report order. Shared with section_publisher's v3 renderer (RC-33).
IOC_KINDS: tuple[tuple[str, str], ...] = (
    ("hashes", "File hashes"),
    ("domains", "Domains"),
    ("urls", "URLs"),
    ("ips", "IP addresses"),
    ("files", "File names / paths"),
    ("registry_keys", "Registry keys"),
    ("mutexes", "Mutexes"),
    ("emails", "Email addresses"),
    ("wallets_btc", "Cryptocurrency addresses (BTC)"),
    ("wallets_eth", "Cryptocurrency addresses (ETH)"),
)


def _ioc_value(v) -> str:
    """Render one indicator value readably.

    Extraction keeps defanged forms and can carry trailing junk from a string
    table: a NUL-padded value such as a URL followed by padding bytes and
    unrelated text. NUL padding and control characters are stripped and the
    value is fenced, so the report shows what the tool saw rather than embedding
    invisible bytes in the markdown.
    """
    if isinstance(v, dict):
        parts = [f"{k}={_ioc_value(x)}" for k, x in v.items()]
        return ", ".join(parts)
    s = str(v)
    # Cut at the first NUL, then strip control characters.
    if "\x00" in s:
        s = s.split("\x00", 1)[0]
    s = "".join(ch for ch in s if ch.isprintable() or ch == " ")
    return s.strip().rstrip("\\").strip() or str(v)


#: RC-39: which artifact row-sources feed which technical section's row
#: manifest. Each entry: (artifact_rel_path, array_path_after_root, label).
#: The manifest is read from the ARTIFACTS directly -- never from the
#: elided prompt corpus -- so a section always sees its own evidence rows
#: even when RC-30 bounded the corpus away.
SECTION_ROW_SOURCES: dict[str, tuple[tuple[str, str, str], ...]] = {
    "3. File Layout & Structural Analysis": (
        ("deep_dive/01-tools-raw.json", "malcat.views.anomalies", "anomalies"),
        ("deep_dive/01-tools-raw.json", "yara.matches", "yara"),
        # RC-97/A1: the sample's own decompilations are citable evidence --
        # "decipher every piece of code" must be visible to the writer.
        ("deep_dive/01-tools-raw.json", "malcat.decompilation_rows", "sample decompilations"),
    ),
    "4. Static Code Analysis": (
        ("deep_dive/01-tools-raw.json", "malcat.views.strings", "strings"),
        ("deep_dive/01-tools-raw.json", "malcat.views.anomalies", "anomalies"),
        ("deep_dive/01-tools-raw.json", "malcat.decompilation_rows", "sample decompilations"),
        ("function_recovery.json", "function_results", "recovered functions"),
    ),
    "6. Network Indicators & C2": (
        ("iocs.json", "domains", "domains"),
        ("iocs.json", "urls", "urls"),
        ("iocs.json", "ips", "ips"),
        ("deep_dive/01-tools-raw.json", "malcat.views.imports", "imports"),
    ),
    "7. Capabilities Assessment": (
        ("quick_scan/00-tools-raw.json", "capa.top_rules", "capa"),
        ("deep_dive/01-tools-raw.json", "malcat.views.anomalies", "anomalies"),
    ),
    "5. Behavioral & Dynamic Analysis": (
        ("deep_dive/03-oracle.json", "entry_points", "emulation entry points"),
        ("deep_dive/03-oracle.json", "dyn_imports", "dynamic imports"),
    ),
    "9. Detection Engineering": (
        ("rule.yara.json", "strings", "rule strings"),
        ("deep_dive/01-tools-raw.json", "yara.matches", "yara"),
    ),
    "10. MITRE ATT&CK Mapping": (
        ("quick_scan/00-tools-raw.json", "capa.top_rules", "capa"),
    ),
}

#: RC-90b: artifact row sources from the unpacked payload.
#:
#: RC-90 feeds the payload through capa/yara/floss/malcat/pe_imports under
#: `payload_feedback.tools.<engine>` and decompiles its functions under
#: `payload_decompilation`. Those rows are citable here exactly the way the
#: V5.16.5 `upx_second_pass` rows are: the writer can cite the payload's own
#: evidence instead of restating the wrapper's. Fires whenever `payload_feedback`
#: is present in the case's tools-raw, so a run whose classic `upx -d` refused
#: (and which therefore has no `upx_second_pass`) still gets its payload rows.
PAYLOAD_SECTION_ROW_SOURCES: dict[str, tuple[tuple[str, str, str], ...]] = {
    "3. File Layout & Structural Analysis": (
        ("deep_dive/01-tools-raw.json", "payload_feedback.tools.malcat.views.anomalies", "payload anomalies"),
        ("deep_dive/01-tools-raw.json", "payload_feedback.tools.yara.matches", "payload yara"),
    ),
    "4. Static Code Analysis": (
        ("deep_dive/01-tools-raw.json", "payload_feedback.tools.malcat.views.strings", "payload strings"),
        ("deep_dive/01-tools-raw.json", "payload_feedback.tools.floss.strings", "payload floss"),
        ("deep_dive/01-tools-raw.json", "payload_decompilation.decompilations", "payload decompilation"),
        ("deep_dive/01-tools-raw.json", "payload_feedback.tools.malcat.functions", "payload functions"),
    ),
    "6. Network Indicators & C2": (
        ("deep_dive/01-tools-raw.json", "payload_feedback.tools.malcat.views.imports", "payload imports"),
    ),
    "7. Capabilities Assessment": (
        ("deep_dive/01-tools-raw.json", "payload_feedback.tools.capa.top_rules", "payload capa"),
        ("deep_dive/01-tools-raw.json", "payload_feedback.tools.malcat.views.anomalies", "payload anomalies"),
    ),
    "9. Detection Engineering": (
        ("deep_dive/01-tools-raw.json", "payload_feedback.tools.yara.matches", "payload yara"),
    ),
    "10. MITRE ATT&CK Mapping": (
        ("deep_dive/01-tools-raw.json", "payload_feedback.tools.capa.top_rules", "payload capa"),
    ),
}

#: RC-62: artifact row sources from the unpacked payload (UPX second pass).
#: When a sample is packed, the second pass runs tools on the unpacked binary
#: and stores results under `upx_second_pass.tools.<engine>`. Including these
#: in the section row manifest lets the writer cite unpacked rows verbatim.
UPX_SECTION_ROW_SOURCES: dict[str, tuple[tuple[str, str, str], ...]] = {
    "3. File Layout & Structural Analysis": (
        ("deep_dive/01-tools-raw.json", "upx_second_pass.tools.malcat.views.anomalies", "unpacked anomalies"),
        ("deep_dive/01-tools-raw.json", "upx_second_pass.tools.yara.matches", "unpacked yara"),
    ),
    "4. Static Code Analysis": (
        ("deep_dive/01-tools-raw.json", "upx_second_pass.tools.malcat.views.strings", "unpacked strings"),
        ("deep_dive/01-tools-raw.json", "upx_second_pass.tools.floss.strings", "unpacked floss"),
        ("deep_dive/01-tools-raw.json", "upx_second_pass.tools.malcat.views.anomalies", "unpacked anomalies"),
    ),
    "6. Network Indicators & C2": (
        ("deep_dive/01-tools-raw.json", "upx_second_pass.tools.malcat.views.imports", "unpacked imports"),
    ),
    "7. Capabilities Assessment": (
        ("deep_dive/01-tools-raw.json", "upx_second_pass.tools.capa.top_rules", "unpacked capa"),
        ("deep_dive/01-tools-raw.json", "upx_second_pass.tools.malcat.views.anomalies", "unpacked anomalies"),
    ),
    "9. Detection Engineering": (
        ("deep_dive/01-tools-raw.json", "upx_second_pass.tools.yara.matches", "unpacked yara"),
    ),
    "10. MITRE ATT&CK Mapping": (
        ("deep_dive/01-tools-raw.json", "upx_second_pass.tools.capa.top_rules", "unpacked capa"),
    ),
}

#: Dynamic detonation / execution row sources from WinRE & runtime trace.
#: When dynamic analysis executes, results are stored in `deep_dive/02-dynamic-pack.json`.
#: Including these in the section row manifest allows the writer to cite verified
#: runtime facts (Frida events, hooked API calls, process tree, network endpoints) verbatim.
DYNAMIC_SECTION_ROW_SOURCES: dict[str, tuple[tuple[str, str, str], ...]] = {
    "5. Behavioral & Dynamic Analysis": (
        ("deep_dive/02-dynamic-pack.json", "frida_summary.top_apis", "runtime top APIs"),
        ("deep_dive/02-dynamic-pack.json", "frida_summary.hook_coverage.apis_fired", "runtime APIs fired"),
        ("deep_dive/02-dynamic-pack.json", "frida_summary.hook_coverage.not_fired", "runtime APIs not fired"),
        ("deep_dive/02-dynamic-pack.json", "frida_summary.process_events", "runtime process events"),
        ("deep_dive/02-dynamic-pack.json", "procmon_sample_events", "sample process events"),
        ("deep_dive/02-dynamic-pack.json", "procmon_summary.behavior_timeline_events", "runtime procmon timeline"),
        ("deep_dive/02-dynamic-pack.json", "procmon_summary.process_spawns", "runtime process spawns"),
        ("deep_dive/02-dynamic-pack.json", "procmon_summary.persistence", "runtime procmon persistence"),
        ("deep_dive/02-dynamic-pack.json", "procmon_summary.dropped_files_appdata", "runtime dropped files"),
        ("deep_dive/02-dynamic-pack.json", "dynamic_stage.findings.correlation.counts", "runtime correlation counts"),
    ),
    "6. Network Indicators & C2": (
        ("deep_dive/02-dynamic-pack.json", "frida_summary.network_endpoints", "runtime network endpoints"),
        ("deep_dive/02-dynamic-pack.json", "frida_summary.sockaddrs", "runtime socket addresses"),
        ("deep_dive/02-dynamic-pack.json", "network.pcaps", "captured PCAP files"),
    ),
    "7. Capabilities Assessment": (
        ("deep_dive/02-dynamic-pack.json", "frida_summary.hook_coverage.apis_fired", "runtime APIs fired"),
        ("deep_dive/02-dynamic-pack.json", "procmon_summary.persistence", "runtime persistence"),
        ("deep_dive/02-dynamic-pack.json", "procmon_summary.process_spawns", "runtime process spawns"),
    ),
    "10. MITRE ATT&CK Mapping": (
        ("deep_dive/02-dynamic-pack.json", "frida_summary.hook_coverage.apis_fired", "runtime APIs fired"),
        ("deep_dive/02-dynamic-pack.json", "procmon_summary.persistence", "runtime persistence"),
        ("deep_dive/02-dynamic-pack.json", "procmon_summary.process_spawns", "runtime process spawns"),
    ),
}

SECTION_NAME_ALIASES: dict[str, str] = {
    "4. Static Analysis": "4. Static Code Analysis",
    "6. Network Analysis & C2": "6. Network Indicators & C2",
    "7. Capability Assessment": "7. Capabilities Assessment",
    "10. Detection Rules": "9. Detection Engineering",
    "11. MITRE ATT&CK Mapping": "10. MITRE ATT&CK Mapping",
    "3. Background & Family Lineage": "9. Detection Engineering",
    "5. Behavioral Analysis": "5. Behavioral & Dynamic Analysis",
}

_SECTION_MANIFEST_ROW_CAP = 40


def _read_artifact_rows(case_root: Path, rel: str, array_path: str) -> list:
    """Read one artifact and return the array at ``array_path`` ([] if absent).

    RC-91: a missing file, an UNPARSEABLE file and a missing array segment
    used to be the same `[]`. The first and third are legitimate "nothing
    here"; the second is a corrupt artifact and must say so, or a truncated
    write looks exactly like absent evidence.
    """
    path = case_root / rel
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(errors="replace")) or {}
    except Exception as e:                         # noqa: BLE001
        print(
            f"[_read_artifact_rows] ERROR: {rel} under {case_root} is not "
            f"valid JSON ({type(e).__name__}: {e}). Its rows are being "
            f"treated as absent, which may be wrong.",
            file=sys.stderr, flush=True)
        return []
    node = data
    for segment in array_path.split("."):
        if not isinstance(node, dict) or segment not in node:
            return []
        node = node[segment]
    if isinstance(node, dict):
        return [node]
    return node if isinstance(node, list) else []


def _summarize_row(value, limit: int = 200) -> str:
    """A compact one-line summary of an artifact row for the manifest.

    Preserves complete field boundaries when truncating and avoids cutting
    inside Windows registry paths / CLSIDs when an expanded limit is passed
    for published fallback manifests. Also surfaces Frida invocation return
    fields (`bytes_written`, `effect`) ahead of verbose call-index metadata so
    writers can cite exact byte counts without guessing.
    """
    if isinstance(value, dict):
        if "api" in value and isinstance(value.get("return"), dict):
            compact = []
            for k in ("index", "api", "invocation_id", "pid"):
                if value.get(k) is not None:
                    compact.append(f"{k}={_ioc_value(value[k])}")
            dec = value.get("decoded")
            if isinstance(dec, dict) and dec.get("path"):
                compact.append(f"path={_ioc_value(dec['path'])}")
            ret = value["return"]
            for rk in ("bytes_written", "effect", "retval", "write_succeeded"):
                if ret.get(rk) is not None:
                    compact.append(f"{rk}={_ioc_value(ret[rk])}")
            parts = compact
        elif ("name" in value and ("attack" in value or "mbc" in value)
              and isinstance(value.get("attack", []), list)
              and isinstance(value.get("mbc", []), list)):
            compact = [f"name={_ioc_value(value.get('name', ''))}"]
            for tag_key in ("attack", "mbc"):
                raw_tags = value.get(tag_key) or []
                ids = [
                    str(t.get("id") or t.get("technique") or "").strip()
                    if isinstance(t, dict) else str(t).strip()
                    for t in raw_tags
                ]
                ids = [x for x in ids if x]
                compact.append(f"{tag_key}={'|'.join(ids) if ids else 'none'}")
            parts = compact
        else:
            parts = [f"{k}={_ioc_value(v)}" for k, v in value.items()
                     if _ioc_value(v)]
        if not parts:
            return ""
        selected: list[str] = []
        length = 0
        for part in parts:
            add_len = len(part) + (2 if selected else 0)
            if selected and length + add_len > limit:
                break
            selected.append(part)
            length += add_len
        text = ", ".join(selected)
        # Keep single-line manifest bullets from breaking mid-sentence on
        # upstream prose descriptions (e.g. malcat anomaly `desc`) before
        # their trailing citation. Preserves extensions, versions, IPs, floats.
        text = re.sub(r"([a-zA-Z0-9\)])[.!?]+\s+(?=[A-Z])", r"\1; ", text)
        return text if len(text) <= limit else text[:limit]
    if isinstance(value, (list, tuple)):
        text = ", ".join(_ioc_value(v) for v in value if _ioc_value(v))
    else:
        text = _ioc_value(value)
    text = re.sub(r"([a-zA-Z0-9\)])[.!?]+\s+(?=[A-Z])", r"\1; ", text)
    return text[:limit]


def _section_row_sources(sha: str, section: str,
                         mode: str | None = None) -> tuple[Path, list] | None:
    """Resolve a section's citable row sources against the case's artifacts.

    RC-91: `build_section_row_manifest` and `build_section_frontier` each used
    to do this resolution inline and then return an EMPTY result when the case
    directory -- or the artifacts inside it -- were not where they looked. An
    empty result from "no rows exist" and an empty result from "I read the
    wrong directory" were indistinguishable, and that is exactly how a live
    diagnostic went wrong on 2026-11-20: the payload rows were present and
    citable, a probe without `REVAI_RUN_MODE` resolved to the legacy flat
    directory, found nothing, and reported an empty manifest.

    Both failure modes now name themselves on stderr. Returns None when the
    section has no configured row sources at all (deterministic sections 5
    and 8) -- the one legitimately-empty case.
    """
    canonical_section = SECTION_NAME_ALIASES.get(section, section)
    base_sources = SECTION_ROW_SOURCES.get(canonical_section)
    if not base_sources:
        return None
    root = case_dir(sha, mode)
    if not root.is_dir():
        print(
            f"[_section_row_sources] ERROR: case directory does not exist: "
            f"{root}. {canonical_section!r} will have NO rows because nothing "
            f"was read -- not because the section has none. Check "
            f"REVAI_RUN_MODE (resolved to "
            f"{mode or 'unset -> inferred or flat'}) and the sha256.",
            file=sys.stderr, flush=True)
    sources = list(base_sources)
    if (root / "deep_dive/01-tools-raw.json").is_file():
        try:
            _raw_peek = json.loads((root / "deep_dive/01-tools-raw.json").read_text(errors="replace")) or {}
            if "upx_second_pass" in _raw_peek:
                sources.extend(UPX_SECTION_ROW_SOURCES.get(canonical_section, ()))
            # RC-90b: the payload rows are keyed on `payload_feedback`, which
            # exists whether the payload came from `upx -d` or the emulation
            # unpacker -- so a run with no `upx_second_pass` still gets them.
            if "payload_feedback" in _raw_peek:
                sources.extend(PAYLOAD_SECTION_ROW_SOURCES.get(canonical_section, ()))
            if canonical_section == "4. Static Code Analysis" and (
                (_raw_peek.get("payload_sql") or {}).get("ghidra") or {}
            ).get("functions"):
                sources.append(
                    ("deep_dive/01-tools-raw.json", "payload_sql.ghidra.functions", "payload ghidra functions")
                )
        except Exception:
            pass
    if (root / "deep_dive/02-dynamic-pack.json").is_file():
        try:
            _dyn_peek = json.loads((root / "deep_dive/02-dynamic-pack.json").read_text(errors="replace")) or {}
            if _dyn_peek.get("present") or _dyn_peek.get("frida_summary") or _dyn_peek.get("dynamic_stage"):
                sources.extend(DYNAMIC_SECTION_ROW_SOURCES.get(canonical_section, ()))
        except Exception:
            pass
    return root, sources


def _warn_absent_row_sources(root: Path, canonical_section: str,
                             sources: list) -> None:
    """Say so when a section's configured row sources are all absent (RC-91)."""
    missing = sorted({rel for rel, _p, _l in sources
                      if not (root / rel).is_file()})
    if missing:
        print(
            f"[_section_row_sources] WARNING: {canonical_section!r} has "
            f"configured row sources but none were found under {root}: "
            f"{', '.join(missing)}. An empty result here means the artifacts "
            f"are absent, not that the section has no rows.",
            file=sys.stderr, flush=True)


def build_section_frontier(sha: str, section: str,
                           section_markdown: str,
                           logs_dir: Path | None = None) -> str:
    """The investigation frontier for one section: cited vs un-cited manifest
    rows with explicit dispositions.

    RC-43 (2026-11-01, from the Verified IDA adoption): the writer cites
    some manifest rows and silently ignores others. The un-cited rows become
    `insufficient` claims because the writer asserts beyond what it cited.
    The frontier makes every manifest row explicitly accounted for: cited,
    not-material, or deferred.
    """
    mode = os.environ.get("REVAI_RUN_MODE", "").strip() or None
    _resolved = _section_row_sources(sha, section, mode)
    if _resolved is None:
        return ""
    root, sources = _resolved
    canonical_section = SECTION_NAME_ALIASES.get(section, section)
    cited = set()
    # Extract the cited locators from the section markdown
    import re as _re
    for m in _re.finditer(r"row_or_rule:\s*(\$[^)]+)", section_markdown or ""):
        cited.add(m.group(1).strip().rstrip(")."))
    rows_by_locator = {}
    for rel, array_path, label in sources:
        rows = _read_artifact_rows(root, rel, array_path)
        for i, value in enumerate(rows):
            locator = f"$.{array_path}[{i}]"
            summary = _summarize_row(value)
            if summary:
                rows_by_locator[locator] = (rel, array_path, i, summary, label)
    un_cited = {loc: info for loc, info in rows_by_locator.items()
                if loc not in cited}
    if not un_cited:
        _warn_absent_row_sources(root, canonical_section, sources)
        return ""
    lines = ["## Section frontier (deterministic)", "",
             "These manifest rows were NOT cited in the section prose.",
             "They are recorded as not-material for this section unless",
             "a finding below explains why they were omitted.", ""]
    for loc, (rel, array_path, i, summary, label) in sorted(un_cited.items())[:20]:
        lines.append(f"- [{loc}] {summary[:120]}")
    lines.append("")
    lines.append("**[Note]** Un-cited rows above are a coverage boundary, "
                 "not evidence of absence. The writer addressed the cited "
                 "rows; the un-cited rows remain available for follow-up "
                 "analysis.")
    lines.append("")
    return "\n".join(lines)


def build_section_row_manifest(sha: str, section: str,
                               logs_dir: Path | None = None,
                               instructions: bool = True) -> str:
    """The deterministic SECTION ROW MANIFEST for one technical section.

    RC-39 (2026-10-31): the two remaining failure classes are the writer
    citing row indices it cannot see (the corpus elision hides whole
    artifacts) and asserting beyond its evidence. This manifest is read
    from the ARTIFACTS directly, so the section's prompt always carries
    its own citable rows with their exact locators; the writer is told to
    cite only manifest rows, verbatim. Deterministic sections (5 and 8)
    have no manifest. Empty when the artifacts offer nothing.

    RC-94 (2026-11-20, re-run 15): `instructions=False` renders the
    PUBLISHED form — the writer-instruction head ("EVIDENCE BOUNDARY",
    "ANALYTICAL DISCIPLINE", "Copy rows verbatim") is prompt material, not
    report content; when a deterministic completion embeds the manifest in
    the published report those lines are counted as UNCITED CLAIMS (re-run
    15: master uncited_claims:72). The published head is one non-factual
    **[Note]** line the citation gate exempts (the RC-59 convention); the
    caller cites the row lines themselves.
    """
    mode = os.environ.get("REVAI_RUN_MODE", "").strip() or None
    _resolved = _section_row_sources(sha, section, mode)
    if _resolved is None:
        return ""
    root, sources = _resolved
    canonical_section = SECTION_NAME_ALIASES.get(section, section)
    blocks: list[str] = []
    total = 0
    for rel, array_path, label in sources:
        rows = _read_artifact_rows(root, rel, array_path)
        if not rows:
            continue
        shown = 0
        lines: list[str] = []
        row_limit = 500 if not instructions else 200
        for i, value in enumerate(rows):
            summary = _summarize_row(value, limit=row_limit)
            if not summary:
                continue
            if shown >= _SECTION_MANIFEST_ROW_CAP:
                lines.append(
                    f"- ... and {len(rows) - shown} more rows; the complete "
                    f"array remains in `{rel}` at `{array_path}`.")
                break
            lines.append(
                f"- [`{array_path}[{i}]`] {summary}")
            shown += 1
            total += 1
        if lines:
            src_hint = ""
            if array_path.startswith("payload_sql."):
                src_hint = (
                    f" (EVERY `$.payload_sql.*` citation — both array rows and "
                    f"scalars like `$.payload_sql.function_count` or "
                    f"`$.payload_sql.ghidra.function_count` — MUST use "
                    f"`source: deep_dive_agentic`, `query_or_table: {rel}`, "
                    f"`row_or_rule: $.{array_path}[i]`)"
                )
            blocks.append(f"**{label}** — `{rel}` at `{array_path}`{src_hint}:")
            blocks.extend(lines)
            blocks.append("")
    # RE-3: append deterministically verified decoder outputs to the closed row manifest
    # (zero resolver aliases added to _SOURCE_ALIASES / _SOURCE_ARTIFACTS).
    _vdec_path = root / "verified_decodings.json"
    if _vdec_path.is_file():
        try:
            _vdec_doc = json.loads(_vdec_path.read_text(encoding="utf-8", errors="replace"))
            from report_manifest import verified_decodings_manifest_entries
            _vdec_entries = verified_decodings_manifest_entries(_vdec_doc)
            if _vdec_entries:
                _vdec_lines = [
                    f"- [`{e['row_or_rule']}`] {e['value']} (alg={e.get('algorithm')}, va={e.get('source_va')})"
                    for e in _vdec_entries[:20]
                ]
                blocks.append("**Verified decodings (RE-3)** — `verified_decodings.json` at `$.decoded_outputs`:")
                blocks.extend(_vdec_lines)
                blocks.append("")
                total += len(_vdec_lines)
        except Exception:
            pass
    if not blocks:
        _warn_absent_row_sources(root, canonical_section, sources)
        return ""
    if not instructions:
        return ("**[Note]** Section row manifest — the rows below were read "
                "directly from this run's artifacts; the bracketed locator "
                "on each row is its exact citation target.\n\n"
                + "\n".join(blocks))
    head = ("## Section row manifest (deterministic)\n\n"
            "These rows were read directly from this run's artifacts and are "
            "the ONLY rows you may cite in this section, with the locators "
            "shown in brackets. Copy rows verbatim when tabulating; cite the "
            "locator exactly as shown; never alter a value, index or path. "
            "Rows not listed here may be discussed WITHOUT a citation, never "
            "with an invented one.\n\n"
            "EVIDENCE BOUNDARY: every factual statement in this section must "
            "be directly supported by a manifest row. Do not add capability "
            "assessments, behavioral inferences, threat evaluations, or "
            "comparisons to known malware families that go beyond what the "
            "manifest rows show. If the manifest does not contain a row for "
            "a capability or behavior, state that it was not detected in "
            "this run's evidence — do not infer it from the file type, "
            "packer, or file name.\n\n"
            "ANALYTICAL DISCIPLINE (adopted from Verified IDA):\n"
            "- Separate direct observations from contextual inference. "
            "Record uncertainty when the evidence does not establish a "
            "direction, algorithm, field role, or ownership rule.\n"
            "- Treat function names, YARA rules, capa techniques, and "
            "import entries as separate claims. Support each at the "
            "precision you apply — a rule name alone does not prove intent.\n"
            "- Persist supported conclusions at natural analytical "
            "boundaries instead of postponing all annotations until one "
            "final section.\n"
            "- When evidence changes your interpretation of an earlier "
            "section, propagate the revision through the dependent "
            "sections. Do not preserve a stale conclusion because it was "
            "written earlier.\n"
            "- Qualify every finding by what the evidence shows and what "
            "it does not. A partial match is not a full match.\n"
            "- Prioritize consequential behavior over metadata matches. "
            "Anonymous inventory and scanner suggestions are navigation "
            "aids, not automatic findings.\n\n")
    return head + "\n".join(blocks)


def _technical_heading_key(title: str) -> str:
    from report_quality import normalize_heading_text
    value = normalize_heading_text(title).strip()
    value = re.sub(r"[*_`~]", "", value)
    value = re.sub(r"^\d+\s*\.\s*", "", value)
    return re.sub(r"\s+", " ", value).casefold()


def _report_section_span(markdown: str, title: str) -> tuple[int, int] | None:
    """Locate one numbered report section by its Markdown heading boundary."""
    heading_re = re.compile(r"(?m)^\s{0,3}(#{1,6})\s+(.+?)\s*#*\s*$")
    target = _technical_heading_key(title)
    required_heading_keys = {
        _technical_heading_key(required_title)
        for required_title in (*REPORT_MASTER_SECTIONS, *TECHNICAL_REPORT_SECTIONS)
    }
    headings = list(heading_re.finditer(markdown or ""))
    for index, match in enumerate(headings):
        if _technical_heading_key(match.group(2)) != target:
            continue
        level = len(match.group(1))
        end = len(markdown)
        for following in headings[index + 1:]:
            following_key = _technical_heading_key(following.group(2))
            if (len(following.group(1)) <= level
                    or following_key in required_heading_keys):
                end = following.start()
                break
        return match.start(), end
    return None


def _technical_section_span(markdown: str, title: str) -> tuple[int, int] | None:
    """Compatibility name for the shared v2/v3 report section locator."""
    return _report_section_span(markdown, title)


def sections_containing_values(markdown: str, sections: list[str],
                                values: list[str]) -> list[str]:
    """The sections whose text contains any of the (defang-insensitive) values."""
    out = []
    for section in sections:
        span = _report_section_span(markdown, section)
        if span is None:
            continue
        text = (markdown[span[0]:span[1]].replace("[.]", ".")
                .replace("[:]", ":").replace("\\", ""))
        for value in values:
            plain = (value.replace("[.]", ".").replace("[:]", ":")
                     .replace("\\", ""))
            if plain and plain in text:
                out.append(section)
                break
    return out


def retry_unverified_ioc_sections(
    markdown: str,
    sections: list[str],
    unverified_values: list[str],
    retry_section,
) -> tuple[str, list[dict[str, Any]]]:
    """Regenerate only sections containing UNVERIFIED indicators (RC-36).

    Run 3b70ad56: both reports failed the quality gate on exactly one
    invented indicator each (a canonical Run-key path and a 4-char domain)
    written from training data into model-authored prose. The deterministic
    IoC sections cannot help there; the repair asks the writer to REMOVE the
    invented indicator (or cite it if it genuinely appears in the cited
    evidence). A replacement is kept only when it contains none of the
    unverified values and still passes the stub gate -- the pass can never
    make the report worse. The CHECKER is untouched (#35: never loosen it).
    """
    from report_quality import ensure_section_heading, stub_sections
    current = markdown or ""
    attempts: list[dict[str, Any]] = []
    for section in sections:
        span = _report_section_span(current, section)
        if span is None:
            attempts.append({"section": section, "accepted": False,
                             "reason": "original section heading not found"})
            continue
        original = current[span[0]:span[1]].strip()
        try:
            candidate_md = ensure_section_heading(
                str(retry_section(section, original) or ""), section
            )
        except Exception as exc:  # the first report remains intact on retry failure
            attempts.append({"section": section, "accepted": False,
                             "reason": f"retry raised {type(exc).__name__}: {exc}"})
            continue
        candidate_span = _report_section_span(candidate_md, section)
        if candidate_span is None:
            attempts.append({"section": section, "accepted": False,
                             "reason": "retry did not return the required section heading"})
            continue
        candidate = candidate_md[candidate_span[0]:candidate_span[1]].strip()
        if stub_sections(candidate, [section]):
            attempts.append({"section": section, "accepted": False,
                             "reason": "retry section still fails stub quality gate"})
            continue
        lowered = (candidate.lower().replace("[.]", ".").replace("[:]", ":")
                   .replace("\\", ""))
        if any(v.replace("[.]", ".").replace("[:]", ":").replace("\\", "")
               .lower() in lowered for v in unverified_values):
            attempts.append({"section": section, "accepted": False,
                             "reason": "retry section still contains the unverified indicator"})
            continue
        current = (current[:span[0]].rstrip() + "\n\n" + candidate + "\n\n"
                   + current[span[1]:].lstrip("\r\n"))
        attempts.append({"section": section, "accepted": True,
                         "reason": "retry section no longer contains the unverified indicator"})
    return current, attempts


def deterministic_ioc_section_md(sha: str, *,
                                 title: str = "8. Indicators of Compromise",
                                 heading_level: int = 2,
                                 logs_dir: Path | None = None) -> str:
    """Render the Indicators of Compromise section from iocs.json (RC-33).

    Never calls the LLM: the #42 class is the model writing indicator-shaped
    strings from training data (the doubled-backslash MachineGuid tell), so
    the IoC section is assembled deterministically from the extractor output,
    every rendered value cited to its exact iocs.json row. Absence is reported
    explicitly and attributed; nothing is inferred or supplied from general
    knowledge. Shared with section_publisher's v3 renderer.
    """
    hashes = "#" * max(1, int(heading_level))
    out = [f"{hashes} {title}", ""]
    iocs_path = case_dir(sha) / "iocs.json"
    data: dict = {}
    if iocs_path.is_file():
        try:
            data = json.loads(iocs_path.read_text(errors="replace")) or {}
        except Exception as exc:                  # noqa: BLE001
            out += [f"Indicator extraction could not be read: {exc}.", ""]
    if not data:
        out += ["No indicator set was produced for this sample, so no "
                "indicators are listed. Nothing is claimed here: an absent "
                "indicator set means the extractors produced nothing to report, "
                "not that the sample is clean.", ""]
        return "\n".join(out)

    sources = data.get("source") or []
    engines = sorted({str(s) for s in sources if s})

    total = 0
    lines: list[str] = []
    per_category_limit = 40
    for key, label in IOC_KINDS:
        vals = data.get(key) or []
        if isinstance(vals, dict):
            vals = [vals]
        shown = [(i, _ioc_value(v)) for i, v in enumerate(vals) if _ioc_value(v)]
        if not shown:
            continue
        total += len(shown)
        lines.append(f"**{label}**")
        for i, v in shown[:per_category_limit]:
            if isinstance(vals[i], dict):
                # A dict row (e.g. hashes[0] = {sha256, sha1, md5}) is one
                # bullet per key, each citing its own LEAF row: the row dict
                # itself does not resolve as a reviewable excerpt (RC-37,
                # run d680765e: the sha256/sha1/md5 line came back
                # unresolved-row twice).
                for k, kv in vals[i].items():
                    kv_text = _ioc_value(kv)
                    if not kv_text:
                        continue
                    lines.append(
                        f"- {k}: `{kv_text}` (source: iocs, query_or_table: "
                        f"iocs.json, row_or_rule: $.{key}[{i}].{k})")
                continue
            lines.append(
                f"- `{v}` (source: iocs, query_or_table: iocs.json, "
                f"row_or_rule: $.{key}[{i}])")
        omitted = len(shown) - min(len(shown), per_category_limit)
        if omitted:
            lines.append(
                f"- ... and {omitted} more; the complete set remains in "
                f"`iocs.json` (source: iocs, query_or_table: iocs.json, "
                f"row_or_rule: $.{key}).")
        lines.append("")

    out += ["**[Note]** Every indicator below was produced by the analysis "
            "engines named in the attribution line and rendered from "
            "`iocs.json`; non-printable padding is removed for readability "
            "and stored defanging is kept. Nothing in this section is "
            "inferred, reconstructed, or supplied from general knowledge of "
            "what malware of this kind usually does.", ""]
    if lines:
        out += lines
    else:
        out += ["**[Note]** The extractors ran and produced no indicators.", ""]

    absence = [f"- **[Note]** No {label.lower()} were extracted."
               for key, label in IOC_KINDS if not data.get(key)]
    if absence:
        # Absence statements are non-factual methodology (the gate's own
        # rule for [Note] blocks): citing `$.key` for a key that does not
        # EXIST in iocs.json reads as unresolved-row (RC-37, run d680765e:
        # four of them on the DOC sample).
        out += ["**[Note]** What was searched and came back empty:", ""]
        out += absence
        out += ["", "**[Note]** Absence above is a statement about what the "
            "tools recovered, not a claim that the behaviour is absent: a "
            "packed or obfuscated sample frequently hides these from static "
            "extraction, and dynamic analysis would be the next step.", ""]

    if engines:
        out += [f"**[Note]** Attribution: extracted deterministically from "
                + ", ".join(f"`{e}`" for e in engines)
                + f". The renderer emitted {total} indicator value(s); the "
                "complete set with provenance remains in `iocs.json`. Values "
                "are shown in the defanged form the extractor produced.", ""]
    out += [f"**[Note]** Review before sharing: {str(data.get('note') or '').strip()} "
            "Incident-response indicator sets routinely contain "
            "victim-specific data from ransom notes and similar artefacts.", ""]
    return "\n".join(out)

_EVIDENCE_CLAUSE_RE = re.compile(r"(?<=[.;,])\s+")


def _clip_evidence_text(value: object, limit: int = 200) -> str:
    """Clip a capability evidence item without splitting an indicator token.

    `str(e)[:200]` cut `HKLM\\...\\Services\\Lcss` into `HKLM\\...\\Se`, and the
    deterministic Behavioural Model table published that fragment as an invented
    indicator. Cut at a clause/word boundary instead.
    """
    text = " ".join(str(value or "").split())
    if len(text) <= limit:
        return text
    ellipsis = "..."
    budget = max(1, limit - len(ellipsis))
    window = text[:budget]
    cut = ""
    for m in reversed(list(_EVIDENCE_CLAUSE_RE.finditer(window))):
        if m.start() >= max(1, budget // 2):
            cut = window[:m.start()]
            break
    if not cut:
        cut = window.rsplit(" ", 1)[0] if " " in window else window
    cut = cut.rstrip(" ,;:")
    return (cut + ellipsis) if cut else window


def _capability_provenance(status: str, evidence_n: int, truncated: bool,
                           contradicts: bool) -> str:
    """How a capability determination was reached -- from the record, not prose.

    `observed` means the node cited evidence for a determination. `inferred`
    means it looked and either could not conclude, or concluded without citing
    anything -- including a truncated node and one whose status contradicts its
    own answer. `unknown` means it was never examined to a determination.

    Deliberately NOT derived from the answer text: reading "not observed" out of
    prose is the over-matching class that produced the #57 calibration defect.
    The tier comes from the node's own status and evidence count only.

    It also does NOT require the node's self-assessed status to be `understood`.
    Measured on stealers_redline_stealc (2026-10-10): a node that found the
    HKCU Run key with RegSetValueExA, the rundll32 sideload string at offset
    0x40E9A4 and two citing functions -- six evidence items -- labelled itself
    `partial` because it was hedging. Another found WinINet, the XOR-0x59
    payload and the full POST chain with three evidence items, also `partial`.
    Gating on the label scored real, evidence-backed extractions as `inferred`
    and under-reported capability extraction by three domains. The label is the
    model's mood; the cited evidence is the measurement.
    """
    if status in ("not-explored", "not-reconstructed"):
        return PROV_UNKNOWN
    if evidence_n > 0 and not truncated and not contradicts:
        return PROV_OBSERVED
    return PROV_INFERRED


def build_capability_coverage(sha: str, logs_dir: Path | None = None) -> dict:
    """Deterministic capability-coverage ledger for a run.

    Answers the question the deep dive exists to answer: **which capability
    domains were examined, what was determined for each, and what remains
    unknown.** Read from the domain graph's own record -- never authored by the
    model, never inferred from report prose.

    The gap this closes (measured 2026-10-09, tiny_msil_dotnet): the domain graph
    produced a complete 9-domain coverage record and only **4 of the 9**
    capability names appeared anywhere in the published report, because
    `05-deep-dive.json` -- the artifact the report reads -- carried no
    `domain_graph` key. The structural answer was computed and then discarded.

    Returns {} when no domain-graph run exists (e.g. the flat engine, or
    REVAI_DOMAIN_GRAPH off). Absence is reported as such; it is never padded
    into a fabricated coverage record.
    """
    try:
        import domain_graph as _dg
    except Exception:
        return {}

    base = (Path(logs_dir) if logs_dir else LOGS_DIR) / sha
    cands = [base]
    for mode in ("scripted", "agentic", "ui"):
        p = base / mode
        if p.is_dir():
            cands.append(p)

    domains: dict[str, dict] = {}
    for cand in cands:
        p = cand / "deep_dive" / "agentic_deep_dive.json"
        if not p.is_file():
            continue
        try:
            d = json.loads(p.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        dg = (d.get("findings") or {}).get("domain_graph") or {}
        if not dg.get("domains"):
            continue
        hist = {str(h.get("tool", "")): (h.get("result") or {})
                for h in (d.get("history") or [])}
        for key in _dg.DOMAIN_KEYS:
            r = hist.get(f"domain:{key}") or {}
            status = str((dg.get("domains") or {}).get(key) or "not-explored")
            domains[key] = {
                "status": status,
                "answer": str(r.get("answer") or "")[:400],
                "evidence": len(r.get("evidence") or []),
                # The cited evidence itself, not just its count. A depth region
                # given only the conclusion and a number cannot re-derive
                # anything -- measured on packed_rook_native, where the evasion
                # region reported "no sample was provided" while the pipeline
                # had plainly examined one.
                "evidence_items": [_clip_evidence_text(e, 200)
                                   for e in (r.get("evidence") or [])[:8]],
                "tool_calls_used": r.get("tool_calls_used"),
                "format": r.get("format"),
                "truncated": bool(r.get("truncated")),
                "contradicts_answer": bool(r.get("status_contradicts_answer")),
                # Whether the node was given the unpacked image (#58).
                "unpack_evidence": bool(r.get("unpack_evidence")),
                # PROVENANCE (#56 b): how the determination was reached. This is
                # the question the whole pipeline exists to answer -- is this
                # capability backed by evidence, reasoned, or simply unknown?
                "provenance": _capability_provenance(
                    status, len(r.get("evidence") or []),
                    bool(r.get("truncated")),
                    bool(r.get("status_contradicts_answer"))),
            }
        break

    if not domains:
        return {}

    total = len(_dg.DOMAIN_KEYS)
    understood = [k for k, v in domains.items() if v["status"] == "understood"]
    partial = [k for k, v in domains.items() if v["status"] == "partial"]
    unusable = [k for k, v in domains.items()
                if v["status"] in ("not-explored", "not-reconstructed")]
    prov: dict[str, list[str]] = {t: [] for t in PROVENANCE_TIERS}
    for k in _dg.DOMAIN_KEYS:
        if k in domains:
            prov[domains[k]["provenance"]].append(k)
    cov = _dg.domain_coverage(domains)
    # #58: a packed sample whose nodes were NOT given the unpacked image is the
    # defect itself. Surface it rather than leaving it inferable.
    _unpack_given = [k for k in _dg.DOMAIN_KEYS
                     if k in domains and domains[k].get("unpack_evidence")]
    _packed = bool(_unpack_given) or bool(
        (domains.get("surface") or {}).get("unpack_evidence"))
    return {
        "engine": "domain-graph",
        "domains": domains,
        "unpack_evidence_given": bool(_unpack_given),
        "unpack_evidence_domains": _unpack_given,
        "domains_total": total,
        "understood": understood,
        "partial": partial,
        "unusable": unusable,
        # The UNKNOWN set is the point: domains that yielded no determination.
        "unknown": unusable,
        # PROVENANCE (#56 b): observed / inferred / unknown, and the counts that
        # make extraction completeness a number rather than a prose claim.
        "provenance": prov,
        "provenance_counts": {t: len(v) for t, v in prov.items()},
        "complete": cov.get("complete"),
        "honest": cov.get("complete") and bool(understood),
        "step_budget": _dg.domain_step_budget(),
        "tool_calls_used": sum(int(domains[k]["tool_calls_used"] or 0)
                               for k in _dg.DOMAIN_KEYS if k in domains),
    }


def format_capability_coverage(cov: dict) -> str:
    """Render the capability-coverage ledger as markdown. Deterministic.

    One row per capability domain, with its status and what was determined.
    A domain that was never examined or whose node failed is named as UNKNOWN
    rather than omitted -- an unexamined capability must be visible, not absent.
    """
    if not cov or not cov.get("domains"):
        return ""
    try:
        import domain_graph as _dg
    except Exception:
        return ""

    lines = ["## Capability Coverage", "",
             "What the deep dive examined, per capability domain, and what it "
             "determined. Generated from the analysis record, not authored. A "
             "domain marked **unknown** was not examined to a determination -- "
             "that is a gap in this run, not a finding about the sample.", ""]
    lines.append("| Capability domain | Status | Provenance | Determination | Evidence |")
    lines.append("|---|---|---|---|---|")
    for d in _dg.DOMAINS:
        e = cov["domains"].get(d["key"])
        if not e:
            lines.append(f"| {d['title']} | **unknown** | unknown | not examined | 0 |")
            continue
        st = e["status"]
        prov = e.get("provenance") or PROV_UNKNOWN
        mark = "**unknown**" if st in ("not-explored", "not-reconstructed") else st
        if prov == PROV_UNKNOWN:
            prov_md = "**unknown**"
        elif prov == PROV_INFERRED:
            prov_md = "inferred"
        else:
            prov_md = "observed"
        det = " ".join(str(e.get("answer") or "").split())
        if len(det) > 150:
            det = det[:147] + "..."
        if not det:
            det = "not examined to a determination"
        flags = []
        if e.get("truncated"):
            flags.append("truncated")
        if e.get("contradicts_answer"):
            flags.append("status contradicts its own answer")
        if flags:
            det += f" ({', '.join(flags)})"
        lines.append(f"| {d['title']} | {mark} | {prov_md} | {det} | {e.get('evidence') or 0} |")

    u, p, k = cov.get("understood") or [], cov.get("partial") or [], \
        cov.get("unknown") or []
    pc = cov.get("provenance_counts") or {}
    obs = (cov.get("provenance") or {}).get(PROV_OBSERVED) or []
    inf = (cov.get("provenance") or {}).get(PROV_INFERRED) or []
    unk = (cov.get("provenance") or {}).get(PROV_UNKNOWN) or []
    lines += ["",
              f"**Coverage: {len(u)} understood, {len(p)} partial, "
              f"{len(k)} unknown, of {cov.get('domains_total')} capability "
              f"domains**"
              + (f" -- unknown: {', '.join(k)}" if k else "")
              + f". Tool calls spent: {cov.get('tool_calls_used')} across the "
              f"domain nodes.", "",
              f"**Extraction provenance: {pc.get(PROV_OBSERVED, 0)} observed, "
              f"{pc.get(PROV_INFERRED, 0)} inferred, "
              f"{pc.get(PROV_UNKNOWN, 0)} unknown.** A capability is *observed* "
              f"only when its determination is backed by cited tool evidence; "
              f"*inferred* means the node investigated and either could not "
              f"conclude or concluded without citing anything (including a "
              f"truncated node); *unknown* means it was never examined to a "
              f"determination.",
              ""]
    if unk:
        lines += [f"**Capabilities this run cannot speak to ({len(unk)}):** "
                  f"{', '.join(unk)}. These are gaps in the analysis, not "
                  f"findings about the sample -- an unexamined capability is "
                  f"unknown, never absent.", ""]
    return "\n".join(lines)


def attach_capability_coverage(technical_md: str, sha: str, *,
                               logs_dir: Path | None = None) -> str:
    """Append the capability-coverage ledger to a technical report.

    This is the fix for the measured gap: the deep dive examined nine capability
    domains and the report named four of them. The ledger is generated from the
    analysis record, so it cannot drift from what was actually examined, and it
    names the UNKNOWN domains instead of letting them be silently absent.

    No-ops when there is no domain-graph run (flat engine, or
    REVAI_DOMAIN_GRAPH off) -- an absent ledger is reported as absent rather
    than padded into a fabricated coverage record. Opt out with
    REVAI_DISABLE_CAPABILITY_COVERAGE=1.
    """
    if os.environ.get("REVAI_DISABLE_CAPABILITY_COVERAGE", "").strip().lower() \
            in ("1", "true", "yes", "on"):
        return technical_md
    try:
        cov = build_capability_coverage(sha, logs_dir=logs_dir)
        block = format_capability_coverage(cov)
        if not block:
            return technical_md
        return (technical_md or "").rstrip() + "\n\n" + block
    except Exception:
        return technical_md


def attach_dynamic_analysis_section(technical_md: str, sha: str, *,
                                    logs_dir: Path | None = None,
                                    winre_root: Path | None = None,
                                    expected_run_id: str | None = None,
                                    pack: dict | None = None) -> str:
    """Append the dynamic-analysis section to a technical report.

    Presence-gated on a WinRE pack (unchanged without one); opt out with
    ``REVAI_DISABLE_DYNAMIC_SECTION=1``. Never alters verdicts.
    """
    if os.environ.get(_DYNAMIC_SECTION_ENV, "").strip().lower() in (
            "1", "true", "yes", "on"):
        return technical_md
    try:
        if pack is None:
            pack = load_dynamic_pack(
                sha, logs_dir=logs_dir, winre_root=winre_root,
                expected_run_id=expected_run_id)
        # The generated report gets a concise integrity summary. Full indexed
        # rows are supplied to the report-writing calls and retained in the
        # evidence bundle, not pasted wholesale into reader-facing prose.
        block = format_dynamic_analysis_section(
            pack, include_trace_records=False)
        if not block:
            return technical_md
        return (technical_md or "").rstrip() + "\n\n" + block
    except Exception:
        return technical_md


def format_what_we_dont_know(scan_text: str, pack: dict | None,
                             limit: int = 12) -> str:
    """Deterministic "What We Don't Know" section.

    Two ingredients only: structural gaps we can read from the run (no dynamic
    pack; window-bounded coverage; an unpacked image that is not statically
    analyzable) and the report's own explicit negations. Nothing is inferred.
    """
    items: list[str] = []

    if not (pack and pack.get("present")):
        items.append("Dynamic behaviour: not performed in this run "
                     "(no detonation pack present).")
    else:
        window = pack.get("window") or {}
        if window.get("effective_s") is not None:
            reason = window.get("stop_reason")
            items.append(
                f"Dynamic coverage is window-bounded (effective {window.get('effective_s')}s"
                + (f", stop_reason={reason}" if reason else "")
                + "): activity outside the window is not represented.")
        art = pack.get("unpack_artifact") or {}
        if art:
            analysis = _unpack_analysis_for_pack(art, pack) if art.get("path") else {}
            if analysis and not analysis.get("parses"):
                items.append("The debugger-unpacked image could not be statically "
                             "re-analyzed (raw memory region; imports unavailable).")

    if scan_text:
        seen: set[str] = set()
        for line in scan_text.splitlines():
            text = line.strip(" -*\t#")
            low = text.lower()
            if len(text) < 8 or not any(p in low for p in _NEGATION_PHRASES):
                continue
            key = low[:80]
            if key in seen:
                continue
            seen.add(key)
            if text in items:
                continue
            items.append(text[:220])
            if len(items) >= limit:
                break

    if not items:
        return ""
    out = ["## What We Don't Know", "",
           "Gaps recorded deterministically from this run's evidence and the report's "
           "own explicit negations. Nothing here is inferred.", ""]
    out += [f"- {item}" for item in items]
    out.append("")
    return "\n".join(out)


def attach_what_we_dont_know(technical_md: str, sha: str, *,
                             scan_text: str | None = None,
                             pack: dict | None = None,
                             logs_dir: Path | None = None,
                             winre_root: Path | None = None) -> str:
    """Append the "What We Don't Know" section to a technical report.

    ``scan_text`` should be the report *before* our other deterministic sections
    are appended, so the negation scan cannot quote our own caveat wording.
    Opt out with ``REVAI_DISABLE_GAP_SECTION=1``.
    """
    if os.environ.get(_GAP_SECTION_ENV, "").strip().lower() in (
            "1", "true", "yes", "on"):
        return technical_md
    try:
        if pack is None:
            pack = load_dynamic_pack(sha, logs_dir=logs_dir, winre_root=winre_root)
        block = format_what_we_dont_know(scan_text or technical_md, pack)
        if not block:
            return technical_md
        return (technical_md or "").rstrip() + "\n\n" + block
    except Exception:
        return technical_md


def append_analyst_next_appendix(narrative_md: str, pack: dict | None) -> str:
    """Append ANALYST-NEXT.md (research helper — not core publish)."""
    marker = "\n## Appendix: Analyst next actions\n"
    body = (narrative_md or "").rstrip()
    if marker.strip() in body:
        body = body.split(marker.strip())[0].rstrip()
    if not pack or not pack.get("present"):
        return body + "\n"
    md = (pack.get("analyst_next_md") or "").strip()
    if not md:
        an = pack.get("analyst_next") or {}
        items = an.get("items") or []
        if not items:
            return body + "\n"
        lines = [
            marker,
            "",
            "_Generated from `analyst_next.json` (ANALYST-NEXT.md missing)._",
            "",
            "> Agents must not mark analyst_only items complete unless an analyst ran them.",
            "",
        ]
        for it in items:
            who = "ANALYST" if it.get("analyst_only") else "script-or-analyst"
            lines.append(f"### P{it.get('priority')} — {it.get('title')} `[{who}]`")
            lines.append("")
            lines.append(f"**Why:** {it.get('why')}")
            lines.append("")
        return body + "\n".join(lines) + "\n"
    return f"{body}{marker}\n{md}\n"


def format_malcat_evidence(
    malcat_result: dict | None,
    *,
    max_strings: int = 80,
    max_anomalies: int = 40,
    max_yara: int = 30,
    max_imports: int = 80,
    max_constants: int = 40,
    max_sections: int = 24,
    max_decomp: int = 6,
    max_carved: int = 20,
    max_virtual: int = 20,
    max_structs: int = 30,
) -> str:
    """Render a Malcat-style structured triage report from malcat_analyze output.

    Mirrors Malcat's Summary view: file layout, basic info, YARA, anomalies,
    strings, constants, imports, decompilations, and embedded files. The
    result is markdown tables and snippets, not a raw JSON dump.
    """
    if not malcat_result:
        return "(no Malcat analysis available)"
    if isinstance(malcat_result, dict) and malcat_result.get("error"):
        return f"(Malcat analysis error: {malcat_result.get('error')})"

    mc = malcat_result
    views = mc.get("views") or {}
    lines: list[str] = []
    out = lines.append

    # --- Basic file information ---
    out("### Malcat File Summary")
    fs = mc.get("file_summary") or {}
    if not fs:
        out("(no file summary)")
    else:
        info = []
        # Support both legacy and current Malcat field names
        aliases = [
            ("md5", "md5"), ("sha1", "sha1"), ("sha256", "sha256"),
            ("size", "file_size"), ("file_size", "file_size"),
            ("type", "type"), ("format", "format"), ("architecture", "architecture"),
            ("compiler", "compiler"), ("linker", "linker"),
            ("entrypoint", "entrypoint"), ("entrypoint_ea", "entrypoint_ea"),
            ("subsystem", "subsystem"), ("is_dll", "is_dll"), ("is_driver", "is_driver"),
            ("is_packed", "is_packed"), ("entropy", "entropy"), ("overlay_size", "overlay_size"),
            ("file_name", "file_name"),
        ]
        seen = set()
        for label, key in aliases:
            if key in seen:
                continue
            v = fs.get(key)
            if v not in (None, "", 0, False):
                if isinstance(v, (bytes, bytearray)):
                    v = v.decode("ascii", errors="ignore").rstrip("\x00")
                info.append(f"{label}: {v}")
                seen.add(key)
        if info:
            out("```")
            for item in info:
                out(item)
            out("```")
        out("")

    # --- File layout / sections ---
    layout = fs.get("layout") or views.get("sections") or []
    if layout:
        out("### File Layout (sections/regions)")
        out("| Name | EA | Physical | Virtual | Rights |")
        out("|---|---|---|---|---|")
        for r in layout[:max_sections]:
            if not isinstance(r, dict):
                continue
            name = r.get("name", r.get("struct_name", "?"))
            ea = r.get("effective_address", r.get("ea", r.get("start", "-")))
            out(
                f"| {name} | {ea} | {_layout_phys_size(r)} | {_layout_virt_size(r)} | "
                f"{_rights_cell(r)} |"
            )
        # NOTE (2026-08-14): the layout rows' raw `entropy` field is Malcat's
        # internal per-region metric, NOT Shannon bits/byte (loveyou.js quoted
        # 124 vs real 5.74). It is deliberately NOT rendered — the correct
        # whole-file Shannon entropy lives in the File Summary block, and
        # per-section Shannon entropy comes from packer_intake (LIEF).
        out("")

    # --- YARA (Malcat) ---
    yara = views.get("yara_hits") or mc.get("yara_hits") or []
    if yara:
        out(f"### Malcat YARA / Signatures ({len(yara)})")
        out("| Rule | Category | Type | Reliability | Description |")
        out("|---|---|---|---|---|")
        for y in yara[:max_yara]:
            if not isinstance(y, dict):
                continue
            rule = y.get("id") or y.get("rule") or y.get("name") or "?"
            cat = y.get("category") or y.get("tags") or "-"
            typ = y.get("type") or y.get("danger") or y.get("level") or "-"
            rel = y.get("reliability", "-")
            desc = (y.get("description") or "")[:80]
            out(f"| {rule} | {cat} | {typ} | {rel} | {desc} |")
        out("")

    # --- Anomalies (top-level or views) ---
    anoms = mc.get("anomalies") or views.get("anomalies") or []
    if anoms:
        out(f"### Anomalies ({len(anoms)})")
        out("| Name | Level | Category | Hits | Description |")
        out("|---|---|---|---|---|")
        # Sort high level first when possible
        def _lvl(a):
            try:
                return -int(a.get("level") or 0)
            except Exception:
                return 0
        for a in sorted([x for x in anoms if isinstance(x, dict)], key=_lvl)[:max_anomalies]:
            name = a.get("name", "?")
            level = a.get("level", "?")
            cat = a.get("category", "?")
            hits = a.get("num_hits", a.get("hits", 1))
            desc = (a.get("desc") or a.get("description") or "")[:100]
            out(f"| {name} | {level} | {cat} | {hits} | {desc} |")
        out("")

    # --- High-signal anomaly locations ---
    locs = views.get("anomaly_locations") or {}
    if locs:
        out("### Anomaly Locations (high-signal)")
        for name, samples in list(locs.items())[:12]:
            out(f"- **{name}**")
            for s in (samples or [])[:5]:
                if isinstance(s, dict):
                    ea = s.get("ea", "?")
                    ctx = (s.get("context") or "")[:160]
                    out(f"  - `{ea}`: {ctx}")
                else:
                    out(f"  - `{s}`")
        out("")

    # --- High-signal strings first ---
    strs = views.get("strings") or []
    high = []
    for s in strs:
        if not isinstance(s, dict):
            continue
        summary = (s.get("summary") or s.get("string") or s.get("value") or "")
        if summary and _HIGH_SIGNAL_STRING_RE.search(summary):
            high.append(s)
    if high:
        out(f"### High-Signal Strings ({len(high)} matched keywords; engine=malcat)")
        out("| EA | String |")
        out("|---|---|")
        for s in high[:60]:
            addr = s.get("address", s.get("ea", "?"))
            summary = (s.get("summary") or s.get("string") or "")[:160]
            out(f"| {addr} | `{summary}` |")
        out("")

    if strs:
        out(f"### Top Strings ({len(strs)} extracted; showing {min(max_strings, len(strs))})")
        # RC-94 (re-run 15): the technical completion publishes this table,
        # and the citation gate counts an uncited row as a claim (two
        # `| EA | String |` rows went out uncited). Each row cites its own
        # exact artifact locator -- the same spelling the audit resolver
        # accepts.
        out("| EA | String | Citation |")
        out("|---|---|---|")
        for i, s in enumerate(strs[:max_strings]):
            if not isinstance(s, dict):
                continue
            addr = s.get("address", s.get("ea", "?"))
            summary = (s.get("summary") or s.get("string") or "")[:160]
            out(f"| {addr} | `{summary}` | (source: malcat, "
                f"query_or_table: deep_dive/01-tools-raw.json, "
                f"row_or_rule: $.malcat.views.strings[{i}]) |")
        out("")

    # --- Constants ---
    consts = mc.get("constants") or views.get("constants") or []
    if consts:
        out(f"### Constants / Known Patterns ({len(consts)})")
        out("| Category | Value |")
        out("|---|---|")
        for c in consts[:max_constants]:
            if not isinstance(c, dict):
                continue
            cat = c.get("category", c.get("type", "?"))
            val = c.get("id", c.get("value", c.get("name", "?")))
            out(f"| {cat} | `{val}` |")
        out("")

    # --- Imports ---
    imps = views.get("imports") or mc.get("imports") or []
    if imps:
        out(f"### Imports ({len(imps)})")
        out("| EA | Name | Type | Refs |")
        out("|---|---|---|---|")
        for imp in imps[:max_imports]:
            if not isinstance(imp, dict):
                continue
            name = imp.get("name", "?")
            typ = imp.get("type", "?")
            addr = imp.get("address", imp.get("ea", "?"))
            refs = imp.get("num_refs", "-")
            out(f"| {addr} | {name} | {typ} | {refs} |")
        out("")

    # --- Functions ---
    funcs = views.get("functions") or mc.get("functions") or []
    if isinstance(funcs, list) and funcs:
        out(f"### Functions ({len(funcs)})")
        out("| EA | Name |")
        out("|---|---|")
        for f in funcs[:40]:
            if isinstance(f, dict):
                out(f"| {f.get('ea', f.get('address', '?'))} | {f.get('name', '?')} |")
        out("")

    # --- Decompilations ---
    decs = mc.get("decompilations") or {}
    if decs:
        out(f"### Decompilations (top {max_decomp})")
        for addr, info in list(decs.items())[:max_decomp]:
            if not isinstance(info, dict):
                continue
            nm = info.get("name", "?")
            out(f"#### {addr} — {nm}")
            out("```c")
            out((info.get("decompilation") or "")[:4000])
            out("```")
        out("")

    # --- Carved / virtual files / structures ---
    carved = mc.get("carved_files") or views.get("carved") or []
    if carved:
        out(f"### Carved Files ({len(carved)})")
        out("| Name | Type | Size |")
        out("|---|---|---|")
        for f in carved[:max_carved]:
            if not isinstance(f, dict):
                continue
            out(f"| {f.get('name', f.get('path', '?'))} | {f.get('type', f.get('kind', '?'))} | {f.get('size', f.get('unpacked_size', '?'))} |")
        out("")

    vfiles = mc.get("virtual_files") or views.get("virtual_files") or []
    if vfiles:
        out(f"### Virtual Files ({len(vfiles)})")
        out("| Path / Name | Unpacked Size | Type |")
        out("|---|---|---|")
        for f in vfiles[:max_virtual]:
            if not isinstance(f, dict):
                continue
            out(
                f"| {f.get('path', f.get('name', '?'))} | "
                f"{f.get('unpacked_size', f.get('size', '?'))} | "
                f"{f.get('type', f.get('kind', '-'))} |"
            )
        out("")

    structs = mc.get("structures") or views.get("structures") or []
    if structs:
        out(f"### Structures ({len(structs)})")
        out("| Name | EA |")
        out("|---|---|")
        for s in structs[:max_structs]:
            if isinstance(s, dict):
                out(f"| {s.get('name', s.get('struct_name', '?'))} | {s.get('ea', '-')} |")
        out("")

    # --- Errors ---
    errs = mc.get("errors") or []
    if errs:
        out("### Malcat Errors")
        for e in errs[:5]:
            out(f"- {e}")

    return "\n".join(lines)


def assemble_decompile_coverage(tools_results: dict) -> dict:
    """RC-97/A3: the measurable answer to "did we decipher the code".

    Merges the sample-wide and payload decompile-coverage records the deep
    dive wrote (RC-97/A1) into one dict the report and the verdict report:
    every enumerated function is accounted for as decompiled, failed, or
    skipped with its reason. Reads only what the tools already recorded --
    no new stage, no new artifact.
    """
    mal = tools_results.get("malcat") or {}
    sample_cov = mal.get("decompile_coverage") or {}
    payload = tools_results.get("payload_decompilation") or {}
    payload_cov = payload.get("decompile_coverage") or {}
    out: dict = {}
    for name, cov in (("sample", sample_cov), ("payload", payload_cov)):
        if not cov:
            continue
        out[name] = {
            "enumerated": cov.get("enumerated"),
            "decompiled": cov.get("decompiled"),
            "failed": cov.get("failed"),
            "skipped_budget": cov.get("skipped_budget"),
            "skipped_cap": cov.get("skipped_cap"),
            "artifact": ("deep_dive/01-tools-raw.json" if name == "sample"
                         else "deep_dive/01-tools-raw.json"),
            "locator": ("$.malcat.decompile_coverage" if name == "sample"
                        else "$.payload_decompilation.decompile_coverage"),
        }
    return out


def build_technical_evidence_block(
    session: dict,
    verdict: dict | None,
    deep: dict | None,
    yara_meta: dict | None,
    tools_results: dict,
    audit: list,
    dotnet_result: dict | None = None,
    r2_decomp: dict | None = None,
    r2_ai: dict | None = None,
    frida_trace: dict | None = None,
    upx: dict | None = None,
    xor_hits: dict | None = None,
    olevba: dict | None = None,
    peepdf: dict | None = None,
    malcat_result: dict | None = None,
    sql_evidence: dict | None = None,
    speakeasy: dict | None = None,
    frida_probe: dict | None = None,
) -> str:
    """Assemble a structured, evidence-rich markdown block for a technical report."""
    lines: list[str] = ["# Technical Evidence Pack", ""]
    lines.append(f"**sha256:** {session.get('sha256', '?')}  ")
    lines.append(f"**sample_path:** {session.get('sample_path', '?')}  ")
    lines.append(f"**project_name:** {session.get('project_name', '?')}")
    lines.append("")
    lines.append(
        "> Every table below is copied from stage JSON. Technical narrative must cite "
        "these rows (engine + address/rule), not invent evidence."
    )
    lines.append("")

    if verdict:
        lines.append("## Verdict")
        # The verdict's prose was written by an earlier stage. Left unlabeled it
        # reads as citable evidence, and the report writer paired this block's
        # `source`/`summary` bullets into real citations -- three rows of the
        # wiper technical report cited `llm_judge/summary` for facts malcat and
        # YARA had already observed. State the rule inside the block: only this
        # block reaches every section, the pack-level note above does not.
        lines.append(
            "> NARRATIVE CONTEXT, not citable evidence: these fields are prose "
            "written by an earlier stage. Never cite `summary`, "
            "`verdict.summary` or this block as a claim's (source: ...). Cite "
            "the tool row that observed the fact (malcat / yara / floss / capa "
            "/ ghidra / deep_dive_agentic); if no tool observed it, write "
            "'not observed'."
        )
        for k in (
            "verdict", "score", "family_guess", "confidence", "agreement",
            "numeric_score", "summary", "source", "model",
        ):
            v = verdict.get(k)
            if v not in (None, ""):
                # The verdict's real model name stays in verdict.json (machine
                # evidence, an auditor needs it) but this pack is embedded in a
                # PUBLISHED report and the model copies what it reads here into
                # its own prose. Public form only.
                if k == "model":
                    from report_quality import PUBLIC_MODEL_LABEL
                    v = PUBLIC_MODEL_LABEL
                if k == "source":
                    # Provenance of the narrative above, never a citation key.
                    # Rendered plainly next to `summary` before, it is exactly
                    # the pairing a writer copies into
                    # `(source: llm_judge, query_or_table: summary, ...)`.
                    lines.append(
                        "- **source** (provenance of this narrative -- not a "
                        f"claim citation): {v}"
                    )
                    continue
                lines.append(f"- **{k}**: {v}")
        ke = verdict.get("key_evidence") or []
        if ke:
            lines.append("")
            lines.append(
                "### key_evidence (triage) — NARRATIVE CONTEXT ONLY "
                "(do NOT copy shorthand row_or_rule verbatim; cite an exact "
                "Section Row Manifest JSONPath)"
            )
            lines.append("| source | query_or_table | row_or_rule | why |")
            lines.append("|---|---|---|---|")
            for item in ke[:25]:
                if not isinstance(item, dict):
                    continue
                lines.append(
                    f"| {item.get('source', '?')} | {item.get('query_or_table', '-')} | "
                    f"`{str(item.get('row_or_rule', ''))[:80]}` | {(item.get('why') or '')[:120]} |"
                )
        lines.append("")

    if deep:
        lines.append("## Deep-Dive Summary Evidence")
        lines.append(
            "> NARRATIVE CONTEXT, not citable evidence (same rule as the "
            "Verdict block): cite the tool row that observed the fact, never "
            "this summary."
        )
        lines.append(
            "- **source** (provenance of this narrative -- not a claim "
            f"citation): {deep.get('source', '?')}"
        )
        lines.append(f"- **confidence**: {deep.get('confidence', '?')}")
        if deep.get("summary"):
            lines.append(f"- **summary**: {deep.get('summary')}")
        behaviors = deep.get("behaviors") or []
        if behaviors:
            lines.append("- **behaviors**:")
            for b in behaviors[:30]:
                lines.append(f"  - {b}")
        iocs = deep.get("iocs") or []
        if iocs:
            lines.append("- **iocs**:")
            for i in iocs[:30]:
                lines.append(f"  - `{json.dumps(i, default=str)[:200]}`")
        dke = deep.get("key_evidence") or []
        if dke:
            lines.append("")
            lines.append("### deep key_evidence")
            for item in dke[:20]:
                lines.append(f"- `{json.dumps(item, default=str)[:400]}`")
        lines.append("")

    lines.append("## Malcat Structured Analysis")
    lines.append(format_malcat_evidence(malcat_result or tools_results.get("malcat")))
    lines.append("")

    # RC-97/A3: the measurable answer to "did we decipher the code" --
    # published in the report itself, every row citing its own artifact.
    coverage = assemble_decompile_coverage(tools_results)
    if coverage:
        lines.append("## Function Decompilation Coverage")
        lines.append("| Target | Enumerated | Decompiled | Failed | Skipped (budget) | Skipped (cap) | Citation |")
        lines.append("|---|---|---|---|---|---|---|")
        for name, cov in coverage.items():
            artifact = cov.get("artifact") or ""
            locator = cov.get("locator") or ""
            lines.append(
                f"| {name} | {cov.get('enumerated')} | {cov.get('decompiled')} "
                f"| {cov.get('failed')} | {cov.get('skipped_budget')} "
                f"| {cov.get('skipped_cap')} "
                f"| (source: {artifact}, query_or_table: {artifact}, "
                f"row_or_rule: {locator}) |")
        lines.append("")

    def _capa_tag_cell(items, limit=120) -> str:
        """Format capa ATT&CK/MBC cells (str or Malcat-style dict entries)."""
        parts: list[str] = []
        for it in items or []:
            if isinstance(it, str):
                parts.append(it)
            elif isinstance(it, dict):
                tid = it.get("id") or ""
                tech = it.get("technique") or it.get("behavior") or ""
                if tid and tech:
                    parts.append(f"{tid}:{tech}")
                elif tid:
                    parts.append(str(tid))
                elif tech:
                    parts.append(str(tech))
                else:
                    joined = " / ".join(str(x) for x in (it.get("parts") or []) if x)
                    if joined:
                        parts.append(joined)
            elif it is not None:
                parts.append(str(it))
        return ", ".join(parts)[:limit]

    capa = tools_results.get("capa") or {}
    if capa:
        lines.append("## capa Capability Rules")
        rules = capa.get("top_rules") or capa.get("rules") or []
        lines.append(
            f"engine: `{capa.get('engine', '?')}` · Total rules: "
            f"{capa.get('rule_count', len(rules))} · duration_s: {capa.get('duration_s', '?')}"
        )
        lines.append("")
        lines.append("| Rule | ATT&CK | MBC |")
        lines.append("|---|---|---|")
        for r in rules[:80]:
            if isinstance(r, dict):
                attack = _capa_tag_cell(r.get("attack"))
                mbc = _capa_tag_cell(r.get("mbc"))
                lines.append(f"| {r.get('name', '?')} | {attack} | {mbc} |")
            else:
                lines.append(f"| {r} |  |  |")
        lines.append("")

    pe_imp = tools_results.get("pe_imports") or {}
    if pe_imp:
        lines.append("## PE Imports / Signals")
        lines.append(f"import_count: {pe_imp.get('import_count', '?')}")
        signals = pe_imp.get("signals") or []
        if signals:
            lines.append("")
            lines.append("| label | api_match | ATT&CK |")
            lines.append("|---|---|---|")
            for s in signals[:40]:
                if isinstance(s, dict):
                    att = ", ".join(s.get("attack") or [])
                    lines.append(f"| {s.get('label', '?')} | {s.get('api_match', '?')} | {att} |")
        imports = pe_imp.get("imports") or pe_imp.get("entries") or []
        if imports:
            lines.append("")
            lines.append("### Import list")
            for imp in imports[:80]:
                lines.append(f"- `{imp if not isinstance(imp, dict) else json.dumps(imp, default=str)[:160]}`")
        lines.append("")

    yara = tools_results.get("yara") or {}
    if yara and yara.get("matches"):
        lines.append("## YARA Matches (pipeline)")
        matches = yara.get("matches") or []
        lines.append(f"Total matches: {yara.get('rule_count', len(matches))}")
        lines.append("")
        lines.append("| Rule | Namespace | Match strings (trimmed) |")
        lines.append("|---|---|---|")
        for m in matches[:40]:
            if isinstance(m, dict):
                strs = m.get("strings")
                if isinstance(strs, list):
                    shown = []
                    for hit in strs[:8]:
                        if isinstance(hit, dict):
                            extra = ""
                            if hit.get("length") is not None:
                                extra = f" len={hit.get('length')}"
                            if hit.get("xor_key") is not None:
                                extra += f" xor={hit.get('xor_key')}"
                            shown.append(f"{hit.get('id', '')}@{hit.get('offset', '')}{extra}")
                        else:
                            shown.append(str(hit)[:40])
                    scell = "; ".join(shown)[:160]
                else:
                    scell = str(strs)[:160]
                lines.append(f"| {m.get('rule', '?')} | {m.get('namespace', '-')} | {scell} |")
        lines.append("")

    if yara_meta:
        lines.append("## Generated YARA Meta")
        lines.append(f"```json\n{json.dumps(yara_meta, indent=2, default=str)[:4000]}\n```")
        lines.append("")

    floss = tools_results.get("floss") or {}
    if floss:
        lines.append("## FLOSS Strings")
        strings = floss.get("strings") or []
        lines.append(
            f"Total strings: {floss.get('string_count', len(strings))} · "
            f"per_category: `{json.dumps(floss.get('per_category') or {}, default=str)[:300]}`"
        )
        lines.append("")
        high = []
        for s in strings:
            text = s.get("string", s.get("value", s)) if isinstance(s, dict) else s
            if isinstance(text, str) and _HIGH_SIGNAL_STRING_RE.search(text):
                high.append(s)
        if high:
            lines.append("### High-signal FLOSS")
            for s in high[:40]:
                if isinstance(s, dict):
                    lines.append(f"- `{s.get('string', s.get('value', '?'))}` (type: {s.get('type', '?')})")
                else:
                    lines.append(f"- `{s}`")
            lines.append("")
        lines.append("### FLOSS sample")
        for s in strings[:40]:
            if isinstance(s, dict):
                lines.append(f"- `{s.get('string', s.get('value', '?'))}` (type: {s.get('type', '?')})")
            else:
                lines.append(f"- `{s}`")
        lines.append("")

    sql_blob = sql_evidence or tools_results.get("sql_evidence")
    if sql_blob:
        lines.append("## Ghidra / IDA SQL Evidence")
        lines.append(format_sql_evidence_brief(sql_blob))
        lines.append("")

    if dotnet_result and dotnet_result.get("is_dotnet"):
        lines.append("## .NET Analysis")
        lines.append(f"- runtime: {dotnet_result.get('runtime_version', '?')}")
        lines.append(f"- module: {dotnet_result.get('module_name', '?')}")
        lines.append(f"- language: {dotnet_result.get('language_hint', '?')}")
        if dotnet_result.get("suspicious_native_refs"):
            lines.append(f"- native_refs: {dotnet_result['suspicious_native_refs']}")
        if dotnet_result.get("pinvoke_imports"):
            lines.append(f"- pinvoke: {dotnet_result['pinvoke_imports'][:15]}")
        if dotnet_result.get("has_suppress_ildasm"):
            lines.append("- SuppressIldasmAttribute present")
        lines.append("")
    elif dotnet_result is not None:
        lines.append("## .NET Analysis")
        lines.append("- is_dotnet: false (not observed)")
        lines.append("")

    if r2_decomp and r2_decomp.get("disassembly"):
        lines.append("## radare2 Disassembly (attach in Static Code Analysis)")
        for addr, body in list(r2_decomp["disassembly"].items())[:6]:
            lines.append(f"### {addr}")
            lines.append("```asm")
            lines.append(str(body)[:6000])
            lines.append("```")
        lines.append("")

    if r2_ai and r2_ai.get("explanations"):
        lines.append("## r2ai / decai Explanations")
        for addr, body in list(r2_ai["explanations"].items())[:4]:
            lines.append(f"### {addr}")
            lines.append(str(body)[:4000])
        lines.append("")

    if upx:
        lines.append("## UPX Unpack")
        lines.append(f"- upx_ok: {upx.get('upx_ok')}")
        lines.append(f"- is_packed: {upx.get('is_packed')}")
        lines.append(f"- returncode: {upx.get('upx_returncode')}")
        lines.append(f"- unpacked_path: `{upx.get('unpacked_path', '')}`")
        stdout = (upx.get("upx_stdout") or "")[:2000]
        if stdout:
            lines.append("```")
            lines.append(stdout)
            lines.append("```")
        lines.append("")

    # V5.16.5 — second-pass results on unpacked payload (may be nested under tools)
    upx_sp = None
    if isinstance(tools_results, dict):
        upx_sp = tools_results.get("upx_second_pass")
    if isinstance(upx_sp, dict) and (upx_sp.get("tools") or upx_sp.get("ok") is not None):
        lines.append("## UPX Second-Pass (unpacked payload)")
        lines.append(f"- ok: {upx_sp.get('ok')}")
        lines.append(f"- unpacked_path: `{upx_sp.get('unpacked_path', '')}`")
        if upx_sp.get("skipped_reason"):
            lines.append(f"- skipped_reason: {upx_sp.get('skipped_reason')}")
        tok = upx_sp.get("tool_ok") or {}
        if tok:
            lines.append("| Tool | ok | why |")
            lines.append("|---|---|---|")
            for name, st in tok.items():
                if isinstance(st, dict):
                    lines.append(f"| {name} | {st.get('ok')} | {st.get('why', '')} |")
                else:
                    lines.append(f"| {name} | {st} | |")
        sp_tools = upx_sp.get("tools") or {}
        capa2 = sp_tools.get("capa") if isinstance(sp_tools.get("capa"), dict) else {}
        if capa2:
            lines.append(
                f"- capa (unpacked): engine={capa2.get('engine')} "
                f"rule_count={capa2.get('rule_count')}"
            )
        yara2 = sp_tools.get("yara") if isinstance(sp_tools.get("yara"), dict) else {}
        if yara2:
            matches = yara2.get("matches") or yara2.get("hits") or []
            lines.append(f"- yara (unpacked): match_count={len(matches) if isinstance(matches, list) else '?'}")
        lines.append("")

    if xor_hits:
        lines.append("## XOR Search")
        cands = xor_hits.get("candidates") or []
        if cands:
            for c in cands[:20]:
                lines.append(f"- {c}")
        else:
            lines.append(json.dumps(xor_hits, indent=2, default=str)[:2500])
        lines.append("")

    sp = speakeasy if speakeasy is not None else tools_results.get("speakeasy")
    if sp is not None:
        lines.append("## Speakeasy (dynamic)")
        n_api = len(sp.get("api_calls") or [])
        n_ev = len(sp.get("key_events") or [])
        lines.append(f"- speakeasy_ok: {sp.get('speakeasy_ok')}")
        lines.append(f"- api_calls: {n_api}")
        lines.append(f"- key_events: {n_ev}")
        lines.append(f"- duration_s: {sp.get('duration_s')}")
        if n_api == 0 and n_ev == 0:
            lines.append("- **not observed**: no API calls/events recorded — do not invent runtime behavior")
        else:
            for ev in (sp.get("key_events") or [])[:30]:
                lines.append(f"- event: `{json.dumps(ev, default=str)[:200]}`")
            for api in (sp.get("api_calls") or [])[:40]:
                lines.append(f"- api: `{json.dumps(api, default=str)[:200]}`")
        lines.append("")

    fp = frida_probe if frida_probe is not None else tools_results.get("frida_probe")
    if fp:
        lines.append("## Frida Probe")
        lines.append(f"- frida_available: {fp.get('frida_available')}")
        lines.append(f"- version: {fp.get('frida_version')}")
        probe = fp.get("pe_probe") or {}
        hooks = probe.get("hook_candidates") or []
        if hooks:
            lines.append("- hook_candidates:")
            for h in hooks[:40]:
                lines.append(f"  - `{h}`")
        lines.append("")

    if olevba:
        lines.append("## olevba")
        lines.append(json.dumps(olevba, indent=2, default=str)[:4000])
        lines.append("")

    if peepdf:
        lines.append("## peepdf")
        lines.append(json.dumps(peepdf, indent=2, default=str)[:4000])
        lines.append("")

    if frida_trace and frida_trace.get("frida_stdout"):
        lines.append("## Frida Trace")
        lines.append("```")
        lines.append((frida_trace.get("frida_stdout") or "")[:4000])
        lines.append("```")
        lines.append("")

    if isinstance(tools_results, dict) and isinstance(tools_results.get("iocs"), dict):
        lines.append("## Run-bound IOC evidence")
        lines.append(
            "Structured indicators from the active run's iocs.json and the "
            "separately labelled runtime sources. Static candidates do not by "
            "themselves establish execution or C2."
        )
        lines.append(_sec_iocs_evidence(tools_results))
        lines.append("")

    return "\n".join(lines)


# ============================================================================
# Section-based report publisher (industry pattern: Map-Reduce)
# ============================================================================
# Each section has:
#   - description: what this section covers (for the LLM)
#   - section topics are expressed in the description and data comes from the run
#   - gather_evidence(tools_results): filters tool data into the section's evidence
#   - prompt_template: focused prompt for this section (small, ~1-3K chars)
#   - output_format: expected JSON shape
#   - requires_llm: whether to call LLM (False for sections we build locally)
# This pattern is from:
#   - Anthropic context engineering: chunked generation > one mega-prompt
#   - LangChain Map-Reduce documents chain
#   - Microsoft "Divide-and-Conquer Summarization" (Liu 2023)
#   - LangGraph Map-Reduce agent: explicit per-section state


def _sec_identity_evidence(tools_results: dict) -> str:
    """Section 1: Sample Identification — sha256, file size, format."""
    fs = (tools_results.get("malcat", {}) or {}).get("file_summary") or {}
    if not fs:
        return "(no MalCat file summary available)"
    lines = [f"  path: {tools_results.get('sample_path', '?')}"]
    for k in ("md5", "sha1", "sha256", "size", "format", "type",
              "architecture", "compiler", "linker", "entrypoint",
              "subsystem", "is_dll", "is_driver", "is_packed",
              "entropy", "dos_name", "overlay_size"):
        if k in fs and fs[k] not in (None, "", 0, False):
            v = fs[k]
            if isinstance(v, (bytes, bytearray)):
                v = v.decode("ascii", errors="ignore").rstrip("\x00")
            lines.append(f"  {k}: {v}")
    return "\n".join(lines)


def _sec_classification_evidence(tools_results: dict) -> str:
    """Section 2: Classification — family, verdict, confidence."""
    verdict = tools_results.get("verdict") or {}
    deep = tools_results.get("deep") or {}
    lines = []
    if verdict:
        lines.append(f"  verdict: {verdict.get('verdict', '?')}")
        lines.append(f"  family_guess: {verdict.get('family_guess', '?')}")
        lines.append(f"  agreement: {verdict.get('agreement', '?')}")
        lines.append(f"  v1_summary: {verdict.get('v1_summary', {})}")
    if deep:
        # RC-49c (run 36): the writer cited `verdict.json $.deep_confidence` —
        # a key that exists in NO artifact (the writer invented the path from
        # this field name). State the real locator beside the value so the
        # citation resolves: the deep verdict's confidence lives at
        # deep_dive/05-deep-dive.json $.confidence.
        lines.append(
            f"  deep_confidence: {deep.get('confidence', '?')} "
            f"(deep_dive/05-deep-dive.json $.confidence)")
        lines.append(f"  deep_source: {deep.get('source', '?')}")
    ti = tools_results.get("ti_enrich")
    if ti is not None:
        lines.extend(("  Optional external hash enrichment (not a corpus search):",
                      format_ti_hash_enrichment_evidence(ti)))
    return "\n".join(lines) if lines else "(no verdict available)"


def _sec_triage_evidence(tools_results: dict) -> str:
    """Quick-triage evidence (capa, YARA and IOC-shaped FLOSS strings)."""
    lines = []
    capa = tools_results.get("capa") or {}
    if capa:
        rules = capa.get("top_rules") or []
        if rules:
            lines.append(f"  capa ({capa.get('rule_count', len(rules))} rules):")
            for r in rules:
                if isinstance(r, dict):
                    detail = str(r.get("description") or "").strip()
                    lines.append(
                        f"    - {r.get('name', '?')}"
                        + (f": {detail}" if detail else "")
                        + " [source: quick_scan/00-tools-raw.json, "
                        + f"query_or_table: capa.top_rules, row_or_rule: {r.get('name', '?')}]"
                    )
    yara = tools_results.get("yara") or {}
    if yara:
        matches = yara.get("matches") or []
        if matches:
            lines.append(f"  YARA ({len(matches)} matches):")
            for m in matches:
                if isinstance(m, dict):
                    lines.append(
                        f"    - {m.get('rule', '?')}: "
                        f"{m.get('namespace') or m.get('category') or 'match'} "
                        "[source: quick_scan/00-tools-raw.json, "
                        f"query_or_table: yara.matches, row_or_rule: {m.get('rule', '?')}]"
                    )
    floss = tools_results.get("floss") or {}
    if floss:
        available = int(floss.get("string_count") or 0)
        strings = floss.get("strings") or []
        sampled = int(floss.get("strings_sampled") or len(strings))
        lines.append(
            f"  FLOSS: {sampled} string(s) sampled from {available} extracted; "
            f"{floss.get('ioc_shaped_unique', 0)} unique IOC-shaped string(s), "
            f"{floss.get('ioc_shaped_dropped', 0)} unique IOC-shaped string(s) "
            "omitted by the extraction sample. "
            "[source: floss, query_or_table: summary, row_or_rule: "
            "string_count, strings_sampled, ioc_shaped_unique, ioc_shaped_dropped]"
        )
        ioc_strings = [str(value) for value in strings if _is_ioc_shaped(str(value))]
        if ioc_strings:
            lines.append("  FLOSS IOC-shaped strings (static candidates, not runtime observations):")
            lines.extend(
                f"    - `{value}` [source: floss, query_or_table: strings, "
                f"row_or_rule: {value}]"
                for value in ioc_strings
            )
    return "\n".join(lines) if lines else "(no triage data)"


def _sec_static_evidence(tools_results: dict) -> str:
    """Section 4: Static Analysis — malcat cards + dotnet + r2 decompilations."""
    lines = []
    triage = _sec_triage_evidence(tools_results)
    if triage and triage != "(no triage data)":
        lines.extend(["  Quick-triage findings:", triage])
    # MalCat top decompilations (real malware code)
    mc = tools_results.get("malcat") or {}
    decs = mc.get("decompilations") or {}
    if decs:
        lines.append(f"  Function decompilations (MalCat; {len(decs)} available):")
        for addr, info in list(decs.items())[:2]:
            if isinstance(info, dict):
                nm = info.get("name", "?")
                body = (info.get("decompilation") or "").strip()[:1500]
                lines.append(f"    ### {addr} ({nm})")
                lines.append("```c")
                lines.append(body)
                lines.append("```")
        if len(decs) > 2:
            lines.append(
                f"    {len(decs) - 2} additional decompilation(s) remain in the "
                "run-bound MalCat artifact and were not copied into this prompt."
            )
    # MalCat structures
    structs = mc.get("structures") or []
    if structs:
        names = [s.get("name", s.get("struct_name", "?")) if isinstance(s, dict) else str(s) for s in structs[:20]]
        lines.append(f"  Recovered structures ({len(structs)}): {', '.join(names)}")
        if len(structs) > 20:
            lines.append(f"  {len(structs) - 20} additional structure names are in the run-bound MalCat artifact.")
    # .NET
    dotnet = tools_results.get("dotnet") or {}
    if isinstance(dotnet, dict) and dotnet.get("is_dotnet"):
        lines.append("  .NET analysis:")
        lines.append(f"    language: {dotnet.get('language_hint', '?')}")
        lines.append(f"    runtime: {dotnet.get('runtime_version', '?')}")
        lines.append(f"    module: {dotnet.get('module_name', '?')}")
        if dotnet.get("suspicious_native_refs"):
            lines.append(f"    - native_refs: {dotnet['suspicious_native_refs']}")
        if dotnet.get("pinvoke_imports"):
            lines.append(f"    P/Invoke: {dotnet['pinvoke_imports'][:15]}")
            if len(dotnet["pinvoke_imports"]) > 15:
                lines.append(f"    {len(dotnet['pinvoke_imports']) - 15} additional P/Invoke imports are in the .NET artifact.")
        if dotnet.get("has_suppress_ildasm"):
            lines.append("    - SuppressIldasmAttribute")
    # r2 disassembly (3 functions)
    r2 = tools_results.get("r2_decomp") or {}
    if r2.get("disassembly"):
        lines.append("  radare2 disassembly:")
        for addr, body in list(r2["disassembly"].items())[:2]:
            lines.append(f"    {addr}: {str(body)[:300]}")
        if len(r2["disassembly"]) > 2:
            lines.append(f"    {len(r2['disassembly']) - 2} additional function(s) remain in the run-bound radare2 artifact.")
    return "\n".join(lines) if lines else "(no static analysis data)"


def _sec_behavioral_evidence(tools_results: dict) -> str:
    """Section 5: behavioral evidence from emulation, static probes and WinRE."""
    lines = []
    deep_behavioral = ((tools_results.get("deep") or {}).get("behavioral") or {})
    se = tools_results.get("speakeasy") or deep_behavioral.get("speakeasy") or {}
    if se:
        calls = se.get("api_calls") or []
        events = se.get("key_events") or []
        if se.get("speakeasy_ok"):
            lines.append(
                f"  Speakeasy emulation completed: {len(calls)} API call record(s), "
                f"{len(events)} key event(s) in the returned result."
            )
        elif calls or events or se.get("total_api_calls") is not None:
            # Preserve partial result data without upgrading it to a successful
            # emulation. A failed/incomplete oracle can still return useful
            # observations that the report must not silently discard.
            call_count = se.get("total_api_calls")
            if call_count is None:
                call_count = len(calls)
            lines.append(
                f"  Speakeasy: {call_count} API calls reported; "
                "completion status not confirmed."
            )
        else:
            lines.append(
                "  Speakeasy emulation did not complete: "
                f"{se.get('error') or se.get('reason') or 'no successful result'}"
            )
        for event in events[:10]:
            lines.append(f"    - key event: {json.dumps(event, default=str)[:400]}")
        for api in calls[:15]:
            if isinstance(api, dict):
                lines.append(
                    f"    - API: {api.get('dll', '?')}.{api.get('name', '?')}: "
                    f"{api.get('count', 0)} call(s)"
                )
    fp = tools_results.get("frida_probe") or {}
    if not fp:
        fp = ((tools_results.get("deep") or {}).get("behavioral") or {}).get("frida_probe") or {}
    if fp:
        cands = (fp.get("pe_probe") or {}).get("hook_candidates") or []
        lines.append(
            f"  RevAI Frida probe: available={fp.get('frida_available')} "
            f"version={fp.get('frida_version', '?')}; {len(cands)} hook candidate(s) "
            "from static imports. This is static analysis only; no execution "
            "or injection by this RevAI component occurred. Runtime traces "
            "from separate paths such as WinRE are reported separately."
        )
        for candidate in cands[:12]:
            if isinstance(candidate, dict):
                lines.append(f"    - candidate: {candidate.get('api') or candidate.get('name') or candidate}")
            else:
                lines.append(f"    - candidate: {candidate}")
    mc = tools_results.get("malcat") or {}
    anoms = mc.get("anomalies") or []
    if anoms:
        lines.append(f"  MalCat anomalies ({len(anoms)}):")
        for a in anoms[:10]:
            if isinstance(a, dict):
                name = a.get("name", "?")
                num = a.get("num_hits", 0)
                lines.append(f"    - {name}×{num}" if num > 1 else f"    - {name}")
    dynamic_pack = tools_results.get("dynamic_pack") or {}
    if dynamic_pack.get("present"):
        dynamic_block = format_dynamic_analysis_section(dynamic_pack)
        if dynamic_block:
            lines.extend([
                "  WinRE sample-attributed runtime observations (source pack below):",
                dynamic_block,
            ])
    return "\n".join(lines) if lines else "(no behavioral data)"


def _sec_network_evidence(tools_results: dict) -> str:
    """Section 6: embedded indicators and scoped WinRE network observations."""
    lines = []
    mc = tools_results.get("malcat") or {}
    consts = mc.get("constants") or []
    url_c, ip_c, mutex_c = [], [], []
    for c in consts:
        if not isinstance(c, dict):
            continue
        cat = str(c.get("category", "")).lower()
        cid = str(c.get("id", ""))
        if "url" in cat or cid.startswith("http"):
            url_c.append(cid)
        elif "ip" in cat or "ip_port" in cat:
            ip_c.append(cid)
        elif "mutex" in cat:
            mutex_c.append(cid)
    for label, values in (("URLs in code", url_c), ("IPs in code", ip_c),
                          ("Mutexes", mutex_c)):
        if values:
            lines.append(f"  {label} ({len(values)}):")
            lines.extend(
                f"    - `{json.dumps(value, ensure_ascii=False)}` "
                "[source: malcat, "
                f"query_or_table: malcat.constants, row_or_rule: {value}]"
                for value in values
            )
    # Also check floss/malcat strings for URLs
    strings = (mc.get("views") or {}).get("strings") or []
    seen_urls: list[str] = []
    seen_url_set: set[str] = set()
    for s in strings:
        if not isinstance(s, dict):
            continue
        summary = str(s.get("summary") or "")
        normalized = summary.strip()
        if "http" in normalized.lower() and normalized not in seen_url_set:
            seen_url_set.add(normalized)
            seen_urls.append(normalized)
    if seen_urls:
        lines.append(f"  Static strings containing URL text ({len(seen_urls)}):")
        lines.extend(
            f"    - `{json.dumps(value, ensure_ascii=False)}` "
            "[source: malcat, "
            f"query_or_table: malcat.views.strings, row_or_rule: {value}]"
            for value in seen_urls
        )
    dynamic_pack = tools_results.get("dynamic_pack") or {}
    if dynamic_pack.get("present"):
        network_lines = _network_observation_lines(dynamic_pack, max_per_capture=40)
        if network_lines:
            lines.append(
                "  VM-wide packet-capture observations (sample attribution "
                "unresolved; leads only, not sample indicators or C2):")
            lines.extend("  " + line for line in network_lines)
        capture = dynamic_pack.get("external_capture") or {}
        if capture:
            lines.append(
                "  Passive VM-wide packet capture is not sample-attributed by packet "
                "count alone; use process-correlated WinRE observations for sample "
                "network claims. "
                + _dynamic_citation(
                    "external_capture.json",
                    "status, packets_captured, elapsed_s, pcap_sha256",
                )
            )
        lines.extend(_format_frida_network_evidence(dynamic_pack))
    return "\n".join(lines) if lines else "(no network indicators)"


def _sec_capability_evidence(tools_results: dict) -> str:
    """Section 7: Capability — what the malware can do."""
    lines = []
    # High-signal imports = capabilities
    mc = tools_results.get("malcat") or {}
    imps = (mc.get("views") or {}).get("imports") or []
    if isinstance(imps, list):
        for imp in imps[:50]:
            if isinstance(imp, dict) and imp.get("type") == "IMPORT":
                name = imp.get("name", "")
                if name and "." in name:
                    sc = _score_api(name)
                    if sc >= 8:
                        lines.append(f"  [{sc}] {name}")
    # capa rules = capabilities
    capa = tools_results.get("capa") or {}
    rules = capa.get("top_rules") or []
    if rules:
        lines.append(f"  capa capabilities ({len(rules)}):")
        for r in rules:
            if isinstance(r, dict):
                name = r.get("name", "?")
                lines.append(
                    f"    - {name} [source: quick_scan/00-tools-raw.json, "
                    f"query_or_table: capa.top_rules, row_or_rule: {name}]"
                )
    dynamic_pack = tools_results.get("dynamic_pack") or {}
    if dynamic_pack.get("present"):
        dynamic_block = format_dynamic_analysis_section(dynamic_pack)
        if dynamic_block:
            lines.extend([
                "  WinRE runtime capabilities and sample-attributed activity:",
                dynamic_block,
            ])
    return "\n".join(lines) if lines else "(no capability data)"


def _sec_attack_evidence(tools_results: dict) -> str:
    """Section 8: MITRE ATT&CK — techniques observed."""
    lines = []
    capa = tools_results.get("capa") or {}
    rules = capa.get("top_rules") or []
    by_attack: dict = {}
    for r in rules:
        if not isinstance(r, dict):
            continue
        name = r.get("name", "?")
        attack = r.get("attack") or []
        if isinstance(attack, list) and attack:
            for a in attack:
                by_attack.setdefault(str(a), []).append(name)
    if by_attack:
        for atk, names in sorted(by_attack.items(), key=lambda x: -len(x[1])):
            lines.append(
                f"  {atk} ({len(names)} capa rule(s)): {', '.join(names)} "
                "[source: quick_scan/00-tools-raw.json, "
                f"query_or_table: capa.top_rules.attack, row_or_rule: {atk}]"
            )
    dynamic_pack = tools_results.get("dynamic_pack") or {}
    if dynamic_pack.get("present"):
        dynamic_block = format_dynamic_analysis_section(dynamic_pack)
        if dynamic_block:
            lines.extend([
                "  Run-bound runtime observations available for cautious ATT&CK "
                "mapping (map only directly supported behavior):",
                dynamic_block,
            ])
    return "\n".join(lines) if lines else "(no ATT&CK mapping)"


def _sec_family_evidence(tools_results: dict) -> str:
    """Provide run-bound family evidence and scope optional hash lookup results."""
    verdict = tools_results.get("verdict") or {}
    lines = [
        f"  candidate family label from prior verdict synthesis: "
        f"{verdict.get('family_guess') or 'unknown'}\n"
        "  This label is narrative context, not a citable source. Report stages "
        "do not query a malware-family or campaign-intelligence corpus. The deep-"
        "dive agent's separate offline Windows API reference lookup explains API "
        "semantics; it is not sample behavior or attribution evidence. Optional "
        "VirusTotal/Hybrid Analysis hash lookup "
        "results, when present below, are provider context rather than proof of "
        "family lineage. "
        "Only describe a family lineage when run-local tool rows independently "
        "support it; otherwise state that lineage is unconfirmed."
    ]
    ti = tools_results.get("ti_enrich")
    if ti is not None:
        lines.append(format_ti_hash_enrichment_evidence(ti))
    return "\n".join(lines)


def format_ti_hash_enrichment_evidence(
        ti_result: dict | None, *, source_path: str = "quick_scan/ti-enrich.json") -> str:
    """Render the optional hash-only TI artifact with exact source locators."""
    if not isinstance(ti_result, dict):
        return "Hash-enrichment status is not recorded in the supplied run evidence."

    sample_sha = str(ti_result.get("sha256") or "unknown")
    enabled = ti_result.get("enabled") is True
    lines = [
        f"sample_sha256: {sample_sha}",
        f"enabled: {str(enabled).lower()} "
        f"[source: {source_path}, query_or_table: {source_path}, row_or_rule: $.enabled]",
        "Scope: optional VirusTotal/Hybrid Analysis lookup by SHA-256 only; no "
        "sample download or corpus retrieval.",
    ]
    if not enabled:
        return "\n".join(lines)

    providers = ti_result.get("providers")
    if not isinstance(providers, dict) or not providers:
        lines.append("provider_results: absent from the run-bound lookup artifact")
        return "\n".join(lines)

    provider_fields = {
        "virustotal": (
            "malicious", "suspicious", "harmless", "undetected", "reputation",
            "popular_threat_classification", "names", "tags", "link",
        ),
        "hybrid_analysis": (
            "result_count", "verdict", "threat_score", "type_short",
            "submit_name", "vx_family", "tags", "link",
        ),
    }
    display_names = {"virustotal": "VirusTotal", "hybrid_analysis": "Hybrid Analysis"}
    for provider, label in display_names.items():
        record = providers.get(provider)
        if not isinstance(record, dict):
            continue
        locator = (f"[source: {source_path}, query_or_table: providers.{provider}, "
                   f"row_or_rule: providers.{provider}]")
        if record.get("ok") is True:
            selected = {key: record.get(key) for key in provider_fields[provider]
                        if record.get(key) is not None}
            lines.append(f"{label}: lookup returned data {locator}")
            lines.append(json.dumps(selected, ensure_ascii=False, separators=(",", ":"),
                                    default=str))
            continue
        error = str(record.get("error") or "")
        if error.endswith("API_KEY not set"):
            state = "not queried (provider key not configured)"
        elif error == "no_prior_reports":
            state = "queried; no prior report returned"
        elif error:
            state = "queried; provider request failed"
        else:
            state = "provider result unavailable"
        lines.append(f"{label}: {state} {locator}")
    return "\n".join(lines)


def _sec_attribution_evidence(tools_results: dict) -> str:
    """Section 10: bound actor/campaign attribution to evidence in this run."""
    verdict = tools_results.get("verdict") or {}
    lines = [
        f"  candidate family label: {verdict.get('family_guess') or 'unknown'} "
        "(source: verdict.json, query_or_table: verdict.json, row_or_rule: $.family_guess)\n"
        "  Hash-enrichment results, if present, are sample-hash lookups and do not "
        "provide actor/campaign linkage. Do not infer an actor, campaign, origin, "
        "or vendor-confirmed family from a string, mutex, or candidate family label "
        "alone. State attribution as unknown unless the run contains direct, "
        "independently sourced linkage."
    ]
    ti = tools_results.get("ti_enrich")
    if ti is not None:
        lines.append("  Optional provider context (not actor/campaign evidence):")
        lines.append(format_ti_hash_enrichment_evidence(ti))
    return "\n".join(lines)


def _sec_iocs_evidence(tools_results: dict) -> str:
    """Section 11: IOCs — all indicators in one place."""
    lines = []
    iocs = tools_results.get("iocs") or {}
    categories = (
        ("hashes", "hash"), ("domains", "domain"), ("urls", "url"),
        ("ips", "ip"), ("files", "file"), ("registry_keys", "registry"),
        ("mutexes", "mutex"), ("emails", "email"),
        ("wallets_btc", "wallet_btc"), ("wallets_eth", "wallet_eth"),
    )
    seen: set[str] = set()
    source_labels = iocs.get("source") or []
    if source_labels:
        lines.append("  Static IOC extractor sources: " + ", ".join(
            f"`{source}`" for source in source_labels
        ))
    for key, label in categories:
        values = iocs.get(key) or []
        if isinstance(values, dict):
            records = [(f"{name}={value}", str(value))
                       for name, value in values.items()
                       if value not in (None, "")]
        elif isinstance(values, list):
            records = []
            for value in values:
                if isinstance(value, dict):
                    records.extend(
                        (f"{name}={item}", str(item))
                        for name, item in value.items()
                        if item not in (None, "")
                    )
                elif value not in (None, ""):
                    records.append((str(value), str(value)))
        elif values not in (None, ""):
            records = [(str(values), str(values))]
        else:
            records = []
        if records:
            lines.append(f"  {label} IOCs from iocs.json ({len(records)}):")
            for value, evidence_row in records:
                rendered = json.dumps(value, ensure_ascii=False, default=str)
                seen.add(str(value).strip().lower())
                lines.append(
                    f"    - `{rendered}` [source: iocs.json, "
                    f"query_or_table: {key}, row_or_rule: {evidence_row}]"
                )

    dynamic_pack = tools_results.get("dynamic_pack") or {}
    if dynamic_pack.get("present"):
        network_lines = _network_observation_lines(dynamic_pack, max_per_capture=40)
        if network_lines:
            lines.append(
                "  VM-wide network-capture leads (unattributed; excluded from "
                "sample IOC set):")
            lines.extend("  " + line for line in network_lines)
        lines.extend(_format_frida_network_evidence(
            dynamic_pack, include_invocations=False))

    # Preserve MalCat-only constants that the deterministic IOC extractor did
    # not classify, with the actual source path rather than dropping them.
    mc = tools_results.get("malcat") or {}
    consts = mc.get("constants") or []
    for c in consts:
        if not isinstance(c, dict):
            continue
        cat = str(c.get("category", "")).lower()
        cid = str(c.get("id", ""))
        if cid and cid.strip().lower() not in seen:
            seen.add(cid.strip().lower())
            lines.append(
                f"  [{cat}] `{cid}` [source: malcat, "
                f"query_or_table: malcat.constants, row_or_rule: {cid}]"
            )
    return "\n".join(lines) if lines else "(no IOCs were extracted into iocs.json or the available MalCat constants)"


def _pe_imports_to_card(result) -> str:
    if not isinstance(result, dict):
        return f"## pe_imports\n  error: {result}\n"
    if result.get("error"):
        return f"## pe_imports\n  error: {result.get('error')}\n"
    signals = result.get("signals") or []
    lines = [
        f"## pe_imports ({int(result.get('import_count') or 0)} imports, "
        f"{int(result.get('signal_count') or len(signals))} high-signal)"
    ]
    for s in signals[:15]:
        if isinstance(s, dict):
            lab = s.get("label") or "?"
            api = s.get("api_match") or ""
            att = ",".join(s.get("attack") or [])
            lines.append(f"  {lab} ({api})" + (f" [{att}]" if att else ""))
        else:
            lines.append(f"  {s}")
    if not signals:
        lines.append("  (no high-signal APIs matched)")
    return "\n".join(lines)


def _format_capa_attack(entry: Any) -> str:
    """Format a single capa ATT&CK entry (str or Malcat dict) cleanly."""
    if isinstance(entry, dict):
        tid = str(entry.get("id") or "").strip()
        tech = str(entry.get("technique") or entry.get("behavior") or "").strip()
        if not tech and isinstance(entry.get("parts"), list):
            parts = [str(x).strip() for x in entry["parts"] if x]
            tech = " / ".join(parts)
        label = f"{tid} {tech}".strip() if tid else tech
    else:
        label = str(entry or "").strip()
    if label and "T1027" in label and "Indicator Removal from Tools" in label:
        label = label.replace("Indicator Removal from Tools", "Obfuscated Files or Information")
    return label


def _capa_to_card(result) -> str:
    """Convert capa output → compact evidence card."""
    if not isinstance(result, dict):
        return f"## capa\n  error: {result}\n"
    if result.get("incomplete") or (
        "error" in result and not (result.get("top_rules") or result.get("rules") or result.get("matches"))
    ):
        return f"## capa\n  incomplete: {result.get('error') or 'no rules'}\n"
    rules = result.get("top_rules") or result.get("rules") or result.get("matches") or []
    if not rules:
        return "## capa\n  (no rules matched)\n"
    total = result.get("rule_count") or len(rules)
    engine = result.get("engine") or "capa"
    omitted = max(0, int(total) - len(rules))
    omitted_note = f", {omitted} omitted" if omitted else ""
    lines = [f"## capa evidence ({total} total, showing top {len(rules)}{omitted_note}, engine={engine})"]
    by_attack: dict = {}
    no_attack = []
    for r in rules:
        if not isinstance(r, dict):
            continue
        name = r.get("name") or r.get("rule") or r.get("id") or "?"
        attack = r.get("attack") or []
        if isinstance(attack, list) and attack:
            for a in attack:
                fmt_a = _format_capa_attack(a)
                if fmt_a:
                    by_attack.setdefault(fmt_a, []).append(name)
        elif isinstance(attack, dict) and attack:
            fmt_a = _format_capa_attack(attack)
            if fmt_a:
                by_attack.setdefault(fmt_a, []).append(name)
        elif isinstance(attack, str) and attack:
            by_attack.setdefault(_format_capa_attack(attack), []).append(name)
        else:
            no_attack.append(name)
    if by_attack:
        for attack, names in sorted(by_attack.items(), key=lambda x: -len(x[1]))[:15]:
            lines.append(f"  ATT&CK {attack} ({len(names)}): {', '.join(names[:6])}")
    if no_attack:
        lines.append(f"  All rules ({len(no_attack)}): {', '.join(no_attack[:25])}")
    return "\n".join(lines)


def _yara_to_card(result) -> str:
    """Convert YARA scan → compact card."""
    if not isinstance(result, dict):
        return f"## yara\n  error: {result}\n"
    if "error" in result and not result.get("matches"):
        return f"## yara\n  error: {result.get('error')}\n"
    matches = result.get("matches") or []
    if not matches:
        return "## yara\n  (no matches)\n"
    total = result.get("rule_count") or len(matches)
    lines = [f"## YARA matches ({total})"]
    rules = []
    for m in matches:
        if isinstance(m, dict):
            rule = m.get("rule") or m.get("name") or m.get("id") or "?"
        else:
            rule = str(m)
        if rule not in rules:
            rules.append(rule)
    lines.append(f"  Rules: {', '.join(rules[:25])}")
    return "\n".join(lines)


def _floss_to_card(result) -> str:
    """Convert FLOSS strings → compact IOC-grouped card.

    FLOSS returns strings as a plain list of strings (or dicts with 'string' key).
    """
    if not isinstance(result, dict):
        return f"## floss\n  error: {result}\n"
    if "error" in result and not result.get("strings"):
        return f"## floss\n  error: {result.get('error')}\n"
    raw = result.get("strings") or result.get("decoded_strings") or []
    if not raw:
        return "## floss\n  (no strings extracted)\n"
    # FLOSS returns plain strings OR dicts {string:..., ...}
    flat = []
    for s in raw:
        if isinstance(s, dict):
            txt = s.get("string") or s.get("text") or s.get("value") or s.get("summary")
            if txt:
                flat.append(str(txt))
        else:
            flat.append(str(s))
    total = result.get("string_count") or len(flat)
    groups: dict = {}
    misc = 0
    for s in flat:
        cat = _categorize_string(s)
        if cat == "misc":
            misc += 1
        else:
            groups.setdefault(cat, []).append(s)
    lines = [f"## FLOSS strings ({total} total)"]
    for cat in ("urls", "ips", "registry", "mutex", "paths", "suspicious", "base64", "apis"):
        items = groups.get(cat) or []
        if not items:
            continue
        seen = set()
        deduped = []
        for s in items:
            key = s.strip()
            if key in seen:
                continue
            seen.add(key)
            deduped.append(key)
            if len(deduped) >= 12:
                break
        lines.append(f"  {cat} ({len(items)}): {', '.join(deduped)}")
    if misc:
        lines.append(f"  (other strings, {misc} items omitted)")
    return "\n".join(lines)


def _upx_to_card(result) -> str:
    if not isinstance(result, dict):
        return f"## upx\n  error: {result}\n"
    if not result.get("is_packed"):
        return "## UPX\n  (not packed)\n"
    path = result.get("unpacked_path", "?")
    return f"## UPX\n  packed=True, unpacked={path}\n"


def _xor_to_card(result) -> str:
    if not isinstance(result, dict):
        return f"## xorsearch\n  error: {result}\n"
    cands = result.get("candidates") or []
    if not cands:
        return "## xorsearch\n  (no XOR-encoded strings found)\n"
    lines = [f"## xorsearch ({len(cands)} candidates)"]
    for c in cands[:8]:
        lines.append(f"  {c[:200]}")
    if len(cands) > 8:
        lines.append(f"  (and {len(cands) - 8} more…)")
    return "\n".join(lines)


def _olevba_to_card(result) -> str:
    if not isinstance(result, dict):
        return f"## olevba\n  error: {result}\n"
    if not result.get("is_office_doc"):
        return "## olevba\n  (not an Office document)\n"
    macros = result.get("macros") or []
    has_filepass = bool(result.get("has_filepass"))
    has_xlm = bool(result.get("has_xlm_macro"))
    hidden = result.get("hidden_sheets") or []
    sflags = result.get("summary_flags") or {}
    if not macros and not has_filepass and not has_xlm and not hidden and not sflags:
        return "## olevba\n  (Office document, no macros)\n"
    lines = [f"## olevba ({len(macros)} macro hits)"]
    if has_filepass:
        lines.append("  - FILEPASS: password-protected / encrypted Office document")
    if has_xlm:
        lines.append("  - XLM / Excel 4.0 macro stream detected")
    if hidden:
        lines.append(f"  - hidden sheets ({len(hidden)}): {'; '.join(str(h)[:100] for h in hidden[:4])}")
    if sflags:
        lines.append(f"  - flags: {', '.join(f'{k}={v}' for k, v in sflags.items())}")
    for m in macros[:8]:
        if isinstance(m, dict):
            name = m.get("name") or m.get("macro_name") or "?"
            vba_type = m.get("type") or m.get("vba_type") or ""
            lines.append(f"  {name} ({vba_type})" if vba_type else f"  {name}")
        else:
            lines.append(f"  {str(m)[:120]}")
    return "\n".join(lines)


def _peepdf_to_card(result) -> str:
    if not isinstance(result, dict):
        return f"## peepdf\n  error: {result}\n"
    if not result.get("is_pdf"):
        return "## peepdf\n  (not a PDF)\n"
    susp = result.get("suspicious") or []
    meta_parts = []
    if result.get("pdf_obj_count"):
        meta_parts.append(f"objects={result['pdf_obj_count']}")
    if result.get("pdf_stream_count"):
        enc = result.get("pdf_encoded_count")
        meta_parts.append(f"streams={result['pdf_stream_count']}" + (f" (encoded={enc})" if enc else ""))
    if result.get("pdf_updates"):
        meta_parts.append(f"updates={result['pdf_updates']}")
    if result.get("pdf_title"):
        meta_parts.append(f"title={result['pdf_title']!r}")
    lines = ["## peepdf"]
    if meta_parts:
        lines.append("  " + ", ".join(meta_parts))
    if susp:
        seen = set()
        deduped = []
        for s in susp:
            if s in seen:
                continue
            seen.add(s)
            deduped.append(s)
            if len(deduped) >= 15:
                break
        lines.append(f"  suspicious ({len(susp)}): {', '.join(deduped)}")
    else:
        lines.append("  (no suspicious objects / JS / embedded files detected)")
    return "\n".join(lines)


def _trim_dotnet_il_boilerplate(il_text: str) -> str:
    """Skip assembly-attribute header boilerplate so the IL excerpt shows real types/methods."""
    lines = (il_text or "").splitlines()
    for i, ln in enumerate(lines):
        ls = ln.strip()
        if ls.startswith(".class ") or ls.startswith(".method "):
            return "\n".join(lines[i:])
    return il_text or ""


def _dotnet_to_card(result) -> str:
    if not isinstance(result, dict):
        return f"## dotnet\n  error: {result}\n"
    if not result.get("is_dotnet"):
        return "## dotnet_analyze\n  (not a .NET assembly)\n"
    lines = ["## .NET analysis"]
    if result.get("language_hint"):
        lines.append(f"  language: {result['language_hint']}")
    if result.get("runtime_version"):
        lines.append(f"  runtime: {result['runtime_version']}")
    if result.get("module_name"):
        lines.append(f"  module: {result['module_name']}")
    ext = result.get("external_assembly_refs") or []
    if ext:
        lines.append(f"  external_refs: {', '.join(ext[:10])}")
    native = result.get("suspicious_native_refs") or []
    if native:
        lines.append(f"  - native_refs: {', '.join(native)}")
    pinv = result.get("interesting_pinvoke") or []
    if pinv:
        lines.append(f"  P/Invoke DLLs: {', '.join(pinv)}")
    pfuncs = result.get("pinvoke_imports") or []
    if pfuncs:
        lines.append(f"  P/Invoke funcs: {', '.join(pfuncs[:15])}")
    sm = result.get("suspicious_methods") or []
    if sm:
        lines.append(f"  methods-of-interest: {', '.join(sm)}")
    if result.get("has_suppress_ildasm"):
        lines.append("  - SuppressIldasmAttribute (anti-RE)")
    if result.get("shellcode_embed_hint"):
        lines.append("  - shellcode-embed pattern (ldc.i4 + newarr + InitializeArray)")
    il = _trim_dotnet_il_boilerplate(result.get("il_excerpt") or "")
    if il:
        lines.append(f"  IL excerpt (first 2000 chars of {result.get('il_total_lines', '?')} lines):")
        lines.append("```il")
        lines.append(il[:2000])
        lines.append("```")
    return "\n".join(lines)


def _r2_to_card(result) -> str:
    if not isinstance(result, dict):
        return f"## r2\n  error: {result}\n"
    engine = result.get("engine", "r2")
    decs = result.get("disassembly") or {}
    if not decs:
        return f"## radare2 ({engine})\n  (no disassembly)\n"
    fence = "asm" if ("pdf" in str(engine).lower() or "disasm" in str(engine).lower()) else "c"
    lines = [f"## radare2 ({engine}) — {len(decs)} functions ({fence})"]
    import re as _re
    for addr, body in list(decs.items())[:5]:
        lines.append(f"  ### {addr}")
        clean = _re.sub(r"\x1b\[[0-9;]*m", "", str(body))
        lines.append(f"```{fence}")
        lines.append(clean[:2500])
        lines.append("```")
    return "\n".join(lines)


def _lief_to_card(result) -> str:
    if not isinstance(result, dict) or result.get("error") or result.get("skipped") or not result.get("lief_ok"):
        return ""
    auth = result.get("authenticode") or {}
    parts = [f"format={result.get('format', '?')}"]
    if result.get("imported_function_count") is not None:
        parts.append(f"imports={result['imported_function_count']} ({result.get('import_count', 0)} DLLs)")
    if result.get("export_count"):
        parts.append(f"exports={result['export_count']}")
    if result.get("imphash"):
        parts.append(f"imphash={result['imphash']}")
    if result.get("overlay"):
        ov = result["overlay"]
        parts.append(f"overlay={ov.get('size', '?')}B@{ov.get('offset', '?')}")
    if result.get("tls_callbacks"):
        parts.append(f"tls_callbacks={len(result['tls_callbacks'])}")
    if auth:
        parts.append(f"signed={bool(auth.get('signed'))}")
    if result.get("has_nx") is not None:
        parts.append(f"nx={result['has_nx']}")
    if result.get("is_pie") is not None:
        parts.append(f"pie={result['is_pie']}")
    return "## LIEF structure\n  " + ", ".join(parts)


def _diec_to_card(result) -> str:
    if not isinstance(result, dict) or result.get("error") or result.get("skipped") or not result.get("detected"):
        return ""
    items = [d.get("string") or f"{d.get('type')}: {d.get('name')}" for d in (result.get("detects") or []) if isinstance(d, dict)]
    if not items:
        return ""
    return f"## Detect It Easy (diec)\n  {', '.join(items[:10])}"


def _findcrypt_to_card(result) -> str:
    if not isinstance(result, dict) or result.get("error") or result.get("skipped"):
        return ""
    hits = result.get("crypto_found") or []
    if not hits:
        return ""
    formatted = [f"{h.get('algorithm')}@{h.get('address')}" for h in hits[:20] if isinstance(h, dict)]
    return f"## FindCrypt ({len(hits)} hits)\n  {', '.join(formatted)}"


def _ilspy_to_card(result) -> str:
    if not isinstance(result, dict) or result.get("error") or result.get("skipped") or not result.get("ilspy_ok"):
        return ""
    lines = [f"## ILSpy C# decompile ({result.get('decompiled_length', 0)} chars)"]
    if result.get("namespaces"):
        lines.append(f"  namespaces: {', '.join(result['namespaces'][:10])}")
    if result.get("classes"):
        lines.append(f"  classes: {', '.join(result['classes'][:15])}")
    if result.get("pinvoke_methods"):
        lines.append(f"  P/Invoke: {', '.join(result['pinvoke_methods'][:15])}")
    if result.get("interesting_strings"):
        lines.append(f"  strings: {', '.join(result['interesting_strings'][:10])}")
    src = (result.get("ilspy_stdout") or "").strip()
    if src:
        lines.append("```csharp")
        lines.append(src[:1500])
        lines.append("```")
    return "\n".join(lines)


def _goresym_to_card(result) -> str:
    if not isinstance(result, dict) or result.get("error") or result.get("skipped") or not result.get("is_go"):
        return ""
    lines = [f"## GoReSym (Go {result.get('goversion') or '?'})"]
    if result.get("build_path"):
        lines.append(f"  build_path: {result['build_path']}")
    ufns = result.get("user_functions") or []
    if ufns:
        sample = [f"{f.get('name')}@{f.get('addr') or '?'}" for f in ufns[:20] if isinstance(f, dict)]
        lines.append(f"  user_functions ({result.get('user_function_count', len(ufns))}): {', '.join(sample)}")
    mods = result.get("modules") or []
    if mods:
        lines.append(f"  modules: {', '.join(str(m) for m in mods[:10])}")
    return "\n".join(lines)


def _rift_to_card(result) -> str:
    if not isinstance(result, dict) or result.get("error") or result.get("skipped") or not result.get("is_rust"):
        return ""
    lines = [f"## RIFT Rust metadata (rustc {result.get('rust_version') or '?'})"]
    if result.get("commit_hash"):
        lines.append(f"  commit: {result['commit_hash']}")
    crates = result.get("crates") or []
    if crates:
        lines.append(f"  crates ({result.get('crate_count', len(crates))}): {', '.join(str(c) for c in crates[:20])}")
    return "\n".join(lines)


def _pycdc_to_card(result) -> str:
    if not isinstance(result, dict) or result.get("error") or result.get("skipped") or not result.get("pycdc_ok"):
        return ""
    src = (result.get("pycdc_stdout") or "").strip()
    if not src:
        return ""
    return f"## pycdc (.pyc decompile, {result.get('decompiled_length', len(src))} chars)\n```python\n{src[:2000]}\n```"


def _elf_to_card(result) -> str:
    if not isinstance(result, dict) or result.get("error") or result.get("skipped") or not result.get("elf_ok"):
        return ""
    secs = result.get("sections") or []
    sec_names = [s.get("name") for s in secs[:15] if isinstance(s, dict) and s.get("name")]
    parts = [
        f"class={result.get('elf_class', '?')}",
        f"machine={result.get('machine', '?')}",
        f"entry={result.get('entrypoint', '?')}",
        f"sections={len(secs)}",
        f"symbols={result.get('symbol_count', 0)}",
        f"dyn_exports={result.get('dynamic_export_count', 0)}",
    ]
    out = ["## ELF structure", "  " + ", ".join(parts)]
    if sec_names:
        out.append(f"  section_names: {', '.join(sec_names)}")
    return "\n".join(out)


def _pdfid_to_card(result) -> str:
    if not isinstance(result, dict) or result.get("error") or result.get("skipped") or not result.get("pdfid_ok"):
        return ""
    susp = result.get("suspicious_elements") or {}
    flags = result.get("flags") or []
    if not susp and not flags:
        return ""
    parts = [f"{k}={v}" for k, v in list(susp.items())[:15]]
    lines = ["## pdfid"]
    if flags:
        lines.append(f"  flags: {', '.join(flags)}")
    if parts:
        lines.append(f"  counts: {', '.join(parts)}")
    return "\n".join(lines)


def _shellcode_to_card(result) -> str:
    if not isinstance(result, dict) or result.get("skipped") or not result.get("shellcode_ok"):
        return ""
    lines = [f"## shellcode (scdbg, section={result.get('shellcode_section', '?')}, steps={result.get('step_count', 0)})"]
    out = (result.get("scdbg_stdout") or "").strip()
    if out:
        lines.append(f"```\n{out[:1200]}\n```")
    return "\n".join(lines)


def _speakeasy_to_card(result) -> str:
    if not isinstance(result, dict) or result.get("error") or result.get("skipped") or not result.get("speakeasy_ok"):
        return ""
    apis = result.get("api_calls") or []
    events = result.get("key_events") or []
    strs = result.get("strings") or []
    errs = result.get("errors") or []
    runs = result.get("runs") or []
    if not (apis or events or strs or errs or runs):
        return ""
    base = result.get("module_base") or result.get("image_base") or "?"
    ep = result.get("entry_point")
    if ep is None and runs and isinstance(runs[0], dict):
        ep = runs[0].get("start_address") or runs[0].get("start_addr")
    lines = [f"## Speakeasy emulation (base={base}, ep={ep if ep is not None else '?'})"]
    if runs:
        run_parts = []
        for idx, run in enumerate(runs[:5]):
            if not isinstance(run, dict):
                continue
            r_ep = run.get("start_address") or run.get("start_addr") or "?"
            insns = run.get("instruction_count")
            acnt = run.get("api_call_count")
            seg = f"run{idx}(ep={r_ep}"
            if insns is not None:
                seg += f", insns={insns}"
            if acnt is not None:
                seg += f", apis={acnt}"
            seg += ")"
            run_parts.append(seg)
        if run_parts:
            lines.append(f"  runs ({len(runs)}): {', '.join(run_parts)}")
    if apis:
        api_names = [a.get("api_name") if isinstance(a, dict) else str(a) for a in apis[:20]]
        lines.append(f"  apis ({len(apis)}): {', '.join(str(x) for x in api_names if x)}")
    if events:
        lines.append(f"  events ({len(events)}): {', '.join(str(e)[:80] for e in events[:10])}")
    if strs:
        lines.append(f"  strings ({len(strs)}): {', '.join(str(s)[:60] for s in strs[:10])}")
    if errs:
        lines.append(f"  errors ({len(errs)}): {str(errs[0])[:160]}")
    return "\n".join(lines)


def _frida_probe_to_card(result) -> str:
    if not isinstance(result, dict) or result.get("error") or not result.get("frida_available"):
        return ""
    cands = ((result.get("pe_probe") or {}).get("hook_candidates") or [])
    if not cands:
        return ""
    return (
        f"## Frida static probe (v{result.get('frida_version', '?')}, executed=False)\n"
        f"  hook_candidates ({len(cands)}): {', '.join(str(c) for c in cands[:20])}"
    )


def _sql_evidence_to_card(evidence_list, engine_label: str) -> str:
    """Convert a list of Ghidra/IDA SQL evidence dicts → compact card.

    Each evidence entry: {engine, key, label, sql, result, error}
    We group by table, show row counts + a few sample rows for each.
    """
    if not evidence_list:
        return f"## {engine_label} SQL\n  (no SQL queries run)\n"
    lines = [f"## {engine_label} SQL evidence"]
    for ev in evidence_list:
        if not isinstance(ev, dict):
            continue
        label = ev.get("label") or ev.get("key") or "?"
        if ev.get("error"):
            lines.append(f"  {label}: ERROR {str(ev['error'])[:200]}")
            continue
        result = ev.get("result") or {}
        if not isinstance(result, dict):
            lines.append(f"  {label}: no result")
            continue
        rows = result.get("rows") or []
        cols = result.get("columns") or []
        # Get the row count
        total = result.get("row_count")
        if total is None:
            total = len(rows)
        if not rows:
            lines.append(f"  {label} (SQL `{ev.get('sql','')[:80]}`): 0 rows")
            continue
        # Compact: show first 5 rows
        lines.append(f"  {label} ({total} rows):")
        # Column headers
        if cols:
            lines.append(f"    cols: {', '.join(str(c) for c in cols[:8])}")
        for r in rows[:5]:
            if isinstance(r, dict):
                vals = [str(r.get(c, ""))[:80] for c in (cols or list(r.keys()))[:6]]
                lines.append(f"    | {' | '.join(vals)}")
            else:
                lines.append(f"    | {str(r)[:200]}")
        if total > 5:
            lines.append(f"    (and {total - 5} more rows)")
    return "\n".join(lines)


def _sec_detection_evidence(tools_results: dict) -> str:
    """Section 12: Detection rules — YARA + suggestions."""
    yara = tools_results.get("yara") or {}
    matches = yara.get("matches") or []
    lines = []
    if matches:
        lines.append(f"  Active YARA matches ({len(matches)}):")
        for m in matches:
            if isinstance(m, dict):
                rule = m.get("rule", "?")
                lines.append(
                    f"    - {rule} [source: quick_scan/00-tools-raw.json, "
                    f"query_or_table: yara.matches, row_or_rule: {rule}]"
                )
    return "\n".join(lines) if lines else "(no detection rules)"


def _sec_containment_evidence(tools_results: dict) -> str:
    """Section 13: Containment — based on file paths, mutexes, registry."""
    mc = tools_results.get("malcat") or {}
    consts = mc.get("constants") or []
    lines = []
    seen = set()
    for c in consts:
        if not isinstance(c, dict):
            continue
        cat = str(c.get("category", ""))
        cid = str(c.get("id", ""))
        if cid in seen:
            continue
        if cat in ("filename", "path", "service", "registry", "mutex"):
            seen.add(cid)
            lines.append(f"  [{cat}] {cid}")
    return "\n".join(lines) if lines else "(no containment signals)"


def _sec_recommendations_evidence(tools_results: dict) -> str:
    """Section 14: Recommendations — strategic."""
    verdict = tools_results.get("verdict") or {}
    return f"  family: {verdict.get('family_guess', '?')}\n  (recommend prioritized actions for this family)"


# Section specs: name → (description, gather_evidence, requires_llm)
REPORT_SECTION_SPECS = {
    "Executive Summary": (
        "Top-line verdict, confidence, and concise summary; call family a candidate unless independently supported by run evidence.",
        _sec_classification_evidence, True,
    ),
    "1. Sample Identification": (
        "Sample identifiers: sha256, file size, format, type, architecture, hashes.",
        _sec_identity_evidence, True,
    ),
    "2. Classification": (
        "Verdict + family + confidence + agreement + cross-engine notes.",
        _sec_classification_evidence, True,
    ),
    "3. Background & Family Lineage": (
        "State whether run-local evidence supports family lineage. No external "
        "malware-intelligence corpus search is performed by the report stage. "
        "The offline Windows API reference lookup is a separate deep-dive tool. "
        "The optional run-bound VirusTotal/Hybrid "
        "Analysis hash lookup is separate context; use its exact supplied rows if "
        "present, and do not treat provider labels as proof of lineage. Do not "
        "invent prior research, variant lineage, or naming. Quick-triage artifacts "
        "(capa, YARA, FLOSS) belong in Static Analysis.",
        _sec_family_evidence, True,
    ),
    "4. Static Analysis": (
        "PE structure, sections, decompilations, .NET analysis, imports, "
        "signatures; quick-triage artifacts (capa rules, YARA matches, FLOSS "
        "highlights) live here. Explain each artifact: what it is, why it "
        "matters, what behavior it implies.",
        _sec_static_evidence, True,
    ),
    "5. Behavioral Analysis": (
        "Separate run-time observations (including sample-attributed WinRE "
        "telemetry) from static probes, emulation, anomalies, and latent capability. "
        "A static Frida hook-candidate probe is not runtime behavior.",
        _sec_behavioral_evidence, True,
    ),
    "6. Network Analysis & C2": (
        "Separate static URL/domain/IP strings from observed sample-attributed "
        "runtime traffic. A passive VM-wide packet count alone does not establish "
        "sample C2. Do not describe mutexes as network indicators.",
        _sec_network_evidence, True,
    ),
    "7. Capability Assessment": (
        "What the malware can do: encryption, network, persistence, anti-analysis. "
        "Annotate observed-vs-latent where possible.",
        _sec_capability_evidence, True,
    ),
    "8. Attribution": (
        "State actor, campaign, and origin as unknown unless direct, independent "
        "run-local evidence establishes a linkage. A candidate family or language "
        "is not attribution.",
        _sec_attribution_evidence, True,
    ),
    "9. Indicators of Compromise": (
        "All IOCs: hashes, IPs, URLs, mutexes, registry keys, file paths.",
        _sec_iocs_evidence, True,
    ),
    "10. Detection Rules": (
        "Query-first detection: Sigma/Snort/KQL where possible + YARA rules "
        "that match. Detection content lives at the end with IoCs.",
        _sec_detection_evidence, True,
    ),
    "11. MITRE ATT&CK Mapping": (
        "Specific MITRE ATT&CK techniques observed (T-codes with rule names), "
        "tabulated at the end near detection content.",
        _sec_attack_evidence, True,
    ),
    "12. Containment, Eradication, Recovery": (
        "IR steps based on observed file paths, mutexes, registry keys, services.",
        _sec_containment_evidence, True,
    ),
    "13. Recommendations": (
        "Recommendations derived from observed capabilities and evidence gaps; "
        "do not tailor advice to an unconfirmed family or actor.",
        _sec_recommendations_evidence, True,
    ),
    "14. Appendix A: Evidence Trail": (
        "Selected evidence for transparency: how each claim maps to evidence "
        "(engine + artifact). No LLM call needed.",
        lambda x: "", False,
    ),
    "15. Appendix B: Module Inventory": (
        "Structured module/function inventory: addresses, names, roles.",
        lambda x: "", False,
    ),
    "16. Author + Sign-off": (
        "Metadata: timestamps, analyst, model, sources. No LLM call needed.",
        lambda x: "", False,
    ),
}


class EvidenceAssembler:
    """Orchestrate tool outputs into a token-budgeted evidence pack.

    Each tool has a `to_card(result)` that produces a compact representation.
    This class calls them in priority order until the budget is exhausted and
    records every missing or over-budget tool card in the rendered pack.
    """

    TOOL_CARDS = {
        "malcat": _malcat_to_card,
        "diec": _diec_to_card,
        "lief": _lief_to_card,
        "capa": _capa_to_card,
        "pe_imports": _pe_imports_to_card,
        "yara": _yara_to_card,
        "floss": _floss_to_card,
        "upx": _upx_to_card,
        "xor": _xor_to_card,
        "findcrypt": _findcrypt_to_card,
        "olevba": _olevba_to_card,
        "peepdf": _peepdf_to_card,
        "pdfid": _pdfid_to_card,
        "dotnet": _dotnet_to_card,
        "ilspy": _ilspy_to_card,
        "goresym": _goresym_to_card,
        "rift": _rift_to_card,
        "pycdc": _pycdc_to_card,
        "elf": _elf_to_card,
        "shellcode": _shellcode_to_card,
        "speakeasy": _speakeasy_to_card,
        "frida_probe": _frida_probe_to_card,
        "r2": _r2_to_card,
        "revai_tools_sec": _revai_tools_to_card("revai_tools_sec"),
        "revai_tools_sinks": _revai_tools_to_card("revai_tools_sinks"),
        "revai_tools_audit": _revai_tools_to_card("revai_tools_audit"),
        "revai_tools_iocs": _revai_tools_to_card("revai_tools_iocs"),
    }

    # Priority order: compact metadata & high-signal static evidence first.
    PRIORITY = (
        "diec", "lief", "goresym", "rift", "elf", "pdfid",
        "malcat", "capa", "pe_imports", "yara", "floss", "findcrypt",
        "dotnet", "ilspy", "pycdc", "speakeasy", "shellcode", "frida_probe",
        "r2", "upx", "xor", "olevba", "peepdf",
        "revai_tools_sec", "revai_tools_sinks", "revai_tools_audit", "revai_tools_iocs",
    )

    def __init__(self, budget_chars: int = 50000):
        self.budget = budget_chars
        self.used = 0
        self.cards = []
        self.not_supplied: dict[str, str] = {}
        self.omitted: list[dict[str, Any]] = []

    def note_missing(self, tool: str, reason: str) -> None:
        """Record why a known tool has no card in this stage prompt."""
        if tool in self.TOOL_CARDS:
            self.not_supplied[tool] = str(reason)

    def add(self, tool: str, result, force: bool = False) -> bool:
        """Add a tool's card if it fits in the budget. Returns True if added."""
        if tool not in self.TOOL_CARDS:
            return False
        if result is None:
            self.note_missing(tool, "the stage supplied a null result")
            return False
        if (
            isinstance(result, dict)
            and result.get("skipped")
            and str(result.get("reason") or "").startswith("not_applicable")
        ):
            self.not_supplied.pop(tool, None)
            return False
        card = self.TOOL_CARDS[tool](result)
        if not card:
            self.note_missing(tool, "the evidence-card renderer returned no content")
            return False
        if not force and self.used + len(card) > self.budget:
            self.omitted.append({
                "tool": tool,
                "card_chars": len(card),
                "card_sha256": hashlib.sha256(card.encode("utf-8")).hexdigest(),
                "reason": "evidence-pack character budget would be exceeded",
            })
            return False
        self.cards.append((tool, card))
        self.used += len(card)
        self.not_supplied.pop(tool, None)
        return True

    def render(self, header: str = "## Tool evidence (signal-prioritized)") -> str:
        if not self.cards:
            return f"{header}\n  (no tool results)\n"
        out = [header]
        for tool, card in self.cards:
            out.append("")
            out.append(card)
        out.append("")
        if self.not_supplied or self.omitted:
            out.append("## Evidence not included in this prompt")
            out.append("The items below were not available to the model as evidence. "
                       "Their absence from this prompt is not evidence that the "
                       "sample lacks the behavior or artifact.")
            for tool, reason in sorted(self.not_supplied.items()):
                out.append(f"- `{tool}`: {reason}.")
            for row in self.omitted:
                out.append(
                    f"- `{row['tool']}`: complete evidence card omitted to stay "
                    f"within budget ({row['card_chars']} characters; "
                    f"SHA-256 `{row['card_sha256']}`)."
                )
            out.append("")
        out.append(f"<!-- evidence_assembler: used {self.used}/{self.budget} chars across {len(self.cards)} tools -->")
        return "\n".join(out)


def package_stage_evidence(
    stage: str,
    tools: dict | None = None,
    *,
    budget_chars: int = 50000,
    sha: str = "",
    persist: bool = True,
    sample_format: str = "",
    only_supplied_missing: bool = False,
) -> str:
    """Ranked stage-tagged tool evidence pack (no KB passages).

    Builds an EvidenceAssembler card set with provenance header
    ``<!-- stage: <stage> -->``. Optionally persists under
    ``logs/<sha>/<stage>/evidence-pack.md``.
    """
    tools = tools or {}
    fmt = str(sample_format or tools.get("_format") or "").strip().lower()
    _fmt_applies = None
    if fmt and fmt != "unknown":
        try:
            from v2_lib import tool_applies_to_format as _fmt_applies  # type: ignore[no-redef]
        except Exception:
            try:
                from revai.core.tool_manifest import tool_applies_to_format as _fmt_applies  # type: ignore[no-redef]
            except Exception:
                _fmt_applies = None
    asm = EvidenceAssembler(budget_chars=budget_chars)
    for tool in EvidenceAssembler.PRIORITY:
        if tool in tools:
            asm.add(tool, tools.get(tool))
        else:
            if only_supplied_missing:
                continue
            manifest_key = "r2_decomp" if tool == "r2" else tool
            if _fmt_applies is not None and not _fmt_applies(manifest_key, fmt):
                continue
            asm.note_missing(tool, "the stage did not supply a result")
    # Include any extra known cards not in PRIORITY order
    for tool, result in tools.items():
        if tool in EvidenceAssembler.TOOL_CARDS and tool not in {t for t, _ in asm.cards}:
            asm.add(tool, result)
    header = (
        f"## Tool evidence (stage={stage}, signal-prioritized)\n"
        f"<!-- stage: {stage} | sha={sha[:16] if sha else '-'} | "
        f"packaging=v6.2 -->"
    )
    pack = asm.render(header=header)
    if persist and sha:
        stage_dir = case_dir(sha) / stage
        stage_dir.mkdir(parents=True, exist_ok=True)
        (stage_dir / "evidence-pack.md").write_text(pack, encoding="utf-8")
    return pack
