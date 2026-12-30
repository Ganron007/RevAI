#!/usr/bin/env python3
"""report_quality.py — hard quality gates for publish / section / orchestrator.

GREEN means: LLM-authored analyst narrative, all required headings present,
no stub-only sections, no deterministic_fallback* sources.

rc==0 alone is NEVER sufficient.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import unicodedata
from pathlib import Path
from typing import Any

if __package__ and __package__.startswith("revai"):
    from revai.citation_syntax import (
        has_citation_locator,
        is_disassembly_listing_line,
        is_tool_output_leak_line,
        parse_citation_annotations,
        strip_citation_annotations,
    )
    from revai.report_schema import is_non_factual_markdown_line
    from revai.quality import ioc_verify as _ioc_verify
    from revai.quality.ioc_verify import *  # noqa: F401,F403
else:
    from citation_syntax import (
        has_citation_locator,
        is_disassembly_listing_line,
        is_tool_output_leak_line,
        parse_citation_annotations,
        strip_citation_annotations,
    )
    from report_schema import is_non_factual_markdown_line
    from quality import ioc_verify as _ioc_verify
    from quality.ioc_verify import *  # noqa: F401,F403
for _k, _v in vars(_ioc_verify).items():
    if not _k.startswith("__"):
        globals().setdefault(_k, _v)
del _k, _v

# Stub / pointer prose that means the LLM narrative was discarded
_STUB_PATTERNS = (
    r"see\s+\*\*malcat",
    r"see\s+\*\*capa",
    r"see\s+\*\*radare2",
    r"see\s+\*\*yara",
    r"see\s+\*\*speakeasy",
    r"see\s+appendix",
    r"see\s+.*in the appendix",
    r"copy those tables for review",
    r"full structured evidence pack is appended",
    r"evidence-first deterministic path",
)

# RevAI: Malcat is optional — its evidence lives inside Static Analysis /
# Appendix A (Tool Evidence Trail), so no section is malcat-exclusive anymore.
_MALCAT_OPTIONAL_SECTIONS = frozenset()
_MALCAT_INSTALLED = Path("/opt/malcat/bin/malcat.mcp.py").is_file()

_FALLBACK_SOURCES = (
    "deterministic_fallback",
    "deterministic_fallback_after_incomplete_llm",
)

# Acceptable LLM / salvage sources that still require body quality
_OK_SOURCES = (
    "llm_judge",
    "llm_raw_markdown",
    # RC-57 (2026-11-07): the v3 sectionwise publisher's honest label for a
    # report where SOME sections failed. The content IS model-authored; the
    # failed sections are counted by the missing/stub checks. Rejecting the
    # label here reddened the whole v3 report on a technicality the RC-43
    # carry could not rescue (missing/stubs empty in exactly that shape).
    "partial_llm_judge",
    "section_publisher",
)


def normalize_heading_text(s: str) -> str:
    """NFKC + curly quotes/apostrophes → ASCII for heading matching."""
    if not s:
        return ""
    t = unicodedata.normalize("NFKC", s)
    for a, b in (
        ("\\'", "'"),  # \' (LLM-escaped apostrophe, e.g. "Don\'t")
        ('\\"', '"'),  # \" (LLM-escaped quote)
        ("\u2019", "'"),  # ’
        ("\u2018", "'"),  # ‘
        ("\u2032", "'"),  # ′
        ("\u201c", '"'),  # “
        ("\u201d", '"'),  # ”
        ("\u00b4", "'"),  # ´
        ("\u0060", "'"),  # `
        ("\u2013", "-"),  # –
        ("\u2014", "-"),  # —
    ):
        t = t.replace(a, b)
    return t


def heading_present(md: str, section: str) -> bool:
    """True if an exact Markdown heading exists outside a fenced code block."""
    wanted = _section_heading_key(section)
    return any(
        _section_heading_key(title) == wanted
        for _, title in _markdown_heading_lines(md or "")
    )


def missing_sections(md: str, required: list[str]) -> list[str]:
    return [s for s in required if not heading_present(md, s)]


def ensure_section_heading(markdown: str, title: str) -> str:
    """Make the known section title deterministic while preserving its body.

    Section publishers already know which report section a response belongs
    to. If the model omits or changes that heading, prefix the canonical title
    instead of discarding otherwise useful evidence-grounded content.
    """
    text = str(markdown or "").strip()
    if not missing_sections(text, [title]):
        return text
    prefix = f"## {title}"
    return f"{prefix}\n\n{text}" if text else f"{prefix}\n"


def _section_bodies(md: str, required: list[str]) -> dict[str, str]:
    """Split markdown at exact required headings; return each section body.

    Do not search for titles in arbitrary prose. A narrative commonly mentions
    a later section (for example, "see What We Don't Know below"); treating
    that mention as a boundary truncates the real section and can turn a
    substantive report into a false stub.
    """
    norm_md = normalize_heading_text(md)
    bodies: dict[str, str] = {s: "" for s in required}
    wanted: dict[str, str] = {}
    for section in required:
        key = _section_heading_key(section)
        if key:
            wanted.setdefault(key, section)

    # A section boundary must be an exact Markdown heading outside fenced
    # code. This avoids references inside prose, tables, evidence quotes, or
    # code examples making a missing section appear present.
    positions: list[tuple[int, str]] = []
    for offset, title in _markdown_heading_lines(norm_md):
        section = wanted.get(_section_heading_key(title))
        if section is not None:
            positions.append((offset, section))

    # If a required heading appears more than once, the first occurrence owns
    # its body. Duplicates remain visible to other report-quality checks.
    unique_positions: list[tuple[int, str]] = []
    seen: set[str] = set()
    for position, section in positions:
        if section not in seen:
            unique_positions.append((position, section))
            seen.add(section)
    unique_positions.sort(key=lambda item: item[0])

    for i, (start, name) in enumerate(unique_positions):
        end = unique_positions[i + 1][0] if i + 1 < len(unique_positions) else len(norm_md)
        bodies[name] = norm_md[start:end]
    return bodies


def _markdown_heading_lines(md: str):
    """Yield (offset, title) pairs for Markdown headings outside fenced code."""
    offset = 0
    fence_char: str | None = None
    fence_len = 0
    for line in (md or "").splitlines(keepends=True):
        bare = line.rstrip("\r\n")
        fence = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", bare)
        if fence:
            marker = fence.group(1)
            if fence_char is None:
                fence_char, fence_len = marker[0], len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len and not fence.group(2).strip():
                fence_char, fence_len = None, 0
            offset += len(line)
            continue
        if fence_char is None:
            match = re.match(r"^ {0,3}#{1,6}\s+(.+?)\s*#*\s*$", bare)
            if match:
                yield offset, match.group(1)
        offset += len(line)


def _section_heading_key(title: str) -> str:
    """Canonicalize a Markdown heading for exact required-title matching."""
    value = normalize_heading_text(title).strip()
    value = re.sub(r"[*_`~]", "", value)
    value = re.sub(r"^\d+\s*\.\s*", "", value)
    value = re.sub(r"\s+", " ", value)
    return value.casefold()


def _report_narrative_body(markdown: str) -> str:
    """Return the report prose before its structured evidence/appendix area.

    Numbered headings such as ``## 12. Appendix A: Tool Evidence Trail`` are
    common in generated reports. The former prefix-only check missed those and
    counted evidence-trail material as analyst narrative.
    """
    text = markdown or ""
    for offset, title in _markdown_heading_lines(text):
        normalized = normalize_heading_text(title).strip()
        normalized = re.sub(r"^\d+(?:\.\d+)*[.)]?\s*", "", normalized)
        normalized = re.sub(r"[*_`~]", "", normalized).strip().lower()
        if normalized.startswith((
            "structured evidence",
            "evidence pack",
            "appendix",
            "appendices",
            "capability coverage",
            "behavioural model",
        )):
            return text[:offset]
    return text


def stub_sections(md: str, required: list[str], *, min_body_chars: int = 180) -> list[str]:
    """Sections whose body is pointer-stub or too short (excluding short-by-nature)."""
    bodies = _section_bodies(md, required)
    stub_re = re.compile("|".join(_STUB_PATTERNS), re.I)
    bad: list[str] = []
    for s in required:
        low = s.lower()
        # Short-by-nature / env notes — do not treat as narrative stubs
        if (
            low.startswith("12.")
            or "appendix" in low
            or "author" in low
            or "sign-off" in low
            or "signoff" in low
        ):
            continue
        body = bodies.get(s) or ""
        # strip the heading line itself
        lines = body.splitlines()
        content = "\n".join(lines[1:] if lines else []).strip()
        if len(content) < min_body_chars:
            bad.append(s)
            continue
        # If body is mostly a "see appendix" pointer
        if stub_re.search(content) and len(content) < 600:
            bad.append(s)
    return bad


def source_is_fallback(source: str | None) -> bool:
    s = (source or "").strip().lower()
    return any(s == f or s.startswith(f) for f in _FALLBACK_SOURCES)


def source_is_llm_ok(source: str | None) -> bool:
    s = (source or "").strip().lower()
    if source_is_fallback(s):
        return False
    if not s:
        return False
    return s in _OK_SOURCES or s.startswith("llm_")


REPORT_STYLE_CONTRACT = """REPORT STYLE CONTRACT (mandatory — expert-report conventions):
1. QUOTE-THEN-TRANSLATE: every code/string/table artifact is introduced with a
   sentence, then interpreted: what it does, why it matters, what behavior it
   implies. NEVER dump an artifact with no surrounding explanation.
2. OBSERVATION -> IMPLICATION: claims follow "we observed X, which indicates Y
   because Z" — evidence first, then its meaning.
3. OBSERVED vs LATENT: annotate capabilities as actually-observed or
   present-but-unused; never present latent capability as observed behavior.
4. INFERENCE FLAGGED AS INFERENCE: hedged conclusions use 'likely', 'possibly',
   'appears', 'we assess' — never assert unproven inference as fact.
5. EVIDENCE TRACEABILITY: every claim carries (source: <engine>) — a reader
   must be able to walk any statement back to a tool result. Attach the source
   to each claim sentence or evidence-table row; a citation elsewhere in the
   paragraph or a reference to another report section does not ground it.
6. CONFIDENCE & UNKNOWNS: state explicitly what we don't know and why (tool
   absent, packed, no runtime trigger). Unknowns live in their own
   section/paragraph with reasoning.
7. NARRATIVE FLOW: modules/components are walked through in execution order,
   each with an explanation paragraph, not a wall of evidence.
8. READER TEST: a reader with no prior context must be able to follow the
   analysis from verdict to evidence without asking the model for clarification.
9. DYNAMIC-ANALYSIS HONESTY (2026-08-12): if Speakeasy/Frida tools RAN — even
   with zero recorded events — say that they ran and what they recorded.
   NEVER write "no dynamic analysis was performed" when the tools executed;
   the honest phrasing is "dynamic analysis ran and observed no runtime
   events" (zero calls is a finding about anti-analysis, not a non-attempt).
10. ENTROPY UNITS (2026-08-12): entropy figures must be whole-file Shannon
    entropy in bits/byte (0-8); per-section values must name the section.
    Never present an unlabeled tool metric (e.g. Malcat's raw entropy field)
    as the file's entropy — it is a different measurement.
"""

VERDICT_CALIBRATION_CONTRACT = """VERDICT CALIBRATION (mandatory — keygenme false-positive fix, 2026-08-07):
1. Obfuscation / packing / protection / high entropy / custom VMs / encoders are
   NEUTRAL signals. They appear identically in benign software (crackmes,
   keygens, games, commercial protectors). NEVER conclude 'malicious' from them
   alone.
2. MALICIOUS requires behavioral-INTENT evidence: file destruction/encryption
   of user data, C2/beaconing, persistence, credential theft, defense
   impairment (AV/AMSI/ETW disabling), lateral movement, or data exfiltration.
3. A sample whose only signals are protection/obfuscation is at most
   SUSPICIOUS — an analyst would want more, but the binary itself shows no
   hostile behavior.
4. ELF awareness: statically-linked ELF binaries have NO import table by
   definition — zero imports is normal, not packing evidence.
5. ARCHITECTURE GROUNDING: derive the architecture from the file header
   (file_type); never assert an architecture you did not verify (e.g. do not
   call an x86-64 ELF 'AARCH64').
6. When in doubt between malicious and suspicious on protection-only evidence,
   choose suspicious and say why in the report.
7. CITATIONS APPLY TO EVERY VERDICT: even a suspicious or clean verdict must
   cite the evidence behind each claim (source: engine). A low-signal sample
   still gets a report with its (few) findings cited — never a citation-free
   report.
8. DO NOT OVER-CALIBRATE REAL MALWARE (vidar finding, 2026-08-07): calibration
   caps obfuscation-only samples. It does NOT excuse samples whose tools fire
   BEHAVIORAL signals — token/credential manipulation (win_token, lsass, token
   APIs), screen capture (screenshot), privilege escalation (escalate_priv),
   registry manipulation, anti-debug, process injection, C2 strings. When YARA
   or capa report such behavioral rules, those are behavioral-intent evidence —
   do NOT wave them off as 'generic' or 'neutral protection'. A dual-use
   branding (NSudo, Lync, AnyDesk, TeamViewer) is MASQUERADE unless the tool
   evidence proves the exact legitimate build; 'the filename suffix reflects
   collection context' is a hypothesis you must not treat as a finding.
"""


def count_table_orphans(md: str) -> int:
    """Count dump-style orphan tables by the quality gate's own rule.

    A table block immediately followed by another table (no prose between),
    or a table at end-of-text with no interpretation, counts as one orphan.
    Table -> heading is legitimate (a section may end with a summary table).
    Shared with the orphan-table repair pass (RC-32) so the gate and the
    repair can never drift apart.
    """
    lines_n = list((md or "").splitlines())
    in_table = False
    table_ends = []
    for i, l in enumerate(lines_n):
        if l.lstrip().startswith("|"):
            if not in_table:
                in_table = True
            continue
        if in_table:
            in_table = False
            table_ends.append(i)
    orphan = 0
    for i in table_ends:
        nxt = ""
        for j in range(i, min(i + 40, len(lines_n))):
            l = lines_n[j].strip()
            if not l:
                continue
            nxt = l
            break
        if not nxt:
            orphan += 1  # table at EOF with no following interpretation
            continue
        # Table immediately followed by another table with no prose between
        # = dump-style orphan. Table -> heading is legitimate (a section
        # may end with a summary table).
        if nxt.startswith("|"):
            orphan += 1
    return orphan


def evaluate_report_markdown(
    md: str,
    *,
    required_sections: list[str],
    source: str | None = None,
    min_total_chars: int = 4000,
    label: str = "report",
    evidence_root: Path | None = None,
    verdict_lock: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Hard gate for one report markdown (+ optional source from JSON meta)."""
    missing = missing_sections(md, required_sections)
    stubs = stub_sections(md, required_sections) if not missing else []
    # RevAI: soften Malcat-dependent stubs when Malcat is not installed.
    if not _MALCAT_INSTALLED and stubs:
        stubs = [s for s in stubs if s not in _MALCAT_OPTIONAL_SECTIONS]
    issues: list[str] = []
    if source_is_fallback(source):
        issues.append(f"{label}:source_fallback:{source}")
    elif source is not None and not source_is_llm_ok(source):
        issues.append(f"{label}:source_not_llm:{source}")
    if missing:
        issues.append(f"{label}:missing_sections:{missing}")
    if stubs:
        issues.append(f"{label}:stub_sections:{stubs}")
    if len(md or "") < min_total_chars:
        issues.append(f"{label}:too_short:{len(md or '')}<{min_total_chars}")
    if verdict_lock is not None and not verdict_lock.get("ok", False):
        issues.append(
            f"{label}:verdict_lock_conflict:"
            f"{verdict_lock.get('reason') or 'publish claim contradicts upstream'}"
        )
    # Deterministic salvage markers in body
    low = normalize_heading_text(md or "").lower()
    if "evidence-first deterministic path" in low or "deterministic fallback" in low:
        issues.append(f"{label}:deterministic_body_marker")

    # --- Report-style gates (LLM sources only; deterministic fallbacks are
    # exempt — they are salvage, not authored prose). Style is evaluated on
    # the NARRATIVE body only: material after the appendix/evidence marker is
    # evaluated as evidence material, not prose. It may be selected or summarized
    # and must not be described as a complete verbatim copy of tool output.
    style: dict[str, Any] = {}
    if md and not source_is_fallback(source):
        style_md = _report_narrative_body(md)
        style["byline_ok"] = "revai provenance" in (style_md or "").lower()
        # Count the same balanced citation annotations the source resolver
        # consumes. Literal substring counts drifted from accepted syntax
        # (square-bracket annotations and metadata-only table cells), making
        # the displayed coverage number disagree with the claim gate.
        style["citation_count"] = len(parse_citation_annotations(style_md or ""))
        uncited_claims = _uncited_report_claims(style_md or "")
        style["uncited_claim_count"] = len(uncited_claims)
        style["uncited_claim_examples"] = uncited_claims[:8]
        style["claim_citations_ok"] = not uncited_claims
        content = [l for l in (style_md or "").splitlines() if l.strip()]
        in_fence = False
        prose = 0
        table = 0
        prose_chars = 0
        table_chars = 0
        for l in content:
            if l.lstrip().startswith("```"):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            if l.lstrip().startswith("|"):
                table += 1
                table_chars += len(l.rstrip())
                continue
            if l.lstrip().startswith("#"):
                continue  # headings are structure, not prose
            prose += 1
            prose_chars += len(l.rstrip())
        total = max(1, prose + table)
        total_chars = max(1, prose_chars + table_chars)
        style["prose_ratio"] = round(prose / total, 2)  # per line (legacy)
        style["prose_ratio_chars"] = round(prose_chars / total_chars, 3)
        # Last-resort backstop only: pure dumps run 0-5% prose; table-heavy but
        # interpreted narratives run 15-30%. Precise gates (orphan_tables,
        # bare_fences) carry the real detection weight.
        # Measured by CHARACTER volume: markdown paragraphs are single long
        # lines while tables are one line per row, so a line-based ratio
        # mis-flags table-heavy but well-explained reports (rehearsal
        # 2026-09-21: master v2 = 0.14 per line but 0.41 per char, 27 long
        # paragraphs, 0 orphan tables).
        min_ratio = 0.15
        style["min_prose_ratio"] = min_ratio
        style["dump_style"] = prose_chars / total_chars < min_ratio
        # Table-orphan check: a table block with NO interpretation paragraph
        # after it (before the next table or heading) is a dump-style orphan.
        # This is the precise signal — global ratio alone is too blunt for
        # table-heavy technical reports (IATs, IOC tables are legitimate).
        orphan = count_table_orphans(style_md)
        style["table_orphans"] = orphan
        style["tables_ok"] = orphan <= 2
        idxs = [i for i, l in enumerate(content) if l.lstrip().startswith("```")]
        bare = 0
        for a, b in zip(idxs, idxs[1:]):
            between = " ".join(content[a + 1 : b])
            # Only flag LARGE bare dumps: both fence blocks substantial
            # (>=4 lines each) and little prose between them. Small snippets
            # with an intro/outro sentence are legitimate.
            if len(between.strip()) < 60 and (b - a - 1) >= 8:
                bare += 1
        style["bare_fence_pairs"] = bare
        style["bare_fences_ok"] = bare <= 2
        min_cites = 8 if "technical" in label else 3
        style["min_citations"] = min_cites
        style["citation_coverage_ok"] = style["citation_count"] >= min_cites
        if not style["byline_ok"]:
            issues.append(f"{label}:no_byline")
        if style["dump_style"]:
            issues.append(
                f"{label}:dump_style:prose_ratio_chars="
                f"{style.get('prose_ratio_chars')}<{min_ratio} "
                f"(per-line {style['prose_ratio']})"
            )
        if not style["tables_ok"]:
            issues.append(f"{label}:orphan_tables:{orphan}")
        if not style["bare_fences_ok"]:
            issues.append(f"{label}:bare_fences:{bare}")
        if not style["citation_coverage_ok"]:
            issues.append(
                f"{label}:low_citations:{style['citation_count']}<{min_cites}"
            )
        if not style["claim_citations_ok"]:
            issues.append(
                f"{label}:uncited_claims:{style['uncited_claim_count']}"
            )
    ioc_verification: dict[str, Any] | None = None
    if evidence_root is not None:
        try:
            evidence_text, evidence_files = collect_evidence_text(Path(evidence_root))
            # RC-38: the attested iocs.json values, rendered exactly as the
            # deterministic IoC section renders them, are part of the
            # verification corpus (extractor output = tool evidence).
            evidence_text = (evidence_text + "\n"
                             + _iocs_rendered_evidence(Path(evidence_root)))
            ioc_verification = verify_claimed_iocs(
                md or "", evidence_text,
                metadata_hashes=_report_metadata_hashes(Path(evidence_root)),
            )
            ioc_verification["evidence_files"] = evidence_files
            if not evidence_files:
                issues.append(f"{label}:evidence_corpus_missing")
            ioc_issue = _ioc_factcheck_issue(ioc_verification)
            if ioc_issue:
                issues.append(f"{label}:{ioc_issue}")
        except Exception as exc:
            ioc_verification = {
                "error": f"{type(exc).__name__}: {exc}",
            }
            issues.append(f"{label}:ioc_factcheck_error:{type(exc).__name__}")
    ok = not issues
    return {
        "ok": ok,
        "label": label,
        "source": source,
        "chars": len(md or ""),
        "missing_sections": missing,
        "stub_sections": stubs,
        "style": style,
        "claimed_ioc_verification": ioc_verification,
        "issues": issues,
    }


_DYN_NEGATION_RE = re.compile(
    r"\bno\b.{0,140}\b(?:dynamic[- ]analysis(?:\s+tool)?|dynamic execution|"
    r"sandbox (?:analysis|execution))\b.{0,140}\b(?:performed|conducted|run|"
    r"invoked|executed|present|available|captured|collected)\b"
    r"|\b(?:dynamic[- ]analysis|dynamic execution)\b.{0,45}\b"
    r"(?:was|were|is|are)\s+not\s+(?:performed|conducted|run|invoked|"
    r"executed|present|available|captured|collected)\b",
    re.IGNORECASE,
)

# Explicit double-negation wording is affirmative: "it is not the case that no
# dynamic analysis was performed" means some dynamic analysis did run. Remove
# only that complete clause before checking for a blanket execution denial.
_DYN_NEGATED_NEGATION_RE = re.compile(
    r"\bit(?:'s| is| was)\s+not\s+the\s+case\s+that\s+"
    r"(?:there\s+(?:was|is)\s+)?no\s+"
    r"(?:dynamic[- ]analysis(?:\s+tool)?|dynamic execution|"
    r"sandbox (?:analysis|execution))\b.{0,100}\b"
    r"(?:performed|conducted|run|invoked|executed|present|available|"
    r"captured|collected)\b",
    re.IGNORECASE,
)

_DYN_META_NEGATION_RE = re.compile(
    r"\b(?:does\s+not|doesn't|do\s+not|don't|did\s+not|didn't)\s+"
    r"(?:mean|imply|indicate|establish|show)\s+(?:that\s+)?"
    r"(?:there\s+is\s+)?no\s+(?:dynamic[- ]analysis(?:\s+tool)?|"
    r"dynamic execution|sandbox (?:analysis|execution))\b.{0,100}\b"
    r"(?:performed|conducted|run|invoked|executed|present|available|"
    r"captured|collected)\b",
    re.IGNORECASE,
)

_DYN_META_AFFIRMATION_RE = re.compile(
    # "No dynamic analysis was skipped" is a double negative that affirms the
    # stages ran. Remove only that meta-clause before checking for a component
    # denial later in the same sentence.
    r"\bno\s+(?:dynamic[- ]analysis(?:\s+tool)?|dynamic execution|"
    r"sandbox (?:analysis|execution))\s+(?:was|were|is|are)\s+"
    r"(?:skipped|omitted|missed)\b",
    re.IGNORECASE,
)

_DYN_INNER_PAYLOAD_GAP_RE = re.compile(
    r"\bno\b[^\n.!?;,]{0,80}\b(?:dynamic|sandbox)\s+"
    r"(?:analysis|execution|detonation)\b[^\n.!?;,]{0,100}\b(?:of|for)\s+"
    r"(?:the\s+)?(?:inner|embedded)\s+(?:pe|payload)\b"
    r"(?:[^\n.!?;,]{0,100}\b(?:performed|conducted|run|executed|available|"
    r"present|captured|collected|in this run)\b)?"
    r"|\b(?:dynamic|sandbox)\s+(?:analysis|execution|detonation)\b"
    r"[^\n.!?;,]{0,70}\b(?:of|for)\s+(?:the\s+)?(?:inner|embedded)\s+"
    r"(?:pe|payload)\b[^\n.!?;,]{0,45}\b(?:was|were|is|are)\s+not\s+"
    r"(?:performed|conducted|run|executed|available|present)\b"
    r"|\b(?:inner|embedded)\s+(?:pe|payload)\b[^\n.!?;,]{0,70}\b"
    r"(?:was|were|is|are)\s+not\s+(?:dynamically\s+)?"
    r"(?:executed|detonated|run)\b",
    re.IGNORECASE,
)

_DYN_FRIDA_NEGATION_RE = re.compile(
    r"\bno\b.{0,80}\bfrida\b.{0,100}\b(?:trace|session|instrumentation|"
    r"runtime events?)\b.{0,55}\b(?:present|performed|invoked|run|executed|"
    r"recorded|captured)\b"
    r"|\bfrida\b.{0,55}\b(?:trace|session|instrumentation|runtime events?)\b"
    r".{0,45}\b(?:was|were|is|are)\s+not\s+"
    r"(?:present|performed|invoked|run|executed|recorded|captured|"
    r"observed|available)\b"
    r"|\bneither\b.{0,70}\bfrida\b.{0,55}\b(?:was|were|is|are)\s+"
    r"(?:not\s+)?(?:performed|invoked|run|executed|recorded|captured)\b"
    r"|\b(?:frida|both tools?)\b.{0,45}\b(?:recorded|captured|observed|"
    r"produced|returned|generated|yielded|had)\s+(?:zero|0|no)\s+"
    r"(?:runtime\s+)?events?\b"
    r"|\bfrida\s*[:\-]\s*(?:zero|0|no)\s+(?:runtime\s+)?events?\b",
    re.IGNORECASE,
)

_DYN_WINRE_NEGATION_RE = re.compile(
    # Bind the negation to the WinRE execution noun. A sentence may begin
    # "No dynamic behaviour has been asserted beyond what the WinRE
    # detonation ... recorded"; a broad `no ... winre ... recorded` pattern
    # mistakes that scope limitation for a denial that detonation occurred.
    r"\bno\s+(?:(?:the\s+)?winre(?:'s)?\s+)?(?:sample\s+)?"
    r"(?:detonation|sample execution|runtime execution|runtime run)\b"
    r".{0,80}\b(?:performed|conducted|run|invoked|executed|occurred|"
    r"completed|present|captured|recorded)\b"
    r"|\bwinre\b.{0,55}\b(?:detonation|sample execution|runtime execution|"
    r"runtime run)\b.{0,45}\b(?:(?:was|were|is|are)\s+not\s+"
    r"(?:performed|conducted|run|invoked|executed|occurred|completed|"
    r"captured|recorded)|did\s+not\s+(?:run|occur|happen|complete))\b",
    re.IGNORECASE,
)

_DYN_PCAP_NEGATION_RE = re.compile(
    r"\bno\s+(?:network traffic capture(?:\s*\(pcap\))?|packet capture|"
    r"pcap(?:ng)?(?:\s+file)?)\b.{0,55}\b"
    r"(?:present|collected|captured|recorded|exists)\b"
    r"|\b(?:pcap|packet capture|network traffic capture)\b.{0,45}\b"
    r"(?:(?:was|were|is|are)\s+not\s+"
    r"(?:present|collected|captured|recorded)|does\s+not\s+exist)\b",
    re.IGNORECASE,
)

_DYN_EXECUTED_RE = re.compile(
    r"(?:the dynamic (?:runs?|analysis) (?:executed|completed|ran|was performed))"
    r"|(?:dynamic analysis (?:was|were) (?:performed|conducted|run))"
    r"|(?:sandbox (?:execution|run|runs?) .{0,30}(?:executed|ran|invoked|completed))"
    r"|(?:frida .{0,40}(?:instrumentation|trace|hook) .{0,30}"
    r"(?:was|were|invoked|ran|executed|recorded))"
    r"|(?:emulation (?:oracle )?(?:completed|succeeded|executed|ran|produced a trace))"
    r"|(?:(?:winre|flare[- ]?vm)[^\n.]{0,50}(?:detonation ran|sample launch confirmed|"
    r"confirmed sample launch|sample launched|launch confirmed))"
    r"|(?:sample (?:was )?launched[^\n.]{0,35}(?:winre|flare[- ]?vm))"
    r"|(?:both invoked during)",
    re.IGNORECASE,
)

#: RC-05: claims that attribute EXECUTION or OBSERVED BEHAVIOUR to the SAMPLE.
#: These are fabrications whenever `any_dynamic_performed` is false, whatever
#: the component statuses say -- the engine may have been invoked, but that
#: never makes the sample executed. Kept to prose shapes (articles, subjects,
#: counts) so honest table cells like "| Sample executed | no |" do not match;
#: the after-match negation window also tolerates a leading table pipe now.
_DYN_SAMPLE_EXECUTED_RE = re.compile(
    r"(?:\bthe\s+(?:sample|specimen|binary|executable|malware)\s+"
    r"(?:was\s+|is\s+)?(?:executed|run|ran|launched|detonated))"
    r"|(?:\b(?:we|this\s+analysis|the\s+pipeline|the\s+orchestrator)\s+"
    r"(?:executed|ran|launched|detonated)\s+the\s+(?:sample|specimen|binary))"
    r"|(?:\bsample\s+launch\s+(?:was\s+)?confirmed)"
    r"|(?:\b(?:runtime|dynamic|behavioral|behavioural)\s+"
    r"(?:behaviou?r|events?|activity|traces?)\s+(?:was|were)\s+"
    r"(?:observed|recorded|captured|collected))"
    r"|(?:\bdetonation\s+(?:of\s+the\s+)?(?:sample|specimen)\s+"
    r"(?:ran|completed|succeeded|produced))"
    r"|(?:\bthe\s+(?:sample|specimen)\s+produced\s+\d+\s+"
    r"(?:api\s+)?(?:calls?|events?))",
    re.IGNORECASE,
)

#: A component can be truthfully described as having been INVOKED while it
#: produced nothing. That is a status description, not a claim that the sample
#: executed, and the sentence has to say so about the SAME component: "the
#: Speakeasy emulation ran and recorded zero API calls" is honest; "the WinRE
#: detonation ran and no packet capture was produced" claims the detonation
#: while only a DIFFERENT component is absent, so it is still a run claim.
_DYN_COMPONENT_ABSENCE_MARKERS = (
    "zero api", "zero call", "zero event", "zero key event", "no oracle result",
    "produced no oracle", "produced no result", "produced no api",
    "produced no key", "recorded no api", "recorded no call",
    # Reports write the same fact with digits ("recorded 0 API calls and 0 key
    # events"), which the word-only list missed on 2026-10-24 and failed a
    # truthful sentence a second time.
    " 0 api", " 0 call", " 0 event", " 0 key event", "recorded 0",
    "no api call", "no key event",
)

#: Only an EMULATOR can be invoked and produce nothing: Speakeasy starts, runs
#: the sample under emulation, and may reach no oracle result. A detonation,
#: sandbox run or packet capture either happened or did not, so "the detonation
#: ran and recorded 0 events" is still a claim that the sample executed and is
#: deliberately NOT covered by the allowance above.
_DYN_EMULATION_SUBJECT_RE = re.compile(
    r"emulat|speakeasy|oracle", re.IGNORECASE)


def _sentence_window_after(md: str, end: int, limit: int = 200) -> str:
    """The rest of the current sentence after `end`, lowercased and bounded."""
    tail = md[end:end + limit]
    for i, char in enumerate(tail):
        if char in ".!?\n":
            return tail[:i].lower()
    return tail.lower()


def _emulation_null_result_nearby(md: str, start: int, end: int,
                                  window: int = 2) -> bool:
    """A null result for the EMULATION component within ±`window` sentences.

    RC-05: the null result may live in the sentence AFTER the engine claim
    ("Speakeasy emulation ran successfully (speakeasy_ok=true) against the
    sample. The emulation stage recorded zero API calls."), which the
    same-sentence-only rule flagged on run 65be0144. A neighbouring sentence
    counts only when it names the emulation subject too, so a DIFFERENT
    component's null result cannot excuse the engine sentence; the same
    sentence needs no subject check because the match itself names it.
    """
    bounds: list[tuple[int, int]] = []
    sentence_start = 0
    for i, ch in enumerate(md):
        if ch in ".!?\n":
            bounds.append((sentence_start, i + 1))
            sentence_start = i + 1
    if sentence_start < len(md):
        bounds.append((sentence_start, len(md)))
    index = None
    for i, (s, e) in enumerate(bounds):
        if s <= start < e:
            index = i
            break
    if index is None:
        return False
    for j in range(max(0, index - window),
                   min(len(bounds), index + window + 1)):
        text = md[bounds[j][0]:bounds[j][1]].lower()
        if not any(marker in text for marker in _DYN_COMPONENT_ABSENCE_MARKERS):
            continue
        if j == index or _DYN_EMULATION_SUBJECT_RE.search(text):
            return True
    return False


#: The verdict panel has two shapes: the legacy bold `**Final**` cell, and the
#: claim-level schema's plain `| Verdict | malicious | ... |` table row (the
#: renderer emits the table, so the cell is not bold). The second shape is
#: what the schema-authored master report carries, and reading it is what
#: stopped a report whose prose said "a benign reading cannot stand" from
#: being read as a 'benign' report (2026-10-21: a false
#: `master_tech_verdict_mismatch`).
#: The verdict panel has two shapes: the legacy bold `**Final**` cell, and the
#: claim-level schema's plain `| Verdict | malicious | ... |` table row (the
#: renderer emits the table, so the cell is not bold). The second shape is
#: what the schema-authored master report carries, and reading it is what
#: stopped a report whose prose said "a benign reading cannot stand" from
#: being read as a 'benign' report (2026-10-21: a false
#: `master_tech_verdict_mismatch`).
_VERDICT_PANEL_RE = re.compile(
    r"\|\s*\*\*Final\*\*\s*\|\s*\*+([^*|]+?)\*+\s*\|"
    r"|\|\s*\**Verdict\**\s*\|\s*\**([^*|]+?)\**\s*\|",
    re.IGNORECASE,
)

_ENTROPY_MENTION_RE = re.compile(
    r"(?<![A-Za-z])entropy\b([^0-9\n]{0,40})(?<![A-Za-z0-9])(\d{1,2}(?:\.\d+)?)",
    re.IGNORECASE,
)

_COMPARATIVE_ENTROPY_RE = re.compile(
    r"(?i)(above|over|exceed|greater than|more than|below|between|under|>|at least)",
)

_ENTROPY_SECTION_SCOPE_RE = re.compile(
    r"\.(?:text|data|rdata|rsrc|reloc|idata|edata|pdata|tls)\b"
    r"|\bsection\b|\boverlay\b|\bsegment\b|\bupx\d\b",
    re.IGNORECASE,
)


def _file_shannon_entropy(path: Path | None) -> float | None:
    """Whole-file Shannon entropy (bits/byte), stdlib-only. None if unreadable."""
    if not path or not path.is_file():
        return None
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = len(data)
    e = -sum((c / n) * math.log2(c / n) for c in freq if c)
    return e if e else 0.0


def _sample_path_for(root: Path, sha: str) -> Path | None:
    """Resolve the sample file from the session record (best-effort).

    `root` = /opt/samples/logs/<sha>; sessions live at /opt/samples/sessions.
    """
    sp = root.parent.parent / "sessions" / f"{sha}.json"
    if not sp.is_file():
        return None
    try:
        d = json.loads(sp.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return None
    p = d.get("sample_path")
    return Path(p) if p else None


_APPENDIX_MARKERS = (
    "## Appendix",
    "# Appendix",
    "## Structured Evidence",
    "# Structured Evidence",
    "## Capability Coverage",
    "## Behavioural Model",
    "Evidence Pack",
)


def _narrative_portion(md: str) -> str:
    """Cut a report at the first appendix/evidence marker.

    Style checks run on narrative prose only. Appendix content may be selected
    or summarized evidence; this boundary does not imply completeness or verbatim
    preservation of source artifacts.
    """
    text = md or ""
    cut = len(text)
    low = text.lower()
    for marker in _APPENDIX_MARKERS:
        i = low.find(marker.lower())
        if i != -1:
            cut = min(cut, i)
    return text[:cut]


def _entropy_claim_violations(md: str, file_entropy: float) -> list[str]:
    """Flag entropy citations that contradict the file's measured entropy.

    Ground truth = whole-file Shannon entropy computed from the sample bytes
    (malcat's `entropy` field is not whole-file entropy — verified 2026-08-12:
    getdown 5.54 bits/byte vs malcat 104). Section-scoped citations (.text,
    overlay, ...) and anomaly-table category cells are skipped.
    """
    out: list[str] = []
    seen: set[str] = set()
    narrative = _narrative_portion(md)
    for m in _ENTROPY_MENTION_RE.finditer(narrative):
        line_start = narrative.rfind("\n", 0, m.start()) + 1
        pipes_before = narrative[line_start:m.start()].count("|")
        if pipes_before >= 2:
            continue
        ctx = narrative[max(0, m.start() - 120):m.end() + 120]
        if _ENTROPY_SECTION_SCOPE_RE.search(ctx):
            continue
        try:
            quoted = float(m.group(2))
        except ValueError:
            continue
        # Comparative-threshold guard (koti.xlsm false positive, 2026-08-13):
        # "flag files with entropy above 7.0", "entropy > 200", "exceeds",
        # "between 7.0 and" — inequality statements about thresholds or other
        # regions, not equality-style metric citations of the file.
        if _COMPARATIVE_ENTROPY_RE.search(m.group(1)):
            continue
        # Unit-suffix guard (drtg false positive, 2026-08-13): anomaly
        # descriptions like "medium-to-high-entropy 10KB+ buffer" put a SIZE
        # after "entropy" — "10KB+" is a byte count, not an entropy metric.
        if re.search(r"(?i)^\s*(kb|mb|gb|bytes?|%)\b", narrative[m.end():m.end() + 8]):
            continue
        # Theoretical-maximum guard (raas false positive, 2026-08-13):
        # "approaches the maximum entropy of 8.0" states a theory fact
        # (max bits/byte = 8.0), not the file's measured entropy. The window
        # spans past the match so "maximum entropy" adjacency resolves.
        if re.search(
            r"(?i)(maximum entropy|max entropy|theoretical max|upper bound)",
            narrative[max(0, m.start() - 60):m.end()],
        ):
            continue
        if 8.0 < quoted <= 800.0:
            quoted = quoted / 100.0
        elif quoted > 8.0:
            continue
        key = f"{quoted:.2f}"
        if key in seen:
            continue
        seen.add(key)
        if abs(quoted - file_entropy) > 0.5:
            out.append(
                f"entropy_quoted_vs_file_mismatch(quoted={quoted}, file={file_entropy:.2f})"
            )
        low = ctx.lower()
        if any(w in low for w in ("normal", "typical", "expected")) and not (
            3.5 <= file_entropy <= 8.0
        ):
            out.append(
                f"entropy_normal_claim_contradicts_file(quoted={quoted}, file={file_entropy:.2f})"
            )
    return out


def _panel_final_verdict(md: str) -> str:
    m = _VERDICT_PANEL_RE.search(md or "")
    if not m:
        return ""
    value = m.group(1) if m.group(1) is not None else m.group(2)
    return (value or "").strip().strip("*").strip().lower()


# Words that make a dynamic-execution phrase a NEGATION rather than a claim.
# Without this, "No dynamic/Speakeasy/Frida trace was captured for this sample"
# matches the affirmative pattern and the gate reports a fabrication that does
# not exist -- the same over-matching the _signal_hits negation guard fixed
# for behavioral signals (2026-09-21).
_DYN_NEGATION_MARKERS = (
    "no ", "not ", "zero ", "without", "none", "never", "nor ",
    "did not", "didn't", "was not", "were not", "not been", "not any",
    "absent", "no dynamic", "no runtime",
)

# A negation can also sit AFTER the matched verb phrase: "Frida
# instrumentation was not performed" matches _DYN_EXECUTED_RE (frida ...
# instrumentation ... was) and negates only in what FOLLOWS. The pre-2026-10-13
# version looked exclusively backwards, so the truthful sentence this whole
# fix exists to produce was flagged as a fabrication -- a correct report went
# red and the orchestrator burned a retry cycle re-publishing it (msil
# agentic, 2026-10-13). The negation must arrive before the next verb word:
# "in fact, not performed" is negated; "performed without errors" is an
# affirmative claim whose "without" describes the claim, not negates it.
_DYN_NEGATED_AFTER_RE = re.compile(
    r"^(?:[a-z,]+\s+){0,3}?(?:not|no|never|n't|nor)\s", re.IGNORECASE)


def _negation_window_before(md: str, start: int) -> str:
    """The current sentence's text before `start`, lowercased.

    The negation context must stop at the SENTENCE boundary: a blind
    character window leaks a negation from the previous sentence ("...no
    runtime API hooking occurred.") into the next one and suppresses a real
    claim there. A negation in the same sentence negates; a negation in the
    sentence before does not.
    """
    lb = max(md.rfind(c, 0, start) for c in (".", "!", "?", "\n"))
    return md[lb + 1:start].lower()


def _affirmative_dynamic_claim(md: str, dyn_status: dict | None = None) -> str | None:
    """The first dynamic-execution claim in `md` that is NOT negated.

    Returns the matched phrase, or None. A claim whose context negates it
    ("no Frida trace was captured", "Frida instrumentation was not
    performed") is honest and must not be flagged. The negation is checked
    on BOTH sides of the match: the current sentence before it, and a
    negation arriving before the next verb word after it. Checking only
    backwards flagged the exact sentence this fix is meant to produce --
    measured on msil_crypt_dotnet agentic 2026-10-13, where a report that
    correctly said "Frida instrumentation was not performed" was failed as
    a fabrication.

    RC-05 redesign (status-driven, replacing the marker-list ladder):
      * a claim that attributes execution or observed behaviour to the SAMPLE
        is a fabrication whenever no dynamic analysis ran -- no component
        status can make it true;
      * an ENGINE-invocation sentence about the emulation component is judged
        by the status contract: when the tool recorded `engine_ran=True`
        (speakeasy_ok) the sentence is true about the TOOL and stands only if
        the null result is stated in the same or a neighbouring (±2) sentence;
        when `engine_ran=False` the sentence is a fabrication; unknown keeps
        the honest-null allowance;
      * every other mechanism claim (detonation, sandbox, Frida trace) either
        happened or did not, so with `any_dynamic_performed=false` it stays
        flagged.
    """
    if not md:
        return None
    emulation = ((dyn_status or {}).get("emulation") or {})
    engine_ran = emulation.get("engine_ran")
    for regex in (_DYN_SAMPLE_EXECUTED_RE, _DYN_EXECUTED_RE):
        for m in regex.finditer(md):
            window = _negation_window_before(md, m.start())
            after = md[m.end():m.end() + 45].lstrip(" \t|*_")
            if any(neg in window for neg in _DYN_NEGATION_MARKERS):
                continue
            if _DYN_NEGATED_AFTER_RE.match(after):
                continue
            # A CONDITIONAL clause is a hypothesis about the code, not a claim
            # that this run executed the sample: "if the binary is executed,
            # the lack of ASLR weakens the host's posture" (2026-10-26, run
            # d9836cde). Skip when the sentence introduces the match with
            # if/unless/whether/whenever/in case, or is defender guidance on
            # hosts/endpoints where execution occurred in the wild.
            if re.search(
                r"\b(?:if|unless|whether|whenever|in the event that|in case)\b"
                r"|\b(?:hosts?|endpoints?|systems?|machines?|environments?)\s+where\b",
                window,
            ):
                continue
            if _DYN_EMULATION_SUBJECT_RE.search(m.group(0)) \
                    and regex is _DYN_EXECUTED_RE:
                # The emulation allowance: a status description of the TOOL,
                # never of the sample. See the docstring for the status rule.
                if engine_ran is False:
                    return m.group(0).strip()
                if _emulation_null_result_nearby(md, m.start(), m.end()):
                    continue
                return m.group(0).strip()
            return m.group(0).strip()
    return None


def _dynamic_absence_claim(md: str, dyn_status: dict) -> str | None:
    """Find an execution-absence statement contradicted by run artifacts.

    Check the sentence containing each claim. A caveat elsewhere in a long
    report must not cancel a contradiction. A clearly scoped statement that
    only the absent Speakeasy engine did not run, or that the RevAI Frida probe
    was static-only, remains valid when WinRE separately detonated the sample.
    """
    emulation_ran = bool((dyn_status.get("emulation") or {}).get("ok"))
    winre_ran = (dyn_status.get("winre") or {}).get("detonation_ran") is True
    frida = dyn_status.get("frida_runtime") or {}
    frida_ran = bool(frida.get("observed_runtime_events")
                     or frida.get("trace_artifact_present"))
    capture = dyn_status.get("packet_capture") or {}
    pcap_present = bool(capture.get("present"))

    sentences: list[tuple[str, str]] = []
    for line in (md or "").splitlines():
        table_line = line.lstrip()
        while table_line.startswith(">"):
            table_line = table_line[1:].lstrip()
        if table_line.startswith("|"):
            # A Markdown row is a set of independent cells. Joining its prose
            # lets a true "no execution" in one component cell combine with
            # "dynamic-analysis status" / "re-run" in later cells and create
            # a false blanket-denial match. Check each cell on its own; escaped
            # pipes remain part of their cell.
            fragments = re.split(r"(?<!\\)\|", table_line)
        else:
            fragments = [line]
        for fragment in fragments:
            parts = re.split(r"(?<=[.!?])\s+|\n+", fragment)
            sentences.extend(
                (part, parts[index - 1] if index else "")
                for index, part in enumerate(parts)
            )

    for sentence, previous_sentence in sentences:
        lower = sentence.lower()
        previous_lower = previous_sentence.lower()
        # A meta-statement explicitly refuting a denial ("Any statement that no
        # dynamic analysis was performed ... would be wrong.") or forbidding an
        # overbroad denial ("prevents an overbroad statement that dynamic
        # analysis was not performed") affirms execution.
        if re.search(
            r"\b(?:any\s+(?:statement|claim)|saying|claiming)\s+that\b"
            r".*\bwould\s+be\s+(?:wrong|false|incorrect|inaccurate)\b",
            lower,
        ):
            continue
        if re.search(
            r"\b(?:prevents?|avoids?|forbids?|prohibits?|refutes?|rebuts?|rules?\s+out|"
            r"does\s+not\s+(?:mean|imply|establish|permit|justify|support)|"
            r"cannot\s+(?:claim|state|assert|conclude)|"
            r"must\s+not\s+(?:claim|state|assert))\b"
            r".{0,80}\b(?:statement|claim|assertion|conclusion)?\s*that\b"
            r".{0,60}\bdynamic\s+(?:analysis|execution)\b.{0,30}"
            r"\b(?:was\s+not|were\s+not|did\s+not|never)\b",
            lower,
        ):
            continue
        # A missing runtime stream attributed only to the RevAI static-only
        # probe is true even when WinRE separately generated runtime events.
        # Exempt that component-level Frida statement only; the broader dynamic,
        # WinRE, and packet-capture checks below still run on this sentence.
        static_probe_scoped_frida_absence = (
            "frida" in lower
            and "probe" in lower
            and not re.search(
                r"\b(?:winre|detonation|frida\s+(?:runtime|trace)|runtime\s+frida)\b",
                lower,
            )
            and (
                re.search(r"\bfrida\s+static(?:[- ]only)?\s+probes?\b", lower) is not None
                or (
                    (
                        re.search(r"\bstatic[- ]only\b", lower) is not None
                        or (
                            "frida" in previous_lower
                            and "probe" in previous_lower
                            and re.search(r"\bstatic[- ]only\b", previous_lower) is not None
                        )
                    )
                    and re.search(
                        r"\b(?:by|from|through)\s+(?:this|that)\s+"
                        r"(?:frida\s+)?(?:static[- ]only\s+)?(?:probe|component|path)\b"
                        r"|\bfor\s+(?:this|that)\s+(?:frida\s+)?"
                        r"(?:static[- ]only\s+)?(?:probe|component|path)\b",
                        lower,
                    ) is not None
                )
            )
        )
        # A statement limited to the absent RevAI emulator is compatible with
        # a separate WinRE detonation. Broad statements that mention multiple
        # engines or a sandbox do not qualify for this exception.
        speakeasy_only = (
            not emulation_ran
            and re.search(r"\bno\s+(?:revai(?:'s)?\s+)?speakeasy\b", lower)
            and not re.search(r"\b(frida|winre|sandbox|dynamic execution)\b", lower)
        )
        if speakeasy_only:
            continue
        # RC-20 (run 2168d92e, 2026-10-25): a sentence that denies a NAMED
        # ENUMERATION of dynamic paths — "because no dynamic execution path
        # (WinRE detonation, Frida runtime trace, or packet capture) was
        # performed" — is truthful when every named path's status is absent,
        # even while a DIFFERENT path (the emulation oracle, ok=true) ran.
        # The enumeration scopes the denial; a broad denial of dynamic
        # analysis with no such scope still fails below.
        enum_scope = re.search(
            r"\(([^)]*(?:detonation|winre|frida|packet capture|pcap|emulation|"
            r"sandbox)[^)]*)\)", lower)
        if enum_scope and re.search(r"\bno\b", lower):
            scope_ok = True
            for item in re.split(r",|\bor\b", enum_scope.group(1)):
                item = item.strip().lower()
                if not item:
                    continue
                if "winre" in item or "detonation" in item:
                    scope_ok = scope_ok and not winre_ran
                elif "frida" in item:
                    scope_ok = scope_ok and not frida_ran
                elif "packet capture" in item or "pcap" in item:
                    scope_ok = scope_ok and not pcap_present
                elif "emulation" in item or "speakeasy" in item \
                        or "oracle" in item:
                    scope_ok = scope_ok and not emulation_ran
            if scope_ok:
                continue
        # Reports can state a component-level gap (RevAI's static-only Frida
        # probe) or an unexecuted nested payload (the embedded PE) while the
        # outer sample was run through WinRE. Remove only those scoped clauses;
        # a separate blanket denial in the same sentence must still fail.
        # Evidence locator values can contain words such as "dynamic analysis"
        # and "captured". They are not report prose and must not participate in
        # the semantic execution check (e.g. "cannot assert ... no runtime
        # behaviour (source: dynamic-analysis-status, ... runtime events
        # captured)").
        prose_sentence = strip_citation_annotations(sentence)
        # A denial scoped to NAMED components is truthful when every component
        # it names is absent, even if a DIFFERENT component ran. Measured
        # 2026-10-26 (RC-20b): "No packet-capture artifact was produced for
        # this run; ... records 'no packet capture artifact present'" was
        # failed while the emulation oracle ran, because the previous rule only
        # recognised a PARENTHESISED enumeration. A broad denial that names no
        # component ("no dynamic analysis was performed") still falls through
        # and fails, which is correct when something did run.
        named_status: list[bool | None] = []
        for _label, _ran, _pattern in (
                ("winre", winre_ran, r"\b(?:winre|detonation)\b"),
                ("frida", frida_ran, r"\bfrida\b"),
                ("pcap", pcap_present, r"\b(?:packet[- ]capture|pcap)\b"),
                ("emulation", emulation_ran,
                 r"\b(?:speakeasy|emulation|oracle)\b"),
        ):
            if re.search(_pattern, prose_sentence, re.IGNORECASE):
                named_status.append(_ran)
        if re.search(r"\bsandbox\b", prose_sentence, re.IGNORECASE):
            # No status is recorded for a sandbox; never grant the exemption.
            named_status.append(None)
        _broad_denial = re.search(
            r"\bno\s+(?:dynamic|runtime)\s+(?:analysis|activity|run)\b"
            r"|\bno\s+(?:dynamic|runtime)\s+execution(?!\s+paths?\b)",
            prose_sentence, re.IGNORECASE)
        if (named_status and not _broad_denial
                and all(_ran is False for _ran in named_status)):
            continue
        dynamic_claim_text = _DYN_META_NEGATION_RE.sub("", prose_sentence)
        dynamic_claim_text = _DYN_META_AFFIRMATION_RE.sub("", dynamic_claim_text)
        dynamic_claim_text = _DYN_INNER_PAYLOAD_GAP_RE.sub("", dynamic_claim_text)
        dynamic_claim_text = _DYN_NEGATED_NEGATION_RE.sub("", dynamic_claim_text)
        _only_emulation = (
            emulation_ran
            and not winre_ran
            and not frida_ran
            and not pcap_present
        )
        _denies_emulation = bool(
            re.search(
                r"\bno\s+(?:revai\s+|static\s+|cpu\s+)?(?:emulation|speakeasy|oracle)\b"
                r"|\b(?:emulation|speakeasy|oracle)\b.{0,30}\b(?:was\s+not|were\s+not|did\s+not|never|unavailable)\b",
                prose_sentence,
                re.IGNORECASE,
            )
        )
        if emulation_ran and _denies_emulation:
            return sentence.strip()[:180]
        if _DYN_NEGATION_RE.search(dynamic_claim_text):
            # When NO live dynamic detonation/tracing/capture ran (only static
            # CPU emulation `emulation_ran=True`), a truthful statement that
            # "no (live) dynamic execution/detonation was available/performed"
            # is accurate as long as the sentence does not deny emulation too.
            # Broad "no dynamic analysis was performed" denials remain flagged.
            _mentions_dynamic_exec = bool(
                re.search(
                    r"\bno\s+(?:live\s+)?dynamic\s+(?:execution|detonation)\b",
                    prose_sentence,
                    re.IGNORECASE,
                )
            )
            if _only_emulation and _mentions_dynamic_exec and not _denies_emulation:
                continue
            return sentence.strip()[:180]
        if (frida_ran and not static_probe_scoped_frida_absence
                and _DYN_FRIDA_NEGATION_RE.search(prose_sentence)):
            return sentence.strip()[:180]
        if winre_ran and _DYN_WINRE_NEGATION_RE.search(prose_sentence):
            return sentence.strip()[:180]
        if pcap_present and _DYN_PCAP_NEGATION_RE.search(prose_sentence):
            return sentence.strip()[:180]
    return None


def evaluate_capability_disclosure(root: Path, sha: str,
                                   reports: list[str]) -> dict[str, Any]:
    """#56 (c): the report must disclose the capabilities it could not examine.

    This is the gate the whole capability-coverage ledger exists to feed. The
    ledger records which capability domains were examined to a determination and
    which were not. A domain that was never examined is a gap in the ANALYSIS --
    it must never be read as a finding about the sample, and it must never be
    silently absent from the report.

    The check is therefore graduated rather than absolute:

      * no domain-graph run (flat engine) -> not applicable, no violation;
      * unknown domains exist AND the report names them -> pass;
      * unknown domains exist AND the report is silent -> FAIL.

    It deliberately does not require zero unknowns: some domains genuinely
    cannot be determined for some samples. What it requires is that the analyst
    can see which ones.
    """
    from v2_lib import build_capability_coverage, format_capability_coverage
    try:
        cov = build_capability_coverage(sha, logs_dir=root.parent)
    except Exception:
        return {"ok": True, "applicable": False,
                "reason": "capability ledger unreadable"}
    if not cov or not cov.get("domains"):
        return {"ok": True, "applicable": False,
                "reason": "no domain-graph run (flat engine)"}

    unknown = list((cov.get("provenance") or {}).get("unknown") or [])
    if not unknown:
        return {"ok": True, "applicable": True, "unknown": [],
                "provenance_counts": cov.get("provenance_counts")}

    blob = "\n".join(r or "" for r in reports).lower()
    missing = [k for k in unknown if k not in blob]
    if missing:
        return {
            "ok": False, "applicable": True, "unknown": unknown,
            "undisclosed": missing,
            "violation": (
                "capability_disclosure_missing: the run could not examine "
                f"{len(unknown)} capability domain(s) ({', '.join(unknown)}) and "
                f"the report does not name {', '.join(missing)}. An unexamined "
                "capability is a gap in the analysis, not a finding about the "
                "sample, and a silent gap is worse than a stated one."),
        }
    return {"ok": True, "applicable": True, "unknown": unknown,
            "provenance_counts": cov.get("provenance_counts")}


def _cross_report_consistency(
    master_md: str,
    tech2_md: str,
    tech3_md: str,
    file_entropy: float | None,
    dyn_status: dict | None = None,
    *,
    master_v3_md: str = "",
) -> dict[str, Any]:
    """Deterministic cross-report + fact-vs-file consistency checks.

    Gate-failing violations:
    - a report claims dynamic analysis EXECUTED when the run performed none,
      or the reverse;
    - published reports state different verdicts, including when no system
      verdict panel is present;
    - entropy citations contradict the file's measured whole-file entropy.

    The earlier version flagged this by word-matching a negation in one report
    against "hook candidate identified" (a STATIC probe on a FAILED oracle) in
    the other -- which misdiagnosed the actual defect: a report claiming a
    dynamic run that did not happen. Both directions are now grounded on the
    run's deterministic dynamic status.
    """
    violations: list[str] = []
    checks: dict[str, Any] = {"file_entropy": file_entropy}

    all_md = "\n".join([
        master_md or "", master_v3_md or "", tech2_md or "", tech3_md or "",
    ])
    raw_any_dyn = (None if dyn_status is None
                   else dyn_status.get("any_dynamic_performed"))
    any_dyn = None if raw_any_dyn is None else bool(raw_any_dyn)
    checks["dynamic_performed"] = any_dyn

    if any_dyn is False:
        # No dynamic analysis ran. An affirmative execution claim anywhere is a
        # fabrication; name the phrase and the ground truth. The claim must be
        # AFFIRMATIVE -- a negation ("no Frida trace was captured") is the
        # honest statement this fix is meant to produce. The claim is judged
        # against the component status (RC-05): engine-invocation sentences are
        # evaluated against `engine_ran`, sample-attribution claims never pass.
        claim = _affirmative_dynamic_claim(all_md, dyn_status or {})
        checks["dyn_executed_claim"] = bool(claim)
        if claim:
            gt = (f" (ground truth: {dyn_status.get('sentence')})"
                  if dyn_status and dyn_status.get("sentence") else "")
            violations.append(
                "cross_report:dynamic_execution_claimed_but_none_performed"
                f"('{claim[:90]}'){gt}")
    elif any_dyn is True:
        # A mechanism DID run. Check execution-absence statements per sentence
        # and against component status; report-wide caveats cannot mask them.
        claim = _dynamic_absence_claim(all_md, dyn_status or {})
        checks["dyn_absence_claim"] = claim
        if claim:
            violations.append(
                "cross_report:dynamic_performed_but_report_says_none"
                f"('{claim[:120]}')")
    elif any_dyn is None and dyn_status is not None:
        checks["dynamic_status_unverified"] = True
        if (dyn_status.get("winre") or {}).get("pack_present"):
            violations.append("cross_report:dynamic_execution_status_unverified")

    from v2_lib import infer_publish_verdict_from_markdown

    def _report_verdict(markdown: str) -> str:
        return (infer_publish_verdict_from_markdown(markdown)
                or _panel_final_verdict(markdown))

    mv = _report_verdict(master_md)
    mv3 = _report_verdict(master_v3_md)
    tv2 = _report_verdict(tech2_md)
    tv3 = _report_verdict(tech3_md)
    checks["master_verdict"] = mv
    checks["master_v3_verdict"] = mv3
    checks["technical_v2_verdict"] = tv2
    checks["technical_v3_verdict"] = tv3
    for master_label, master_verdict, tech_label, tech_verdict in (
        ("master_v2", mv, "technical_v2", tv2),
        ("master_v2", mv, "technical_v3", tv3),
        ("master_v3", mv3, "technical_v2", tv2),
        ("master_v3", mv3, "technical_v3", tv3),
    ):
        if master_verdict and tech_verdict and master_verdict != tech_verdict:
            if master_label == "master_v2" and tech_label == "technical_v2":
                issue_name = "master_tech_verdict_mismatch"
            elif master_label == "master_v3" and tech_label == "technical_v3":
                issue_name = "master_v3_tech_verdict_mismatch"
            else:
                issue_name = f"{master_label}_{tech_label}_verdict_mismatch"
            violations.append(
                f"cross_report:{issue_name}("
                f"master={master_verdict}, technical={tech_verdict})")
    if file_entropy is not None:
        for md, label in (
            (master_md, "master"),
            (master_v3_md, "master_v3"),
            (tech2_md, "technical_v2"),
            (tech3_md, "technical_v3"),
        ):
            for v in _entropy_claim_violations(md, file_entropy):
                violations.append(f"cross_report:{label}:{v}")
    return {"ok": not violations, "violations": violations, "checks": checks}


def _undefang_ioc_value(value: str) -> str:
    """Normalize the bracketed defang spellings iocs.json emits.

    `revai_tools` defangs dots, colons and at-signs (`hxxp`-style brackets), so a
    plain substring check against raw evidence fails for every defanged URL
    (`http[:]//host[.]tld`) even when the evidence carries the exact host/path.
    """
    return (
        value.replace("[.]", ".")
        .replace("[:]", ":")
        .replace("[@]", "@")
        .lower()
    )


def verify_iocs_provenance(case_root: Path) -> dict[str, Any]:
    """RC-38: verify every IoC entry in iocs.json maps to raw evidence on disk.

    Fails closed when iocs.json carries indicators that cannot be grounded in
    the case's raw tool/evidence corpus (excluding report outputs).
    """
    iocs_path = Path(case_root) / "iocs.json"
    if not iocs_path.is_file():
        return {"ok": True, "checked": 0, "ungrounded": [], "present": False}
    try:
        data = json.loads(iocs_path.read_text(encoding="utf-8", errors="replace")) or {}
    except Exception as exc:
        return {"ok": False, "checked": 0, "ungrounded": [], "error": f"{type(exc).__name__}: {exc}"}
    corpus_parts: list[str] = []
    evidence_files: list[str] = []
    for rel in (
        "quick_scan/00-tools-raw.json",
        "deep_dive/01-tools-raw.json",
        "deep_dive/00-sql-evidence.json",
        "deep_dive/02-dynamic-pack.json",
        "deep_dive/05-deep-dive.json",
        "deep_dive/agentic_deep_dive.json",
        "verdict.json",
    ):
        p = Path(case_root) / rel
        if p.is_file():
            evidence_files.append(rel)
            corpus_parts.append(p.read_text(encoding="utf-8", errors="replace"))
    corpus_low = "\n".join(corpus_parts).lower()
    # Evidence artifacts are JSON files: a registry path appears in the raw
    # text with doubled backslashes (`SYSTEM\\CurrentControlSet\\...`) while
    # iocs.json stores the unescaped path (`SYSTEM\CurrentControlSet\...`).
    # Search both spellings so a real, evidence-present key is grounded.
    corpus_unescaped = corpus_low.replace("\\\\", "\\")
    ungrounded: list[dict[str, str]] = []
    checked = 0
    for key in ("ips", "domains", "urls", "emails", "registry_keys", "file_paths", "mutexes"):
        vals = data.get(key) or []
        if not isinstance(vals, list):
            continue
        for item in vals:
            raw_val = item.get("value") if isinstance(item, dict) else item
            val = str(raw_val or "").strip()
            if not val:
                continue
            checked += 1
            loc = item.get("locator") or item.get("row_or_rule") if isinstance(item, dict) else None
            if not evidence_files:
                ungrounded.append({"kind": key, "value": val, "reason": "no_raw_evidence"})
                continue
            # A locator is provenance metadata, not a grounding bypass: the
            # value itself must still appear in raw evidence.
            _val_low = val.lower()
            _val_undefang = _undefang_ioc_value(val)
            if not any(
                cand in corpus_low or cand in corpus_unescaped
                for cand in (_val_low, _val_undefang)
            ):
                ungrounded.append({"kind": key, "value": val,
                                   "reason": "not_in_raw_corpus"})
    return {
        "ok": not ungrounded,
        "present": True,
        "checked": checked,
        "ungrounded": ungrounded,
        "evidence_files": evidence_files,
    }


def evaluate_sha_publish_quality(logs_dir: Path, sha: str, *,
                                 case_root: Path | None = None,
                                 cached_only: bool = False) -> dict[str, Any]:
    """Disk-level quality gate used by audit + orchestrator.

    ``case_root`` pins the exact directory to evaluate (the audit already knows
    it: logs/<sha> or logs/<sha>/<mode>) and keeps the reported sha correct.
    Without it, the mode-keyed dir is preferred when it carries publish
    artifacts.
    """
    root = Path(case_root) if case_root else Path(logs_dir) / sha
    if case_root is None:
        # Mode-keyed runs write their artifacts under logs/<sha>/<mode>/ — prefer
        # that dir when it carries publish artifacts so the orchestrator's quality
        # gate evaluates the run it just made (rehearsal 2026-09-22: an agentic run
        # reported 0-length/missing reports while its mode dir held complete ones).
        try:
            from v2_lib import case_dir

            mode_root = case_dir(sha)
            if mode_root != root and any(
                (mode_root / n).exists()
                for n in (
                    "REPORT-MASTER-v2.md",
                    "REPORT-TECHNICAL-v2.md",
                    "report-v2.json",
                    "REPORT-MASTER-v3.md",
                    "REPORT-TECHNICAL-v3.md",
                    "section-results-v3.json",
                    "report-technical-v3.json",
                )
            ):
                root = mode_root
        except Exception:
            pass
    issues: list[str] = []
    checks: dict[str, Any] = {}

    def _load(p: Path) -> dict:
        if not p.is_file():
            return {}
        try:
            return json.loads(p.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            return {}

    master_j = _load(root / "report-v2.json")
    tech2_j = _load(root / "report-technical-v2.json")
    tech3_j = _load(root / "report-technical-v3.json")
    master_v3_j = _load(root / "section-results-v3.json")
    master_md = (root / "REPORT-MASTER-v2.md").read_text(encoding="utf-8", errors="replace") if (root / "REPORT-MASTER-v2.md").is_file() else ""
    tech2_md = (root / "REPORT-TECHNICAL-v2.md").read_text(encoding="utf-8", errors="replace") if (root / "REPORT-TECHNICAL-v2.md").is_file() else ""
    tech3_md = (root / "REPORT-TECHNICAL-v3.md").read_text(encoding="utf-8", errors="replace") if (root / "REPORT-TECHNICAL-v3.md").is_file() else ""
    master_v3 = (root / "REPORT-MASTER-v3.md").read_text(encoding="utf-8", errors="replace") if (root / "REPORT-MASTER-v3.md").is_file() else ""

    # Lazy import section lists from v2_lib when available
    try:
        from v2_lib import REPORT_MASTER_SECTIONS, TECHNICAL_REPORT_SECTIONS
    except Exception:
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
        REPORT_MASTER_SECTIONS = []

    legacy_v2_on = False
    v2_present = any(
        (root / n).is_file()
        for n in ("REPORT-MASTER-v2.md", "REPORT-TECHNICAL-v2.md", "report-v2.json", "report-technical-v2.json")
    )
    if v2_present or legacy_v2_on:
        r_master = evaluate_report_markdown(
            master_md,
            required_sections=REPORT_MASTER_SECTIONS or [],
            source=master_j.get("source"),
            min_total_chars=2000,
            label="master_v2",
            evidence_root=root,
            verdict_lock=master_j.get("verdict_lock"),
        )
    else:
        r_master = {
            "ok": True,
            "skipped": True,
            "reason": "legacy_v2_disabled",
            "label": "master_v2",
            "source": None,
            "chars": 0,
            "missing_sections": [],
            "stub_sections": [],
            "style": {},
            "claimed_ioc_verification": None,
            "issues": [],
        }
    r_master_v3 = evaluate_report_markdown(
        master_v3,
        required_sections=REPORT_MASTER_SECTIONS or [],
        source="llm_judge" if master_v3 else None,
        min_total_chars=1500,
        label="master_v3",
        evidence_root=root,
        verdict_lock=master_v3_j.get("master_v3_verdict_lock"),
    )
    if v2_present or legacy_v2_on:
        r_tech2 = evaluate_report_markdown(
            tech2_md,
            required_sections=TECHNICAL_REPORT_SECTIONS,
            source=tech2_j.get("source"),
            min_total_chars=8000,
            label="technical_v2",
            evidence_root=root,
            verdict_lock=tech2_j.get("verdict_lock"),
        )
    else:
        r_tech2 = {
            "ok": True,
            "skipped": True,
            "reason": "legacy_v2_disabled",
            "label": "technical_v2",
            "source": None,
            "chars": 0,
            "missing_sections": [],
            "stub_sections": [],
            "style": {},
            "claimed_ioc_verification": None,
            "issues": [],
        }
    r_tech3 = evaluate_report_markdown(
        tech3_md,
        required_sections=TECHNICAL_REPORT_SECTIONS,
        source=tech3_j.get("source") or ("llm_judge" if tech3_md and not source_is_fallback(tech3_j.get("source")) else tech3_j.get("source")),
        min_total_chars=8000,
        label="technical_v3",
        evidence_root=root,
        verdict_lock=tech3_j.get("verdict_lock"),
    )
    # section_publisher often omits source — treat missing source + good body as ok if not fallback
    if not tech3_j.get("source") and r_tech3.get("missing_sections") == [] and not r_tech3.get("stub_sections"):
        # clear source_not_llm if that was the only issue
        r_tech3["issues"] = [i for i in r_tech3["issues"] if not i.startswith("technical_v3:source_")]
        r_tech3["ok"] = not r_tech3["issues"]
        r_tech3["source"] = r_tech3.get("source") or "llm_judge_inferred"

    # RevAI: soften Malcat-dependent stubs when Malcat is not installed.
    # Sections listed in _MALCAT_OPTIONAL_SECTIONS may be legitimately stubbed
    # without failing the quality gate — the pipeline produces faster, thinner
    # reports without Malcat, which is the accepted trade-off.
    for _report in (r_tech2, r_tech3):
        if not _MALCAT_INSTALLED and _report.get("stub_sections"):
            _kept = [s for s in _report["stub_sections"] if s not in _MALCAT_OPTIONAL_SECTIONS]
            if _kept != _report["stub_sections"]:
                _report["stub_sections"] = _kept
                _report["issues"] = [i for i in _report["issues"]
                                     if not (":stub_sections:" in i and any(
                                         m in i for m in _MALCAT_OPTIONAL_SECTIONS))]
                _report["ok"] = not _report["issues"]

    checks["master_v2"] = r_master
    checks["master_v3"] = r_master_v3
    checks["technical_v2"] = r_tech2
    checks["technical_v3"] = r_tech3
    checks["master_v3_present"] = len(master_v3) >= 1500
    checks["tech3_file_present"] = bool(tech3_md)

    # Cross-report consistency + factual-number sanity (2026-08-12, #2 night-run
    # publication gate): structural green is not enough — catch master-vs-tech
    # contradictions and claims that contradict the file's measured entropy.
    _entropy = _file_shannon_entropy(_sample_path_for(root, sha))
    from v2_lib import dynamic_analysis_status
    try:
        _dyn_status = dynamic_analysis_status(sha)
    except Exception:
        _dyn_status = None
    consistency = _cross_report_consistency(
        master_md, tech2_md, tech3_md, _entropy, _dyn_status,
        master_v3_md=master_v3)
    checks["cross_report_consistency"] = consistency
    for _viol in consistency.get("violations") or []:
        issues.append(_viol)

    # #6: trace each citation to its source-specific machine artifact and
    # review the full claim against the exact source row. Missing evidence or
    # reviewer failure is not a pass: a gate exception must never become green.
    try:
        from entailment import check_report_entailment
        _ent = check_report_entailment(sha, case_root=root,
                                       cached_only=cached_only)
    except Exception as _ent_exc:
        _ent = {"ok": False, "applicable": True, "status": "error",
                "reason": f"entailment check unavailable: {_ent_exc}"}
    checks["claim_entailment"] = _ent
    if not _ent.get("ok"):
        _ent_status = str(_ent.get("status") or "failed")
        # Name the actual cause in the ISSUE, not only inside the artifact: a
        # reviewer failure and a genuine claim failure are different problems,
        # and the audit summary is what an operator reads first (2026-10-24).
        _ent_reason = str(_ent.get("review_error") or _ent.get("reason") or "")[:200]
        issues.append(
            f"claim_entailment:{_ent_status}"
            + (f": {_ent_reason}" if _ent_reason else ""))
        for _v in (_ent.get("violations") or [])[:20]:
            issues.append(f"entailment:{_v.get('status')}:"
                          f"{str(_v.get('claim'))[:120]}")

    # #56 (c): the report must disclose the capabilities it could not examine.
    _capdisc = evaluate_capability_disclosure(
        root, sha, [master_md, master_v3, tech2_md, tech3_md])
    checks["capability_disclosure"] = _capdisc
    if not _capdisc.get("ok"):
        issues.append(_capdisc["violation"])

    # Deep agentic gates
    ag = _load(root / "deep_dive" / "agentic_deep_dive.json")
    checks["deep_checklist_ok"] = bool(ag.get("checklist_ok"))
    checks["deep_sql_deep_ok"] = bool(ag.get("sql_deep_ok"))
    if ag and not ag.get("checklist_ok"):
        issues.append("deep:checklist_ok_false")
    # SQL gate: fail only when SQL deep analysis was NOT attempted (agent skip).
    # An attempted SQL call that failed on infrastructure (ghidrasql server died,
    # no IDA binary, format unsupported) is an honest, documented outcome — the
    # sample is still analyzed by the other engines. Recorded (informational) in
    # checks, not in gate-failing issues.
    if ag and not ag.get("sql_deep_ok"):
        if not ag.get("sql_deep_attempted"):
            issues.append("deep:sql_deep_ok_false")
        else:
            checks["deep_sql_deep_unavailable"] = ag.get("sql_deep_unavailable") or "sql_failed"
            checks["deep_sql_deep_fail_reason"] = (ag.get("sql_deep_fail_reason") or "")[:160]

    for key in ("master_v2", "master_v3", "technical_v2", "technical_v3"):
        if not checks[key].get("ok"):
            issues.extend(checks[key].get("issues") or [f"{key}:failed"])
    if not checks["master_v3_present"]:
        issues.append("master_v3:missing_or_short")
    if not checks["tech3_file_present"]:
        issues.append("technical_v3:file_missing")

    # Do NOT fold stale pipeline-audit stage_ok into live quality.
    # Re-run audit after publish; stage_ok is advisory only here.
    pa = _load(root / "pipeline-audit.json")
    checks["pipeline_audit_all_green"] = bool(pa.get("all_green")) if pa else False

    # Check every published draft independently. A clean technical report must
    # not mask unsupported claims in either master report or the other version.
    checks["claimed_ioc_verification"] = {
        name: check.get("claimed_ioc_verification") or {}
        for name, check in (
            ("master_v2", r_master),
            ("master_v3", r_master_v3),
            ("technical_v2", r_tech2),
            ("technical_v3", r_tech3),
        )
    }
    _ioc_prov = verify_iocs_provenance(root)
    checks["iocs_provenance"] = _ioc_prov
    if _ioc_prov.get("present") and not _ioc_prov.get("ok"):
        issues.append(f"iocs_provenance:ungrounded:{len(_ioc_prov.get('ungrounded') or [])}")

    # Plan #14d, calibrated 2026-09-27 on the 56-case published corpus: behaviour
    # statements are cross-checked against the deterministic pe_imports high-signal
    # map, and the promotion to a blocking gate was REJECTED on the evidence
    # (54/54 flags were false positives; the 11-candidate contradiction form was
    # 11/11 specificity or dynamic-observation denials). Recorded, never gating.
    try:
        _surface, _surface_sources = collect_import_surface(root)
        _behavior = verify_behavior_prerequisites(
            tech3_md or tech2_md or master_md, _surface, packed=_is_packed(root))
        _behavior["import_surface_sources"] = _surface_sources
        _map_names, _map_used, _map_meta = _load_high_signal_map(root)
        _behavior["import_map"] = _map_meta
        _behavior["import_map_names"] = len(_map_names)
        checks["behavior_prerequisites"] = _behavior
    except Exception as exc:  # a check error must never break the gate
        checks["behavior_prerequisites"] = {"advisory": True, "error": str(exc)}

    ok = not issues
    return {
        "ok": ok,
        "quality_green": ok,
        "sha256": sha,
        "issues": issues,
        "checks": checks,
        "advisory": {
            "behavior_prerequisites": checks.get("behavior_prerequisites", {}),
        },
        "models": {
            "master": master_j.get("model"),
            "technical_v2": tech2_j.get("model"),
            "technical_v3": tech3_j.get("model"),
            "default_hint": os.environ.get("REVAI_LLM_MODEL", "configured via env"),
            "planner_hint": os.environ.get("REVAI_LLM_PLANNER_MODEL", "configured via env"),
            "judgment_hint": os.environ.get("REVAI_LLM_VERDICT_MODEL", "configured via env"),
        },
    }



# --- behavior prerequisites vs import surface (plan #14d; advisory) --------

#: Conservative behaviour -> required import surface. Only rules whose import
#: requirement is essentially definitional are listed: a behaviour reached
#: through an unlisted API would otherwise be reported as unsupported, which is
#: exactly the false negative this check exists to avoid. Keep this list short
#: and high-precision; anything ambiguous belongs in review, not here.
_BEHAVIOR_IMPORT_RULES = (
    (
        "process injection",
        ("process injection", "code injection", "dll injection", "process hollowing",
         "reflective load", "thread injection", "process doppelganging"),
        ("createremotethread", "ntcreatethreadex", "writeprocessmemory",
         "ntwritevirtualmemory", "queueuserapc", "setthreadcontext",
         "wow64setthreadcontext", "mapviewofsection", "ntmapviewofsection",
         "virtualallocex", "ntallocatevirtualmemory", "rtlmovememory"),
    ),
    (
        "persistence",
        ("persistence", "autostart", "run key", "registry run", "startup folder",
         "create a service", "installs itself"),
        ("regsetvalueex", "regsetvalue", "regcreatekeyex", "regcreatekey",
         "createservice", "openscmanager", "changeserviceconfig", "schtasks"),
    ),
    (
        "credential access",
        ("credential", "credential dumping", "stolen credentials", "browser password",
         "password stealer", "harvest passwords"),
        ("credread", "credenumerate", "cryptunprotectdata", "lsaopenpolicy",
         "samconnect", "minidumpwritedump", "ntquerysysteminformation"),
    ),
)


def _harvest_import_surface(node, out: set[str]) -> None:
    """Collect API-ish strings from import-bearing structures anywhere in the JSON."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ("api_match", "function", "name", "api") and isinstance(value, str):
                out.add(value.lower())
            elif key in ("imports", "imported_functions", "signals", "functions",
                         "top_rules", "dlls"):
                _harvest_import_surface(value, out)
            elif isinstance(value, (dict, list)):
                _harvest_import_surface(value, out)
    elif isinstance(node, list):
        for item in node:
            _harvest_import_surface(item, out)


# A plausible Win32 API identifier. The JSON harvest above also returns capa
# finding titles ("encrypt data using rc4 prga"), section names (".text") and
# Ghidra function names, which made the surface useless: the #14d calibration on
# 2026-09-27 found 0/27 behaviour APIs "present" in a real Win32 GUI sample purely
# because the surface was noise. Only identifier-shaped tokens count now, and the
# rejected count is recorded so the filter is auditable rather than silent.
_API_NAME_RE = re.compile(r"^[a-z_][a-z0-9_]{2,}$")
_REJECT_SAMPLE = (" ", ".", "/", "\\", "-")


def _accept_api_name(name: str) -> str:
    """Return the usable API name from a harvested token, or "" to reject it."""
    token = (name or "").strip().lower()
    if not token:
        return ""
    # module-qualified forms (gdi32.OFT) contribute the function part
    if "." in token:
        tail = token.rsplit(".", 1)[-1]
        token = tail if _API_NAME_RE.match(tail) else ""
    if not token or not _API_NAME_RE.match(token):
        return ""
    if any(ch in token for ch in _REJECT_SAMPLE):
        return ""
    return token


def _load_high_signal_map(root: Path) -> tuple[set[str], list[str], dict]:
    """Read the deterministic ``pe_imports`` high-signal map.

    Important property, established by the #14d calibration (2026-09-27): this
    artifact is a *curated* map of security-relevant imports (``{"engine":
    "pe_imports", "signal_count": n, "signals": [{"api_match": ...}]}``), NOT the
    full import table. Nothing in the evidence pack holds the full table, so the
    absence of an API here is not evidence of absence - which is why the check
    reports contradictions (provable) and keeps bare absence advisory.
    """
    names: set[str] = set()
    used: list[str] = []
    meta: dict = {"kind": "none", "signal_count": None}
    # quick_scan/pe-imports.json is the canonical artifact (#28, 2026-10-03):
    # quick_scan writes the tool's own map there, so the authoritative source
    # no longer has to be dug out of 00-tools-raw.json. The .txt spellings
    # predate it and stay for older cases.
    for rel in ("quick_scan/pe-imports.json", "pe-imports.txt",
                "quick_scan/pe-imports.txt", "deep_dive/pe-imports.txt"):
        path = root / rel
        if not path.is_file():
            continue
        try:
            raw = path.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        data: object = None
        try:
            data = json.loads(raw)
        except Exception:
            data = None
        before = len(names)
        if isinstance(data, dict):
            meta = {"kind": "pe_imports_high_signal_map",
                    "signal_count": data.get("signal_count")}
            signals = data.get("signals") or []
            for sig in signals:
                if isinstance(sig, dict):
                    for key in ("api_match", "api", "name", "function"):
                        token = _accept_api_name(str(sig.get(key) or ""))
                        if token:
                            names.add(token)
                else:
                    token = _accept_api_name(str(sig))
                    if token:
                        names.add(token)
        elif isinstance(data, list):
            meta = {"kind": "pe_imports_high_signal_map", "signal_count": len(data)}
            for sig in data:
                if isinstance(sig, dict):
                    token = _accept_api_name(
                        str(sig.get("api_match") or sig.get("api") or sig.get("name") or ""))
                else:
                    token = _accept_api_name(str(sig))
                if token:
                    names.add(token)
        else:
            # Plain-text dump: one API per line.
            for line in raw.splitlines():
                token = _accept_api_name(line)
                if token:
                    names.add(token)
        if len(names) > before:
            used.append(rel)
        break
    return names, used, meta


def collect_import_surface(root: Path) -> tuple[str, list[str]]:
    """Build the import surface used by the behaviour cross-check.

    Authority order: the deterministic ``pe_imports`` high-signal map, then
    structured import evidence from the tool JSONs, then - only if both are empty
    - the broader evidence text, which is a weaker source and is labelled as such.
    """
    names, used, _meta = _load_high_signal_map(root)
    if names:
        return "\n".join(sorted(names)), used
    structured: set[str] = set()
    for rel in ("quick_scan/00-tools-raw.json", "deep_dive/01-tools-raw.json",
                "deep_dive/02-signals.json"):
        path = root / rel
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        raw: set[str] = set()
        _harvest_import_surface(data, raw)
        before = len(structured)
        for token in raw:
            clean = _accept_api_name(token)
            if clean:
                structured.add(clean)
        if len(structured) > before:
            used.append(rel)
    if structured:
        return "\n".join(sorted(structured)), used
    text, evidence_used = collect_evidence_text(root)
    return text.lower(), [f"{u} (evidence-text fallback)" for u in evidence_used]


def _is_packed(root: Path) -> bool:
    for rel in ("packer.txt", "quick_scan/packer.txt"):
        path = root / rel
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace").lower()
        except Exception:
            continue
        if "packed" in text and "not packed" not in text:
            return True
        if "suspicious" in text or "high entropy" in text:
            return True
    return False


# A behaviour phrase only counts as a *claim* when the sentence asserting it is
# not negated and not a legend/catalogue mention. Calibration 2026-09-27: on the
# ghyte report, 6/6 flags were false positives - the report said "no registry or
# service imports", "not a persistence or exfil timer", "There is no mapping for
# ... persistence (T1547)" and a Maldev catalogue note. A report that correctly
# denies a behaviour was being recorded as claiming it.
_NEGATION_MARKERS = (
    "no ", "not ", "no.", "none", "never", "absent", "unsupported",
    "does not", "doesn't", "isn't", "cannot", "can't", "lacks", "lack of",
    "neither", "nor ", "unconfirmed", "no evidence", "not observed",
    "not recovered", "not reconstructed", "not supported",
)
# Hypothetical projection ("in a real-world scenario without analysis tools, it
# would likely ... establish persistence") affirms the behaviour; the negation in
# it modifies the *situation*, not the behaviour. Classifying that as a denial was
# the last of the three false-positive classes found in the 2026-09-27
# calibration, so the check stays advisory.
_AFFIRMATION_MARKERS = (
    "would likely", "would proceed", "would then", "in a real-world scenario",
    "it would", "would attempt", "likely establish", "expected to",
)
_CATALOGUE_MARKERS = (
    "catalog", "catalogue", "cheat sheet", "timeline_events", "capability map",
    "capability table", "no mapping for", "tactic list",
)
# A denial that is about *specificity or observation*, not about the behaviour's
# existence. Calibration 2026-09-27: every remaining candidate contradiction on the
# published corpus was one of these ("no specific registry keys ... were
# identified", "no persistence actions were observed" - in a report that claims
# persistence from static evidence). Counting them as denials of the behaviour
# produced 11 false flags across 56 human-reviewed case studies.
_DETAIL_QUALIFIERS = (
    "specific", "exact", "precise", "detail", "which key", "what key", "key path",
    "at runtime", "were observed", "was observed", "observed", "identified",
    "extracted", "recovered", "reconstructed", "injected into", "of the",
)


def _classify_sentence(sentence: str) -> str:
    """claim | negated | detail | catalogue - what a matched phrase is doing here.

    ``negated`` is only used when the sentence denies the behaviour's *existence*;
    a denial carrying a specificity/observation qualifier is ``detail`` and never
    counts as a contradiction.
    """
    low = sentence.lower()
    if any(marker in low for marker in _CATALOGUE_MARKERS):
        return "catalogue"
    if any(marker in low for marker in _AFFIRMATION_MARKERS):
        return "claim"
    if any(marker in low for marker in _NEGATION_MARKERS):
        if any(qualifier in low for qualifier in _DETAIL_QUALIFIERS):
            return "detail"
        return "negated"
    return "claim"


def _sentences(markdown: str) -> list[str]:
    """Line- and sentence-split, so a negation binds to the phrase it denies."""
    out: list[str] = []
    for line in (markdown or "").splitlines():
        line = line.strip()
        if not line:
            continue
        # Keep the table-row and bullet context: split on sentence enders only.
        parts = re.split(r"(?<=[.!?])\s+", line)
        for part in parts:
            part = part.strip()
            if part:
                out.append(part)
    return out


def verify_behavior_prerequisites(markdown: str, import_surface: str,
                                  packed: bool = False) -> dict:
    """Cross-check the report's behaviour statements against the PE import map.

    ADVISORY, and deliberately so. Promotion to a blocking gate was evaluated on
    2026-09-27 (plan #14d) against the 56-case published corpus and **rejected on
    the evidence**; the numbers are in `internal/IMPROVEMENT-PLAN.md` (#14d):

    1. The original form (phrase present + no API in the surface) produced 54 flags
       across 117 behaviour entries - **all false positives**. Absence from the
       ``pe_imports`` high-signal map proves nothing: that artifact is a curated
       subset of security-relevant imports, not the full import table, and no
       evidence-pack artifact holds the full table.
    2. A contradiction form (report *denies* a behaviour the map *shows*) cut that
       to 11 (9.4%), but reading all 11 showed every one was a denial of
       *specificity or dynamic observation* ("no **specific** registry keys were
       identified", "no persistence actions **were observed**") inside reports that
       claim the behaviour from static evidence. Phrase-level polarity cannot
       separate "X was not observed at runtime" from "X does not exist", so a gate
       here would have produced 11 false reds on human-reviewed case studies.

    What is reported, all measured and none of it gate-failing:
    ``contradictions``   denials of existence whose defining API *is* in the map
    ``uncorroborated``   claims with no defining API (advisory: absence is not proof)
    ``negated_mentions`` corroborated absences - the report denying a behaviour
    ``detail_mentions``  denials of specificity/observation, not of the behaviour
    ``catalogue_mentions`` legend/catalogue vocabulary
    """
    surface = (import_surface or "").lower()
    sentences = _sentences(markdown)
    checked: list[dict] = []
    contradictions: list[dict] = []
    uncorroborated: list[dict] = []
    negated_total = 0
    catalogue_total = 0
    detail_total = 0

    for behavior, phrases, required in _BEHAVIOR_IMPORT_RULES:
        matched: list[str] = []
        negated: list[str] = []
        catalogue: list[str] = []
        detail: list[str] = []
        for sentence in sentences:
            low = sentence.lower()
            hits = [p for p in phrases if p in low]
            if not hits:
                continue
            kind = _classify_sentence(sentence)
            if kind == "negated":
                negated.extend(hits)
            elif kind == "catalogue":
                catalogue.extend(hits)
            elif kind == "detail":
                detail.extend(hits)
            else:
                matched.extend(hits)
        if not (matched or negated or catalogue or detail):
            continue
        present = [api for api in required if api in surface]
        entry = {
            "behavior": behavior,
            "matched_phrases": list(dict.fromkeys(matched)),
            "negated_phrases": list(dict.fromkeys(negated)),
            "catalogue_phrases": list(dict.fromkeys(catalogue)),
            "detail_phrases": list(dict.fromkeys(detail)),
            "required_any": list(required),
            "present": present,
        }
        checked.append(entry)
        negated_total += len(entry["negated_phrases"])
        catalogue_total += len(entry["catalogue_phrases"])
        detail_total += len(entry["detail_phrases"])
        if present and entry["negated_phrases"]:
            contradictions.append(entry)
        elif entry["matched_phrases"] and not present:
            uncorroborated.append(entry)

    return {
        "advisory": True,
        "promotion": "rejected 2026-09-27 on the 56-case corpus; see docstring",
        "checked": len(checked),
        "unsupported": len(contradictions),
        "unsupported_items": contradictions,
        "contradictions": contradictions,
        "uncorroborated": len(uncorroborated),
        "uncorroborated_items": uncorroborated,
        "negated_mentions": negated_total,
        "catalogue_mentions": catalogue_total,
        "detail_mentions": detail_total,
        "packed": bool(packed),
        "analysis_incomplete": bool(packed and uncorroborated),
        "method": ("report sentences matching a behaviour phrase are classified as "
                   "claim / negated / detail / catalogue mention. A contradiction is a "
                   "denial of the behaviour's existence whose defining API is in the "
                   "deterministic pe_imports high-signal map. An unnegated claim with "
                   "no defining API is uncorroborated, never a gate: that map is a "
                   "curated subset, not the full import table. Packed samples report "
                   "'analysis incomplete'."),
    }


OUTPUT_FORMAT_CONTRACT = """
## OUTPUT FORMAT CONTRACT (mandatory — ASCII only)
Call the supplied `submit_report` function exactly once. Put the complete report
in its `markdown` field and, optionally, the document title in `title`. Do not
put the report in message text or return a JSON envelope in Markdown.

Markdown rules:
1. Use EXACT level-2 headings with ASCII apostrophe only: ## 11. What We Don't Know
   FORBIDDEN: curly apostrophe ('), smart quotes, em-dashes in headings.
2. Every required heading from the checklist MUST appear as `## <exact title>`.
3. Each non-appendix section MUST contain real analysis (≥180 chars), NOT "see appendix".
4. Copy evidence tables into the matching section. Cite (source: <engine>).
5. Do not invent runtime behavior. Empty Speakeasy/Frida → "not observed".
""".strip()
