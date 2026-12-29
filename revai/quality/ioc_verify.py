"""revai/quality/ioc_verify.py — IoC verification, scrubbing, redaction & evidence collection."""
from __future__ import annotations

import hashlib
import json
import os
import re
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
else:
    from citation_syntax import (
        has_citation_locator,
        is_disassembly_listing_line,
        is_tool_output_leak_line,
        parse_citation_annotations,
        strip_citation_annotations,
    )
    from report_schema import is_non_factual_markdown_line



# --- claimed-IOC fact verification (plan #10; enforced per report) ---

_CLAIM_URL_RE = re.compile(r"(?i)\b(?:hxxps?|https?|ftp)(?:\[:\]|:)?//[^\s\"'<>()\[\]{}\\]+")
# The trailing lookahead rejects a follow-on `.`/`[.]` + digit, so `1.2.3.4`
# inside `1.2.3.4.5` is not extracted as a four-octet claim -- the checker must
# not manufacture the partial value the scrubber would then mangle.
_CLAIM_IP_RE = re.compile(r"\b(?:\d{1,3}(?:\[\.\]|\.)){3}\d{1,3}(?!(?:\[\.\]|\.)\d)\b")
_CLAIM_DOMAIN_RE = re.compile(
    # RC-109 (re-run 29): a domain-shaped token INSIDE a file path is a
    # path segment, not a domain claim -- the writer restated the procmon
    # dll_sideload row `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\
    # mscoreei.dll` and the old lookbehind (`(?<![\w.-])`) did not reject a
    # separator, so `Microsoft.NET` was extracted and flagged as an
    # unverified domain while the evidence carries the full path verbatim.
    # The lookbehind now rejects a path separator before the token, and the
    # lookahead a backslash after it (a forward slash stays permitted so
    # `evil.com/gate.php` still extracts as a domain with a URL path).
    r"(?<![\w.\-/\\)])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\[\.\]|\.))+[a-z]{2,}(?![\w.\-\\])",
    re.IGNORECASE)
_CLAIM_HASH_RE = re.compile(r"\b[a-fA-F0-9]{32,64}\b")
#: The hive spellings a registry path may start with. Shared by the claim
#: extractor below and by its "this space does not continue the path" guard,
#: so the two can never drift apart about what a path root looks like.
_CLAIM_REGKEY_ROOT = r"HK(?:LM|CU|CR|U|CC|EY_[A-Z_]+)"
_CLAIM_REGKEY_RE = re.compile(
    r"(?i)\b(?:" + _CLAIM_REGKEY_ROOT + r")\\(?:[^\s\"'<>|]+"
    # A space continues the path ONLY for the path's own space-bearing
    # segments (`...\Windows NT\CurrentVersion\...`). The negative lookahead
    # is the load-bearing half: a registry path is an ATOMIC indicator, so it
    # ends where the next COMPLETE path begins. Without it, a sentence that
    # enumerates observed paths -- "...Services\Lcss\Type,
    # HKLM\...\Services\Lcss\Start" (S2 re-run 10, procmon_summary
    # persistence[2]) -- was read as ONE path, and two genuinely observed
    # indicators were then judged a single invented one
    # (`master_v2:report:unverified_iocs:1`). The evidence-side extractor
    # (_EVIDENCE_REGKEY_RE) has carried this guard since 2026-10-03; the
    # claim side never did.
    r"(?: (?=(?!" + _CLAIM_REGKEY_ROOT + r"\\)[A-Za-z0-9._-]+\\)"
    r"[^\s\"'<>|]*)?)*")
_CLAIM_EMAIL_RE = re.compile(r"\b[\w.+-]+(?:\[@\]|@)[\w-]+(?:(?:\[\.\]|\.)[\w-]+)+\b")

#: Provenance banner line: "> **RevAI provenance** — commit `<hash>` · engine ..."
#:
#: The optional `-<suffix>` matters: a deploy from a dirty tree writes
#: commit `<hash>-dirty`, and that is the normal state during development.
#: Requiring the closing backtick right after the hex run made this regex
#: miss every `-dirty` banner, which silently disabled the "a report cites
#: the commit of the deploy that generated it" exclusion -- after a redeploy
#: the stale cited commit was then reported as an unverified sha256
#: indicator, exactly the noise the exclusion exists to prevent. Found live
#: 2026-10-03 re-auditing winservices after repointing REVAI_COMMIT at the
#: pushed HEAD.
_PROVENANCE_BANNER_RE = re.compile(r"commit\s*`([0-9a-fA-F]{7,40})(?:-[a-z]+)?`")

#: Fenced code blocks. Illustrative snippets (and their placeholders) are not
#: indicator claims: a report that shows `pe.imphash() == "…"  // placeholder`
#: must not be audited as if it claimed a hash. Claims are collected from prose,
#: tables and list items only.
#:
#: The second alternative handles an UNTERMINATED fence: an odd number of ```
#: markers otherwise leaves everything after the last one classified as prose,
#: so indicators inside it were extracted as claims (and scrubbed) by one pass
#: while the fence-aware splitter kept them verbatim -- the two passes silently
#: disagreeing about what is code.
_FENCED_CODE_RE = re.compile(r"```.*?```|```.*\Z", re.DOTALL)
_REPORT_EXECUTION_COMMENT_RE = re.compile(
    r"<!--\s*execution:\s*sha256=[0-9a-f]{64};\s*"
    r"run_id=[0-9a-f]{32};\s*mode=[^;\r\n]+;\s*"
    r"evidence_manifest_sha256=[0-9a-f]{64}\s*-->",
    re.IGNORECASE,
)

#: Canonical persistence templates: cited as verification targets ("RegSetValue
#: under HKCU\...\Run (or equivalent) — not observed") far more often than as
#: observed artifacts. Both hive spellings are accepted -- `HKCU\...` and
#: `HKEY_CURRENT_USER\...` name the identical hive, and treating them
#: differently inside one report is incoherent (before 2026-10-03 the short
#: form was excluded as a template while the long form of the same fabrication
#: was flagged unverified).
#: Excluded ONLY when used as a verification target (see
#: _CANONICAL_TEMPLATE_TARGET_RE); if a tool did observe the key, the evidence
#: match verifies it normally; and a bare unobserved assertion ("persists via
#: HKCU\...\Run") is a claim like any other -- it goes to `unverified` and the
#: scrubber neutralises it.
_CANONICAL_REGISTRY_TEMPLATE_RE = re.compile(
    r"^(?:hk(?:cu|lm|cr)|hkey_current_user|hkey_local_machine|hkey_classes_root)"
    r"\\software\\microsoft\\windows\\currentversion\\"
    r"run(?:once|services)?$")

#: Phrases that mark a canonical template mention as a verification target
#: rather than an assertion about the sample. Matched against the same window
#: _is_guidance_reference uses (whole bullet, or sentence in prose), so a
#: mention in a sentence that ASSERTS the behavior ("persists via ...") never
#: qualifies.
_CANONICAL_TEMPLATE_TARGET_RE = re.compile(
    r"(?i)\b(?:not\s+observed|not\s+detected|no\s+evidence|no\s+specific|"
    r"absen(?:t|ce)|"
    r"did\s+not|or\s+equivalent|would\s+(?:indicate|suggest|be)|"
    r"appears\s+in\s+the\s+evidence|presence\s+of|if\s+present|"
    r"persistence\s+check|"
    r"monitor|watch|check|hunt|verify|look\s+for)\b")

#: An abbreviated registry path, e.g. `HKCU\...\Run` or
#: `HKEY_CURRENT_USER\...\Run`. This is ordinary analyst shorthand for a class
#: of locations: it names a mechanism, not a single path, so it can never match
#: the evidence verbatim. The canonical template above only ever matched the
#: fully written-out path, so every elided path fell through to the verbatim
#: comparison and was reported unverified -- which is how winservices and
#: win32k_dll each ended up with a red audit for the prose `HKCU\...\Run`.
_ELIDED_REGISTRY_RE = re.compile(
    r"^(?:hk(?:cu|lm|cr|u|cc)|hkey_[a-z_]+)"
    r"(?:\\(?:…|\.\.\.))"      # at least one elided segment
    r".*$",
    re.IGNORECASE)

#: Imperative defender guidance. A registry path named inside one of these is a
#: location the report tells the analyst to inspect, clean, or GO AND COLLECT
#: EVIDENCE ABOUT -- not an indicator the report claims the sample produced.
#: Both survivors on the real audits were exactly this:
#:
#:   winservices  "**Registry:** Monitor `RegSetValueExA` ... on
#:                 `HKLM\...\FirewallPolicy` and the `Run` key"
#:   win32k_dll   "2. Remove registry persistence entries:
#:                 - HKLM\Software\Microsoft\Windows NT\...\UserList"
#:   WannaCry     "Resolution: execute the sample in an isolated VM ... capture
#:                 the full process tree, registry writes under
#:                 HKLM\\SYSTEM\\CurrentControlSet\\Services\\*, and ..."
#:
#: The third is the same speech act as the first two and was the last one this
#: exemption missed: the verbs that name COLLECTING FUTURE EVIDENCE (capture,
#: collect, obtain, execute, re-run) were absent, so a path the report
#: recommended gathering data about was read as an assertion that the sample
#: wrote there. WannaCry's audit stayed red on
#: `report:unverified_iocs:1` with exactly that path, across two reports where
#: the SAME path was correctly excused in one and counted as a claim in the
#: other.
#:
#: Same speech act as the canonical persistence template already exempted above
#: ("a verification target, not an observed artifact"). Counted and reported
#: under `guidance_references`, never silently dropped.
_GUIDANCE_VERB_RE = re.compile(
    r"(?i)\b(?:monitor|watch|remove|delete|clean|purge|inspect|scan|check|"
    r"audit|remediate|remediation|verify|look\s+for|hunt|clear|close|"
    # evidence-collection guidance: what the analyst should go and capture
    r"capture|collect|obtain|execute|gather|re-?run|confirm|reproduce|"
    r"triage|investigate|analyse|analyze|review)\b")

#: A path named inside a question about future observation ("whether
#: RegDeleteKeyW targets keys outside ...") is a verification target, not an
#: assertion that the sample touched it. The 2026-10-20 technical report used
#: this construction for its dynamic-monitoring plan, and the literal hive paths
#: were counted as unverified sample indicators.
_VERIFICATION_TARGET_RE = re.compile(
    r"(?i)\bwhether\b[^.;\n]{0,120}\b(?:targets?|writes?|creates?|accesses?|"
    r"uses?|touches?|modifies?|deletes?|reads?|opens?)\b[^.;\n]{0,80}"
    r"\b(?:outside|beyond|unexpected|other|different)\b")

#: Conditional defender guidance ("If an environment monitors ...", "If a
#: dynamic detonation is performed, focus monitoring on ..."), which names a
#: location to watch rather than one the report attributes to the sample. Kept
#: narrower than a bare "if" so an observed conditional write is still judged
#: as a claim.
_CONDITIONAL_GUIDANCE_RE = re.compile(
    r"(?i)\bif\s+(?:an?\s+)?(?:environment|analyst|organisation|organization|"
    r"defender|edr|monitor(?:ing)?|dynamic\s+(?:detonation|analysis)|"
    r"detonation|re-?run|execution)\b")

#: A markdown/numbered list item, whose line is the unit of guidance.
_BULLET_RE = re.compile(r"(?:[-*+]\s+|\d+[.)]\s+)")

#: A concrete registry path as it appears in raw tool evidence.
#:
#: Segments may contain a space (`Windows NT`), but ONLY when the segment is
#: followed by another separator -- each continuation word after the space must
#: start uppercase AND be followed by `\`. The strictness is load-bearing in
#: both directions: without it the extractor stopped at the space and read
#: `...\Microsoft\Windows NT\CurrentVersion\Winlogon` as `...\Microsoft\Windows`,
#: so an elided claim of the real Winlogon path could never ground (2026-10-03);
#: with a looser space rule, prose after a path ("HKCU\Run and HKLM\RunOnce")
#: would be swallowed into one candidate whose tail then falsely grounds
#: claims the evidence does not support.
_EVIDENCE_REGKEY_RE = re.compile(
    r"(?i)\b(?:HK(?:LM|CU|CR|U|CC|EY_[A-Z_]+)|HKEY_[A-Z_]+"
    # RC-82: the raw tool evidence (Frida's registry file_effects) writes
    # HKLM-subtree paths WITHOUT the hive prefix, rooted at the branch
    # itself (`SYSTEM\CurrentControlSet\Services\...`). The root is
    # registry-shaped only when CurrentControlSet follows, so the lookahead
    # keeps ordinary `SYSTEM32\...` strings out.
    r"|SYSTEM(?=\\CurrentControlSet))"
    r"(?:\\[^\s\"'<>|)\n]{2,}(?:[ \t]+[A-Z][^\s\"'<>|)\n]*(?=\s*\\))*)+")

#: Hive aliases, so `HKCU\...\Run` and `HKEY_CURRENT_USER\...\Run` are
#: recognised as naming the same location. Keyed by the long form.
_REGISTRY_HIVE_ALIASES = {
    "hkey_current_user": "hkcu",
    "hkey_local_machine": "hklm",
    "hkey_classes_root": "hkcr",
    "hkey_users": "hku",
    "hkey_current_config": "hkcc",
}


def _regkey_parts(value: str) -> tuple[str, list[str]] | None:
    """Split a registry path into (canonical hive, subkeys). None if malformed."""
    raw = (value or "").strip().strip("\\").replace("/", "\\")
    if not raw or "\\" not in raw:
        return None
    head, _, rest = raw.partition("\\")
    hive = head.strip().lower()
    hive = _REGISTRY_HIVE_ALIASES.get(hive, hive)
    subkeys = [s.strip().lower() for s in rest.split("\\") if s.strip()]
    return (hive, subkeys) if subkeys else None


def _ground_elided_regkey(plain: str, evidence: str) -> str | None:
    r"""Resolve an abbreviated registry path to a concrete one in the evidence.

    ``HKCU\...\Run`` is not an indicator that can be matched verbatim, so the
    verifier has to decide whether it *corresponds* to observed evidence. It
    does when the evidence contains a concrete path under the same hive whose
    subkeys include the one the report named -- that is what makes it a
    legitimate reference to an observed Run-key write rather than a generic
    persistence claim.

    The named segment may appear anywhere in the candidate's path, not only as
    its final subkey: real evidence lines carry a value name after the key
    (``...\Winlogon\Shell = explorer.exe``), and requiring the claim's segment
    to be the LAST one would leave the very paths analysts abbreviate most
    ungrounded. Exact-tail matches still win over deeper ones.

    This is a stricter test than exempting elisions outright: an elided path
    with nothing corresponding in the evidence still lands in ``unverified``.
    The matched concrete path is returned so the finding can show what the
    abbreviation referred to.
    """
    parsed = _regkey_parts(plain)
    if not parsed:
        return None
    hive, subkeys = parsed
    # Skip the elision segment itself: it names no real location, so it can never
    # be matched. Everything the claim ACTUALLY names is what the candidate must
    # carry.
    named = [s for s in subkeys if s not in (".", "..", "…", "...")]
    if not named:
        return None

    text = evidence or ""
    best: tuple[tuple[int, int], str] | None = None
    for m in _EVIDENCE_REGKEY_RE.finditer(text):
        candidate = m.group(0)
        cparsed = _regkey_parts(candidate)
        if not cparsed:
            continue
        chive, csubkeys = cparsed
        if chive != hive or not csubkeys:
            continue
        # EVERY named segment must appear in the candidate, in the order the
        # claim wrote them.
        #
        # Matching on the last segment alone made a single shared leaf enough to
        # ground a path -- so `HKLM\...\Services\MyDriver\Parameters` was
        # "verified" against `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\
        # Parameters\Interface`, and `HKCU\...\Policies\Explorer\Run` against
        # the real `HKCU\...\CurrentVersion\Run` (review finding MEDIUM-2,
        # 2026-10-03). Both are common segment names an LLM reaches for when
        # writing from training data, so the loose rule converted fabrication
        # into GREEN -- strictly worse than failing to ground it, because the
        # gate then certifies the invented path.
        ci = 0
        for seg in named:
            while ci < len(csubkeys) and csubkeys[ci] != seg:
                ci += 1
            if ci >= len(csubkeys):
                break
            ci += 1
        else:
            # Exact tail match ranks first regardless of depth; among equal
            # ranks, the deepest path is the most specific corroboration.
            rank = (0 if csubkeys[-1] == named[-1] else 1, len(csubkeys))
            if best is None or rank > best[0]:
                best = (rank, candidate)
    return best[1] if best else None


def _canonical_regkey_identity(parsed: tuple[str, list[str]]) -> tuple[str, list[str]]:
    r"""The hive identity a registry path is verified under.

    The raw tool evidence writes HKLM-subtree paths WITHOUT the hive prefix
    (`SYSTEM\CurrentControlSet\...`), while reports write the same key as
    `HKLM\SYSTEM\CurrentControlSet\...`. Both spellings are the same key:
    when the claim's hive is hklm and its first subkey names the SYSTEM
    branch, the identity is the SYSTEM hive with that segment consumed.
    """
    hive, subkeys = parsed
    if hive == "hklm" and subkeys[:1] == ["system"]:
        return ("system", subkeys[1:])
    return (hive, subkeys)


def _evidence_has_regkey(plain: str, evidence: str) -> str | None:
    r"""The concrete evidence path with this hive AND subkey list, or None.

    Substring matching cannot verify a canonical-path claim across hive
    spellings: the evidence's `HKCU\Software\...\Run` does not contain the
    literal `HKEY_CURRENT_USER\Software\...\Run`, so the long spelling of an
    OBSERVED key failed verification while the short spelling of the same key
    passed. Comparison is on the parsed hive + full subkey list, which is
    stricter than a substring in every other respect.

    RC-82: a claim may cite a VALUE under an observed key -- the writer writes
    `KEY\Type` where the evidence observed `KEY` (the S2 re-run cited
    `...\Services\Lcss\Type` for a key the dynamic pack's file_effects carry
    as `SYSTEM\...\Services\Lcss`). The trailing segment is tried as a value
    name: ONE segment only, and the remaining path must match exactly -- an
    invented deep path still fails (its parent is not evidence-present).
    """
    parsed = _regkey_parts(plain)
    if not parsed:
        return None
    identity = _canonical_regkey_identity(parsed)
    candidates = list(_EVIDENCE_REGKEY_RE.finditer(evidence or ""))
    for m in candidates:
        cparsed = _regkey_parts(m.group(0))
        if cparsed is None:
            continue
        if _canonical_regkey_identity(cparsed) == identity:
            return m.group(0)
    # The value-name fallback: one trailing segment, exact parent match.
    if len(identity[1]) > 1:
        parent = (identity[0], identity[1][:-1])
        for m in candidates:
            cparsed = _regkey_parts(m.group(0))
            if cparsed is None:
                continue
            if _canonical_regkey_identity(cparsed) == parent:
                return m.group(0)
    return None


def _claim_context_window(scan: str, start: int, end: int) -> str:
    r"""The text a reader would hold in mind at this position.

    The scope has to match the unit the reader sees, and choosing it wrong is
    how this class of check launders real claims:

      * inside a list item, the whole bullet is the unit -- both real cases are
        bullets ("Remove ... - HKLM\...\UserList (delete added values)")
      * in running prose, the unit is the sentence. Scoping to the LINE would
        let "Remove persistence. The observed write was X" excuse X, which is
        exactly backwards.

    A guidance verb anywhere else in the document must not reach across a
    section boundary, which is why neither scope extends beyond the item.
    """
    text = scan or ""
    line_start = text.rfind("\n", 0, start) + 1
    nxt_nl = text.find("\n", end)
    line_end = nxt_nl if nxt_nl != -1 else len(text)
    line = text[line_start:line_end]

    stripped = line.lstrip()
    if _BULLET_RE.match(stripped):
        return line
    sent_start = max(text.rfind(".", 0, start),
                     text.rfind(";", 0, start),
                     text.rfind("!", 0, start),
                     line_start - 1) + 1
    return text[sent_start:line_end]


def _is_guidance_reference(scan: str, raw: str,
                           spans: dict[tuple[str, str], list[tuple[int, int]]]) -> bool:
    r"""True when a registry path is named inside defender guidance.

    A path counts as guidance only when EVERY occurrence sits in a guidance
    window. Classifying on the first occurrence alone laundered the opposite
    direction: a value first mentioned in "Monitor ..." guidance and later
    asserted bare ("The sample writes to X") was excused by its first mention
    and never judged as the claim it also was.
    """
    text = scan or ""
    span_list = spans.get(("registry_key", _plain_claim(raw or "").lower()))
    if not span_list:
        return False
    for start, end in span_list:
        window = _claim_context_window(text, start, end)
        if not (_GUIDANCE_VERB_RE.search(window)
                or _VERIFICATION_TARGET_RE.search(window)
                or _CONDITIONAL_GUIDANCE_RE.search(window)):
            return False
    return True


def _claims_text(markdown: str) -> str:
    """Narrative text without code blocks or the generated run identity tag."""
    text = _FENCED_CODE_RE.sub("\n", markdown or "")
    return _REPORT_EXECUTION_COMMENT_RE.sub("\n", text)


#: RFC 5737 documentation ranges + loopback/unspecified: these are placeholders
#: in prose (examples), never claims about the sample.
_DOC_IP_PREFIXES = ("192.0.2.", "198.51.100.", "203.0.113.", "127.", "0.0.0.0")

#: Well-known cryptographic digests of empty payloads (0-byte content).
#: Reverse engineers and analysts reference these in notes when explaining
#: zero-length structures or string prefixes (RC-65, run 2a02b50282ab).
_EMPTY_PAYLOAD_HASHES = frozenset({
    "d41d8cd98f00b204e9800998ecf8427e",  # MD5("")
    "da39a3ee5e6b4b0d3255bfef95601890afd80709",  # SHA1("")
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  # SHA256("")
})



def _is_doc_placeholder_ip(value: str) -> bool:
    v = (value or "").strip().strip(".")
    return v.startswith(_DOC_IP_PREFIXES) or v == "255.255.255.255"


def _is_private_range_ip(value: str) -> bool:
    """RFC 1918 / CGNAT / link-local ranges (RC-38a, 2026-11-01).

    A private-range address in report prose is network-environment context,
    not a hunt target: every LAN uses these, the checker's own vendor-domain
    doctrine says exactly this class is not an indicator, and an UNVERIFIED
    private IP means the writer invented a generic LAN address -- the same
    measured noise as the benign-domain class (RC-31b). A private IP that
    the evidence corpus actually contains stays VERIFIED (present in
    evidence); only the invented ones land here.
    """
    v = (value or "").strip().lstrip(".").split("/")[0]
    parts = v.split(".")
    if len(parts) != 4 or not all(p.isdigit() and 0 <= int(p) <= 255
                                  for p in parts):
        return False
    a, b = int(parts[0]), int(parts[1])
    return (a == 10                     # RFC 1918: 10/8
            or (a == 172 and 16 <= b <= 31)   # RFC 1918: 172.16/12
            or (a == 192 and b == 168)         # RFC 1918: 192.168/16
            or (a == 100 and 64 <= b <= 127)   # CGNAT: 100.64/10
            or a == 169 and b == 254)          # link-local 169.254/16

#: Only indicators whose final label is a real TLD count as domain claims.
#: Without this, prose and code identifiers ("powershell.exe",
#: "capability.attack.execution") parse as domains and inflate the unverified set.
_KNOWN_TLDS = frozenset("""
com net org edu gov mil int io co ai app dev me us uk de fr nl it es pl ru ua
tr cn jp kr in br mx ca au nz ch se no fi dk be at cz gr pt ro hu bg hr sk si
rs lt lv ee il sa ae eg za ng ke gh pk bd vn th sg my id ph hk tw
info biz top xyz site online live club shop store tech space website world
cc tv pw su tk ml ga cf gq ws to fm am nu la sh st ws
""".split())


_CODE_SYMBOL_PREFIXES = frozenset({
    "main", "runtime", "syscall", "context", "sync", "reflect", "crypto",
    "internal", "os", "io", "net", "fmt", "strings", "bytes", "encoding",
    "time", "math", "errors", "sort", "path", "filepath", "bufio", "regexp",
    "unicode", "strconv", "unsafe", "atomic", "http", "json", "binary", "hex",
    "base64", "tls", "x509", "cipher", "aes", "sha256", "sha512", "md5", "rc4",
})


def _looks_like_code_symbol(raw: str, scan: str = "", start: int = 0, end: int = 0) -> bool:
    """True for Go/C#/Python/Rust qualified symbols that happen to end in a ccTLD.

    Examples: `context.Co`, `main.ME`, `syscall.Ru`, `runtime.Go`, `fmt.Println`.
    Defanged tokens (`[.]`) and URL hosts (`http://`/`https://`) are NEVER treated
    as code symbols.
    """
    if "[.]" in raw or "://" in raw:
        return False
    if scan:
        pre = scan[max(0, start - 10):start].lower()
        if pre.endswith(("http://", "https://", "ftp://", "hxxp://", "hxxps://", "[:]//")):
            return False
        post = scan[end:min(len(scan), end + 2)]
        if post and post[0] in ("(", "{", "[", ":"):
            return True
    plain = raw.strip(".")
    if "." not in plain:
        return False
    parts = plain.split(".")
    last = parts[-1]
    first = parts[0].lower()
    # Known Go stdlib/package prefix with a non-URL two-part or CamelCase identifier
    # (e.g., `context.Co`, `main.ME`, `syscall.Ru`, `main.isSandbox`).
    if len(parts) == 2 and first in _CODE_SYMBOL_PREFIXES:
        return True
    # Mixed-case or ALL-CAPS short identifier right after dot (e.g., `foo.Co`, `bar.ME`)
    # when the token is not purely lowercase or purely capitalized prose/domain.
    if len(parts) == 2 and last.isupper() and len(last) <= 3 and parts[0].islower():
        return True
    if len(parts) == 2 and len(last) <= 3 and last[0].isupper() and any(c.islower() for c in last):
        # e.g., `context.Co`, `syscall.Ru` (lowercase pkg + TitleCase 2-3 char symbol)
        if parts[0].islower():
            return True
    return False


def _looks_like_domain(value: str) -> bool:
    plain = _plain_claim(value).strip(".")
    if plain.count(".") < 1:
        return False
    tld = plain.rsplit(".", 1)[-1].lower()
    return tld in _KNOWN_TLDS


_REPORT_METADATA_PREFIX_RE = re.compile(
    r"^(?:>\s*)?(?:\*\*(?:sha-?256|generated_at|pipeline|source|run_id)"
    r"\*\*\s*:|_(?:generated|pipeline)\b|<!--\s*section:|"
    r"\*\*revai provenance\b|_\(local build\b)",
    re.IGNORECASE,
)


def _split_report_sentences(text: str) -> list[str]:
    """Split prose without treating punctuation inside citations as prose.

    Evidence locators often quote tool output containing periods or ellipses.
    Splitting those locators first made a valid citation appear detached from
    its claim. A citation after terminal punctuation belongs to the preceding
    claim, while the next sentence must still be checked independently.
    """
    value = (text or "").strip()
    if not value:
        return []
    spans = {
        int(annotation["start"]): int(annotation["end"])
        for annotation in parse_citation_annotations(value)
        if annotation.get("start") is not None and annotation.get("end") is not None
    }
    parts: list[str] = []
    start = 0
    index = 0
    while index < len(value):
        annotation_end = spans.get(index)
        if annotation_end is not None:
            index = annotation_end
            continue

        char = value[index]
        if char not in ".!?":
            index += 1
            continue

        punctuation_end = index + 1
        if char == ".":
            if index > 0 and value[index - 1] == ".":
                index += 1
                continue
            while punctuation_end < len(value) and value[punctuation_end] == ".":
                punctuation_end += 1
            # RC-107 (re-run 27): a run of TWO or more periods is an
            # ellipsis -- malcat truncates its string summaries with ".."
            # ("This program mus.."), and treating that as a sentence end
            # orphaned the row-label fragment (`- [malcat.views.strings[8]]
            # ea=80, summary=This program mus..`) from the citation that
            # follows it on the same line: three uncited claims on the
            # technical_v2. The docstring's own rule -- evidence locators
            # quote tool output containing periods OR ELLIPSES -- applied to
            # citation-internal punctuation only. An ellipsis is not a
            # sentence terminator; the citation requirement is unchanged
            # (the whole sentence is still checked).
            if punctuation_end - index >= 2:
                index = punctuation_end
                continue

        next_start = punctuation_end
        while next_start < len(value) and value[next_start].isspace():
            next_start += 1
        if next_start == punctuation_end and next_start not in spans:
            index = punctuation_end
            continue

        if next_start in spans:
            # Attach one or more citations that follow the sentence-ending
            # punctuation, then resume at the next prose character.
            cursor = spans[next_start]
            while True:
                while cursor < len(value) and value[cursor].isspace():
                    cursor += 1
                if cursor not in spans:
                    break
                cursor = spans[cursor]
            # Citation annotations stop before punctuation that follows the
            # closing parenthesis, e.g. ``claim. (source: ..., row: ...).``
            # Consume that punctuation with the cited sentence so it cannot
            # become a standalone, apparently uncited claim.
            while cursor < len(value) and value[cursor] in ".!?":
                cursor += 1
            parts.append(value[start:cursor].strip())
            start = cursor
            index = cursor
            continue

        if next_start >= len(value):
            parts.append(value[start:punctuation_end].strip())
            start = len(value)
            break

        parts.append(value[start:punctuation_end].strip())
        start = next_start
        index = next_start

    if start < len(value):
        parts.append(value[start:].strip())
    return [part for part in parts if part and any(char.isalnum() for char in part)]


def uncited_report_claims(markdown: str) -> list[str]:
    """Return narrative assertions that lack a nearby source citation.

    Every factual table row and narrative assertion requires a concrete source
    citation with a row/rule locator; a populated Source or Evidence cell alone
    does not bind the claim to an observation.
    Fenced evidence dumps are excluded because they are source material, while
    narrative that interprets them must remain cited.
    This is a structural coverage check; it does not claim that a citation
    semantically entails the sentence.
    """
    if not markdown:
        return []

    lines: list[str] = []
    in_fence = False
    for line in markdown.splitlines():
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if not in_fence:
            lines.append(line)

    uncited: list[str] = []
    in_table = False
    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            in_table = False
            continue
        # The claim-level schema renders assessment/recommendation/note blocks
        # with a fixed marker. These are explicitly non-factual and do not need
        # a citation, but their text is still scanned for claimed indicators.
        # The marker is the only exemption: unmarked prose remains a claim.
        if is_non_factual_markdown_line(line):
            in_table = False
            continue
        # Machine-rendered verdict lines are pipeline output, not model
        # claims (#6-a, 2026-10-29): the RC-04b calibration blockquote is
        # printed by the publisher itself (its provenance is the publish
        # record and verdict-calibration.json), and it read as two uncited
        # claims on run b4e280408534. A blockquote line that is not the
        # calibration marker stays a claim.
        if line.startswith(">") and "[verdict calibration]" in line.lower():
            in_table = False
            continue
        if line.startswith("|"):
            cells = [cell.strip() for cell in line.strip("|").split("|")]
            if not in_table:
                in_table = True
                continue
            if all(re.fullmatch(r"\s*:?-{2,}:?\s*", cell) for cell in cells):
                continue
            # The verdict panel row is the report's own structured verdict
            # statement (#6-a): machine-checked by the verdict locks and the
            # panel-agreement gate, not a claim that needs a citation. Match
            # the exact panel shapes the locks read (| Verdict | ... | and
            # | **Final** | ... |); any other row stays a claim.
            if cells and re.fullmatch(
                    r"(?:\*\*)?(?:verdict|final)(?:\*\*)?", cells[0],
                    re.IGNORECASE):
                continue
            # A populated Evidence/Source cell is not provenance by itself.
            # Require a parseable citation with a concrete row locator so the
            # entailment gate can resolve this exact row to a run artifact.
            if not has_citation_locator(line):
                excerpt = re.sub(r"\s+", " ", line)
                uncited.append(excerpt[:240])
            continue

        in_table = False
        if line.startswith("#") or line.startswith("<!--"):
            continue
        # RC-18: a disassembly listing that leaked outside a code fence is
        # source material, not a narrative claim. The schema rejects such
        # blocks at generation time; this keeps any that still slip through
        # from inflating uncited_claims (run 65be0144: 12 listing lines).
        if is_disassembly_listing_line(line):
            continue
        # RC-102 (re-run 21): verbatim tool-output lines the writer leaked
        # outside a code fence (the UPX banner/table, single-line JSON
        # key/value fragments) are source material restated, not claims --
        # the same class as the disassembly listing RC-18 exempts. Tight
        # shapes: exact banner prefixes and a fullmatch JSON key/value
        # fragment, so a claim cannot be laundered into the exemption.
        if is_tool_output_leak_line(line):
            continue
        # Bold-only labels are markdown headings even when the author chose
        # not to use ``#`` syntax. Treating these as unsupported factual claims
        # avoids treating a bold label as an unsupported factual assertion.
        if re.fullmatch(r"(?:[-*+]\s+)?\*\*[^*\n]+\*\*\s*:?[：:]?", line):
            continue
        if _REPORT_METADATA_PREFIX_RE.match(line):
            continue

        # Numbered-list syntax is not part of the claim. Without this removal,
        # the sentence splitter treated `1.` as a standalone uncited assertion
        # before it reached the actual list item.
        if re.fullmatch(r"\d+[.)]", line):
            continue
        prose_line = re.sub(r"^\s*\d+[.)]\s+", "", raw_line)
        for sentence in _split_report_sentences(prose_line):
            claim = re.sub(r"\s+", " ", sentence).strip()
            claim = re.sub(r"^(?:[-*+]\s+|>\s*)+", "", claim)
            # A source label alone is not a traceable citation. The entailment
            # checker classifies it as source-only because a reviewer cannot
            # locate the observation. Require a concrete row/rule locator in
            # narrative and table citations.
            if has_citation_locator(claim):
                continue
            if _REPORT_METADATA_PREFIX_RE.match(claim):
                continue
            if claim.lower().startswith((
                "this report ", "this section ", "in this section ",
                "all citations ", "citation format ", "the following sections ",
                "the following tables reproduce ", "every row is cited ",
                "the table below ", "the following table ",
                "the summary below ", "the figure below ",
                "the following figure ", "the list below ",
                "the timeline below ", "the chart below ",
                "the evidence trail below ",
            )):
                continue
            uncited.append(claim[:240])
    return uncited


# Backwards compatibility for existing in-repo callers and focused tests.
_uncited_report_claims = uncited_report_claims

#: Evidence files worth searching, most specific first. Anything absent is
#: skipped, so a scripted run without a dynamic pack still verifies statically.
_EVIDENCE_FILES = (
    "deep_dive/05-deep-dive.json",
    "deep_dive/01-tools-raw.json",
    "deep_dive/02-signals.json",
    "deep_dive/agentic_deep_dive.json",
    "quick_scan/00-tools-raw.json",
    "dynamic-analysis-status.json",
    "winre_runtime_leads.json",
    # The YARA-generation stage records the sample's imphash and emitted rule
    # metadata here. Reports cite that artifact for exact hashes and detection
    # claims, so excluding it made the scrubber replace a valid imphash with an
    # "unobserved" marker (seen on the 2026-10-16 integrated report run).
    "rule.yara.json",
    "iocs.json",
    "verdict.json",
    "evidence-pack.md",
    "deep-dive-agentic-history.json",
    "evidence/strings.txt",
    "evidence/raw-strings.txt",
)


def _plain_claim(value: str) -> str:
    """Undefang a claimed indicator for matching (the original is kept for output)."""
    for token in ("[.]", "[dot]", "(.)"):
        value = value.replace(token, ".")
    value = value.replace("[:]", ":").replace("[@]", "@").replace("[at]", "@")
    # Collapse runs of backslashes. A registry path written inside markdown is
    # escaped, so the same path reaches us as both `HKCU\Software\...` and
    # `HKCU\\Software\\...`. Left alone they hash to two different claims, so one
    # indicator was counted twice in `unverified_items` (win32k_dll, 2026-10-02:
    # HKEY_CURRENT_USER Run key reported as two separate unverified claims), and
    # an ELIDED path escaped detection entirely -- `\\` followed by `...` does not
    # match _ELIDED_REGISTRY_RE, which expects one separator then the ellipsis, so
    # the escaped spelling fell through to a verbatim evidence comparison and was
    # flagged unverified when the shorthand form would have been grounded.
    value = re.sub(r"\\{2,}", r"\\", value)
    return re.sub(r"^hxxps?", "http", value, flags=re.IGNORECASE)


def _provenance_commit() -> str:
    """The deployed pipeline commit (as shown in the provenance banner), or ''.

    Same lookup as v2_lib.revai_provenance: REVAI_COMMIT env or
    /opt/revai/config/REVAI_COMMIT (written by scripts/deploy.sh). The
    `-dirty` suffix is stripped so only the hash itself is compared.
    """
    commit = (os.environ.get("REVAI_COMMIT") or "").strip()
    if not commit:
        try:
            commit = Path("/opt/revai/config/REVAI_COMMIT").read_text(
                encoding="utf-8"
            ).strip()
        except Exception:
            return ""
    return commit.lower().removesuffix("-dirty")


def _sample_sha256() -> str:
    """The analysed sample's sha256, when the caller can tell us which it is.

    Read from REVAI_CASE_DIR, which the stages set -- NOT from the report's own
    `sha256:` line, because a claim must never be used to exempt itself.

    The case dir is `logs/<sha>/<mode>/` (the mode-keyed layout), so the sha is
    one level UP from the directory name, not the name itself. Returns '' when
    unknown, which exempts nothing.
    """
    case = os.environ.get("REVAI_CASE_DIR", "").strip()
    if not case:
        return ""
    # the deepest 64-hex component wins: logs/<sha>/<mode>/, but tolerate a bare
    # logs/<sha> as well
    for part in reversed(Path(case).parts):
        if re.fullmatch(r"[0-9a-fA-F]{64}", part):
            return part.lower()
    return ""


def _report_metadata_hashes(evidence_root: Path) -> dict[str, str]:
    """Return exact run-bound report digests and their provenance categories.

    Reports expose input-artifact digests, the manifest digest, and the run ID.
    Those identify the analysis record, not malware indicators. Trust this
    narrow classification only when the manifest belongs to the same sample
    and execution context.
    """
    root = Path(evidence_root)
    manifest_path = root / "publish" / "report-input-manifest.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if (not isinstance(manifest, dict)
            or manifest.get("schema") != "revai-report-input-manifest/v1"):
        return {}

    expected_sha = _sample_sha256()
    if not expected_sha:
        expected_sha = next(
            (part.lower() for part in reversed(root.parts)
             if re.fullmatch(r"[0-9a-fA-F]{64}", part)), "")
    manifest_sha = str(manifest.get("sample_sha256") or "").lower()
    if (not expected_sha or manifest_sha != expected_sha
            or not re.fullmatch(r"[0-9a-f]{64}", manifest_sha)):
        return {}

    try:
        context = json.loads((root / "execution-context.json").read_text(
            encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(context, dict):
        return {}
    expected_run_id = str(context.get("run_id") or "").lower()
    manifest_run_id = str(manifest.get("run_id") or "").lower()
    expected_mode = str(context.get("mode") or "")
    if (not re.fullmatch(r"[0-9a-f]{32}", expected_run_id)
            or manifest_run_id != expected_run_id
            or not expected_mode
            or str(manifest.get("mode") or "") != expected_mode):
        return {}

    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list):
        return {}
    hashes: dict[str, str] = {}
    for item in artifacts:
        if not isinstance(item, dict):
            continue
        digest = str(item.get("sha256") or "").lower()
        if (item.get("status") in {"attested", "unattested"}
                and re.fullmatch(r"[0-9a-f]{64}", digest)):
            hashes.setdefault(digest, "input_artifact_digest")
    # The report appendix exposes this manifest digest alongside the artifact
    # hashes. It is run provenance, not a hash attributed to the sample.
    manifest_digest = hashlib.sha256(json.dumps(
        manifest, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")).hexdigest()
    hashes[manifest_digest] = "report_input_manifest_digest"
    hashes[manifest_run_id] = "run_id"
    return hashes


def _hash_mention_is_report_metadata(
    scan: str, spans: list[tuple[int, int]], metadata_kind: str,
) -> bool:
    """Require every occurrence to be explicitly presented as run metadata.

    A digest can appear in a provenance appendix and also be misrepresented as
    a sample IOC elsewhere. The value alone must never exempt every occurrence.
    """
    if not spans:
        return False
    for start, end in spans:
        line_start = scan.rfind("\n", 0, start) + 1
        line_end = scan.find("\n", end)
        if line_end < 0:
            line_end = len(scan)
        line = scan[line_start:line_end]
        folded = line.casefold()
        local = scan[max(line_start, start - 48):min(line_end, end + 48)].casefold()
        if metadata_kind == "run_id":
            explicitly_labelled = bool(re.search(r"\brun(?:[ _-]?id)?\b", folded))
        elif metadata_kind == "report_input_manifest_digest":
            explicitly_labelled = (
                "manifest" in folded
                and bool(re.search(
                    r"(?<![a-z0-9])sha[_-]?256(?![a-z0-9]|_)|\b(?:digest|hash)\b",
                    folded,
                ))
            )
        elif metadata_kind == "input_artifact_digest":
            explicitly_labelled = bool(re.search(
                r"\b(?:attested|report[- ]input|input|evidence|source)\s+artifact\b"
                r"|\bartifact\s*[\(:\[]?\s*(?:sha-?256|digest|hash)\b"
                r"|\bartifact\b.{0,80}\b(?:sha-?256|digest|hash)\b"
                r"|\b(?:sha-?256|digest|hash)\b.{0,80}\b(?:artifact|file)\b"
                # The report-input manifest table renders rows as
                # `| artifact | digest | size | attested | (source: manifest,
                # query_or_table: revai-report-input-manifest/v1,
                # row_or_rule: $.artifacts[N]) |`.  These are run provenance
                # rows, not sample indicators. Keep the exemption tied to the
                # manifest citation, not merely to the word "attested".
                r"|\b(?:attested|manifest|artifact)\b.{0,140}\b"
                r"(?:revai-report-input-manifest|source:\s*manifest"
                r"|query_or_table:\s*manifest|\$\.artifacts\[\d+\])"
                r"|\$\.artifacts\[\d+\]",
                folded,
            ))
        else:
            return False
        if not explicitly_labelled:
            return False
        # If this occurrence is framed as an indicator or malware hash, keep it
        # in the claim set even when the same bytes also identify an input file.
        if re.search(
            r"\b(?:ioc|indicator|malware|payload|drop(?:ped|per)?(?:\s+file)?|"
            r"blocklist|c2|hash-based)\b",
            local,
        ):
            return False
    return True


def verify_claimed_iocs(markdown: str, evidence_text: str, *,
                        provenance_commit: str | None = None,
                        metadata_hashes: dict[str, str] | set[str] | None = None) -> dict:
    """Check every indicator a report claims against the raw tool evidence.

    Deterministic and code-based: no LLM re-reading of the report. A claim is
    *verified* when its plain (re-fanged) value appears in the concatenated raw
    evidence, *unverified* otherwise. The report must keep evidence for its
    sample-specific claims in the run's evidence pack; unsupported values fail
    the per-report quality gate.

    Hash claims equal to the pipeline's own provenance commit are excluded:
    the provenance banner is build metadata, not a sample indicator
    (rehearsal 2026-09-21: REVAI_COMMIT in the banner was flagged as an
    "unverified sha256").
    """
    prov = ((provenance_commit if provenance_commit is not None
             else _provenance_commit()) or "").lower()
    # Claims are collected from prose/tables only: fenced snippets (and their
    # `// placeholder` values) are illustrations, not indicator claims.
    scan = _claims_text(markdown)
    # A value inside a citation annotation is a locator, not an assertion about
    # the sample. The 2026-10-20 report cited its verdict-calibration digest as
    # `(source: verdict-calibration, sha256 ...)`; the gate counted that digest
    # as an unverified sample hash. Resolve every occurrence against the
    # parsed annotation spans, so a digest asserted elsewhere in the same report
    # is still judged as a claim.
    citation_spans = [
        (int(item["start"]), int(item["end"]))
        for item in parse_citation_annotations(scan)
        if item.get("start") is not None and item.get("end") is not None
    ]
    # Commits cited in the report's own provenance banner are build metadata as
    # well: a report generated by an earlier deploy keeps its commit hash after
    # a redeploy, and flagging it as an unverified sha256 is noise.
    banner_commits = {m.group(1).lower()
                      for m in _PROVENANCE_BANNER_RE.finditer(markdown or "")}
    evidence = (evidence_text or "").lower()
    # RC-38 (2026-10-31, run b9a71102): the raw file text is NOT how an
    # indicator appears after JSON escaping and defanging -- JSON doubles
    # backslashes (HKCU\Environment in raw text vs HKCU\Environment in
    # the value) and the extractors store defanged domains/IPs
    # (08[.]8[.]8[.]8). A value that appears in EITHER variant is verified:
    # both come from the same attested artifacts.
    # Defanged indicators in evidence can contain [.] or [dot] or (.) as
    # well as [:] and [@] or [at] for emails (from extract_iocs).
    evidence_json_plain = (evidence.replace("\\\\", "\\")
                           .replace("[.]", ".").replace("[dot]", ".").replace("(.)", ".")
                           .replace("[:]", ":").replace("[@]", "@").replace("[at]", "@"))
    sample_sha = _sample_sha256()
    if isinstance(metadata_hashes, dict):
        report_artifact_hashes = {
            str(value).lower(): str(kind)
            for value, kind in metadata_hashes.items()
            if re.fullmatch(r"[0-9a-fA-F]{32,64}", str(value))
        }
    else:
        # Backward-compatible for callers that supplied a set before metadata
        # categories were introduced; such values are treated conservatively.
        report_artifact_hashes = {
            str(value).lower(): "input_artifact_digest"
            for value in (metadata_hashes or set())
            if re.fullmatch(r"[0-9a-fA-F]{32,64}", str(value))
        }
    claims: dict[tuple[str, str], str] = {}
    claim_spans: dict[tuple[str, str], list[tuple[int, int]]] = {}
    for kind, regex in (
        ("url", _CLAIM_URL_RE),
        ("ip", _CLAIM_IP_RE),
        ("domain", _CLAIM_DOMAIN_RE),
        ("hash", _CLAIM_HASH_RE),
        ("registry_key", _CLAIM_REGKEY_RE),
        ("email", _CLAIM_EMAIL_RE),
    ):
        for m in regex.finditer(scan):
            # The trailing strip must include markdown emphasis and code
            # punctuation. `*` and a backtick are not in _CLAIM_URL_RE's
            # exclusion set, so a URL written as `` `http://icanhazip.com`** ``
            # was captured as "http://icanhazip.com\`**" and then failed its own
            # evidence match -- flagged unverified while being present 10 times
            # in the evidence pack and 4 times in iocs.json (win32k_dll,
            # 2026-10-02). Stripping `*` and `` ` `` from both ends fixes the
            # whole class: a real indicator must not be able to fail
            # verification on typography alone.
            raw = m.group(0).strip().strip(".,;:()[]{}'\"`*_\\")
            # RC-106 (re-run 26): a registry path that names a COM CLSID ends
            # with the GUID's closing brace, and the strip set above removes
            # it -- `HKCR\CLSID\{310DE29C-0AD3-4A43-A2DB-221F1160CACB}` was
            # probed as `...221F1160CACB`, which matches neither the corpus's
            # escaped spelling nor its segment form, so a real observation
            # shipped as unverified_iocs:1 on the technical_v2. Restore the
            # brace when the match's own tail (prose punctuation removed)
            # ends with one and the token is left unbalanced: the strip
            # exists for trailing PROSE, and a brace that closes a GUID is
            # part of the path (RC-88: a registry path is atomic). A writer
            # who truncated mid-GUID has no `}` anywhere, so the
            # abbreviated-path class is untouched.
            _tail = m.group(0).rstrip().rstrip(".,;:()[]'\"`*_\\")
            if (_tail.endswith("}") and raw.count("{") > raw.count("}")):
                raw += "}"
            if len(raw) < 4:
                continue
            if kind == "domain" and (
                not _looks_like_domain(raw)
                or _looks_like_code_symbol(raw, scan, m.start(), m.end())
            ):
                continue
            if kind == "url" and "." not in _plain_claim(raw).split("//", 1)[-1]:
                continue
            claims.setdefault((kind, _plain_claim(raw).lower()), raw)
            # Keep where EVERY occurrence was found. The classification pass
            # below needs the positions to reason about surrounding context,
            # and it runs over the deduplicated dict -- where the match object
            # from this loop is long gone. Keeping only the FIRST span made
            # guidance classification reversible: a value first mentioned in
            # "Monitor ..." guidance and later asserted bare was excused by
            # its first mention.
            claim_spans.setdefault((kind, _plain_claim(raw).lower()), [])
            claim_spans[(kind, _plain_claim(raw).lower())].append(
                (m.start(), m.end()))

    verified: list[dict[str, str]] = []
    unverified: list[dict[str, str]] = []
    excluded: list[dict[str, str]] = []
    guidance: list[dict[str, str]] = []
    for (kind, plain), raw in sorted(claims.items()):
        if kind == "hash":
            hash_spans = claim_spans.get((kind, plain), [])
            if hash_spans and citation_spans and all(
                any(start >= c_start and end <= c_end
                    for c_start, c_end in citation_spans)
                for start, end in hash_spans
            ):
                excluded.append({
                    "type": kind, "value": raw,
                    "reason": "hash appears only inside a citation locator, "
                              "not as a sample indicator",
                })
                continue
            metadata_kind = report_artifact_hashes.get(plain)
            if metadata_kind and _hash_mention_is_report_metadata(
                    scan, hash_spans, metadata_kind):
                excluded.append({
                    "type": kind, "value": raw,
                    "reason": "run-bound report provenance value in a metadata "
                              "context, not a sample indicator",
                })
                continue
            # The analysed sample's own sha256: identity, not an indicator.
            # WannaCry's audit went red on exactly this -- the hash appears in
            # the report's Sample Metadata (which the pipeline writes) but not
            # in the tool-output corpus it is verified against. A report must
            # never be red on the fact that it names the sample it analysed.
            if sample_sha and plain == sample_sha:
                excluded.append({
                    "type": kind, "value": raw,
                    "reason": "the analysed sample's own sha256, not an indicator",
                })
                continue
            if plain in _EMPTY_PAYLOAD_HASHES:
                excluded.append({
                    "type": kind, "value": raw,
                    "reason": "well-known digest of empty payload/string, not a sample indicator",
                })
                continue
            cited = any(c.startswith(plain) or plain.startswith(c)
                        for c in banner_commits)
            if cited or (prov and (plain == prov or
                                   (len(plain) >= 8 and prov.startswith(plain)))):
                excluded.append({"type": kind, "value": raw,
                                 "reason": "pipeline provenance commit, not a sample indicator"})
                continue
        if kind == "ip" and _is_doc_placeholder_ip(plain):
            excluded.append({"type": kind, "value": raw,
                             "reason": "documentation/placeholder address range (RFC 5737/loopback)"})
            continue
        if kind == "ip" and _is_private_range_ip(plain):
            excluded.append({"type": kind, "value": raw,
                             "reason": "private-range network address (RFC 1918/CGNAT/link-local) -- "
                                       "LAN context, not a hunt target"})
            continue
        if kind in ("domain", "url"):
            try:
                from ioc_confidence import is_benign_domain, url_host
                host = url_host(raw) if kind == "url" else plain
                if host and is_benign_domain(host):
                    excluded.append({"type": kind, "value": raw,
                                     "reason": "well-known vendor/telemetry domain"})
                    continue
            except Exception:
                pass
        if kind == "registry_key" and _plain_claim(raw).count("\\") < 2:
            # "HKEY_CURRENT_USER\Run" is a hive name, not a specific path - there
            # is nothing referenceable to verify.
            excluded.append({"type": kind, "value": raw,
                             "reason": "generic hive key without a specific subkey"})
            continue
        if kind == "registry_key" and _is_guidance_reference(scan, raw, claim_spans):
            # Named inside imperative defender guidance: a location to inspect
            # or clean, not an indicator the report attributes to the sample.
            # Reported, not counted as a claim.
            guidance.append({"type": kind, "value": raw,
                              "reason": "named in defender guidance, not "
                                        "claimed as an observed artifact"})
            continue
        if kind == "registry_key" and _ELIDED_REGISTRY_RE.match(plain):
            # Abbreviated path: resolve it rather than exempting it. `tail` is
            # the subkey the report actually named, i.e. what an evidence path
            # has to end with for the abbreviation to be grounded.
            parsed = _regkey_parts(plain) or ("", [])
            concrete = [s for s in parsed[1]
                        if s not in (".", "..", "…", "...")]
            tail = concrete[-1] if concrete else ""
            # If the evidence shows a concrete path under the same hive ending
            # in the subkey the report named, the abbreviation is a legitimate
            # reference to an observed artifact -- verified, with the concrete
            # path recorded. If nothing corresponds, it stays unverified,
            # because a generic persistence claim is still not an observation.
            grounded = _ground_elided_regkey(plain, evidence_text or "")
            if grounded:
                verified.append({"type": kind, "value": raw,
                                 "abbreviated_from": grounded})
            else:
                # Deliberately NOT excluded. The report asserts a persistence
                # mechanism at a specific subkey; if no concrete path with that
                # subkey appears in the evidence, the assertion is unsupported
                # and belongs in `unverified` where the gate can see it.
                unverified.append({
                    "type": kind, "value": raw,
                    "reason": "abbreviated registry path; no concrete path with "
                              f"this subkey found in the evidence (claimed "
                              f"{tail or 'subkey'})"})
            continue
        if kind == "registry_key" and _CANONICAL_REGISTRY_TEMPLATE_RE.match(plain):
            # A report names the canonical Run key. Three cases, kept strictly
            # apart: a tool really observed it (verified below, in either hive
            # spelling); it is used as a verification TARGET -- "RegSetValue
            # under HKCU\...\Run (or equivalent) - not observed" -- which the
            # context window shows, and is excluded; or it is a bare unobserved
            # assertion ("persists via HKCU\...\Run"), which is a claim like
            # any other and falls through to `unverified`, where the scrubber
            # neutralises it. Before the context check the template branch
            # excluded ALL unobserved mentions, so the exact fabrication #42
            # exists for -- a canonical path written from training data --
            # shipped while the audit counted zero.
            if (plain in evidence or plain in evidence_json_plain
                    or raw.lower() in evidence):
                verified.append({"type": kind, "value": raw})
                continue
            # RC-82: scan BOTH evidence forms -- the raw tool evidence carries
            # JSON-escaped backslashes (`SYSTEM\\CurrentControlSet\\...`),
            # which the candidate regex cannot read as single-separator paths.
            # `evidence_json_plain` is the unescaped variant built by this
            # function for exactly this class of mismatch.
            matched = _evidence_has_regkey(
                plain, (evidence_text or "") + "\n" + (evidence_json_plain or ""))
            if matched:
                verified.append({"type": kind, "value": raw,
                                 "abbreviated_from": matched})
                continue
            span_list = claim_spans.get((kind, plain)) or []
            scan_text = scan
            if span_list and all(
                _CANONICAL_TEMPLATE_TARGET_RE.search(
                    _claim_context_window(scan_text, s, e))
                for s, e in span_list):
                excluded.append({"type": kind, "value": raw,
                                 "reason": "canonical persistence template used as a "
                                           "verification target, not an observed artifact"})
                continue
            unverified.append({"type": kind, "value": raw})
            continue
        if (plain in evidence or plain in evidence_json_plain
                or raw.lower() in evidence):
            verified.append({"type": kind, "value": raw})
        elif kind == "registry_key":
            # RC-82: a non-template registry claim gets the same
            # hive-normalized verification the canonical-template branch
            # has -- the raw tool evidence writes HKLM-subtree keys WITHOUT
            # the hive prefix (`SYSTEM\CurrentControlSet\...`), and a value
            # name under an observed key is not an invented indicator.
            matched = _evidence_has_regkey(
                plain, (evidence_text or "") + "\n" + (evidence_json_plain or ""))
            if matched:
                verified.append({"type": kind, "value": raw,
                                 "abbreviated_from": matched})
            else:
                unverified.append({"type": kind, "value": raw})
        else:
            unverified.append({"type": kind, "value": raw})

    excluded_reason_counts: dict[str, int] = {}
    for item in excluded:
        reason = str(item.get("reason") or "unspecified")
        excluded_reason_counts[reason] = excluded_reason_counts.get(reason, 0) + 1
    resolved = [v for v in verified if v.get("abbreviated_from")]
    return {
        "advisory": True,
        # Paths named in defender guidance are collected by the same regex but
        # are not indicator claims, so they are counted out of `claims` and
        # reported separately rather than inflating the judged total.
        "claims": len(claims) - len(guidance),
        "verified": len(verified),
        "unverified": len(unverified),
        "excluded": len(excluded),
        "excluded_reason_counts": excluded_reason_counts,
        "guidance_references": len(guidance),
        "unverified_items": unverified[:40],
        "excluded_items": excluded[:10],
        "guidance_items": guidance[:10],
        # An abbreviated claim is verified against the concrete path it stood
        # for, not by a literal match, so the substitution has to be auditable
        # -- otherwise "verified" is unfalsifiable for these.
        "resolved_abbreviations": resolved[:20],
        "method": ("case-insensitive substring match of the plain value against "
                   "concatenated raw tool evidence (both fanged and defanged "
                   "forms); an abbreviated registry path is instead resolved to "
                   "a concrete evidence path under the same hive with the same "
                   "trailing subkey"),
    }


#: Fenced blocks, captured so the splitter can keep them verbatim. The second
#: alternative keeps an UNTERMINATED fence verbatim too, so the scrubber and
#: the claim extractor agree on where code ends even when the report's markdown
#: is unbalanced (see _FENCED_CODE_RE).
_FENCE_BLOCK_SPLIT_RE = re.compile(r"(```.*?```|```.*\Z)", re.DOTALL)

#: What an unobserved indicator is replaced with, per claim type.
#:
#: Deliberately NOT a deletion. A sentence like "code paths that write to
#: `HKCU\...\Run` and create scheduled tasks (source: yara)" carries a real,
#: evidenced finding -- capa matched T1112 Modify Registry and T1543.003, and a
#: yara rule fired. Deleting the clause would throw that away and make the report
#: less informative. The fabricated part is the concrete PATH, so only the path
#: is neutralised and the evidenced capability survives intact.
_UNVERIFIED_MARKERS = {
    "registry_key": "[registry path not observed in evidence]",
    "url": "[URL not observed in evidence]",
    "ip": "[IP not observed in evidence]",
    "domain": "[domain not observed in evidence]",
    "hash": "[hash not observed in evidence]",
    "email": "[email not observed in evidence]",
    "value": "[value not observed in evidence]",
}


#: Text immediately after a scrub marker that continues the removed path.
#: See the `orphan_fragments` result in `scrub_unverified_indicators`.
#:
#: The continuation is ` WORD\...`, not `\...`: when the extractor truncated
#: `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` at the space, the
#: removed part ended at `Windows` and what remained was ` NT\CurrentVersion\
#: Winlogon`. Matching only a leading separator would have missed exactly the
#: case that occurred.
_ORPHAN_FRAGMENT_RE = re.compile(
    r"\[(?:registry path|URL|IP|domain|hash|email|value) not observed in "
    r"evidence\]\s?(?:[A-Za-z0-9._-]+)?\\[A-Za-z0-9._\\-]+")


#: The only model identifier allowed to appear in published markdown.
#:
#: Reports are public documents; vendor and model names are scrubbed from them
#: (docs hygiene rule). JSON artifacts are NOT scrubbed -- verdict.json,
#: pipeline-audit.json and report-*.json keep the real name, because they are
#: machine evidence and an auditor needs to know which model judged the sample.
#: The published markdown says a configured LLM did it, which is the honest
#: claim a reader can actually verify.
PUBLIC_MODEL_LABEL = "configured-llm"


def configured_model_names() -> list[str]:
    """Every model name this deployment is configured with, longest first.

    Longest-first matters: the verdict model and the default model are often
    two names sharing a prefix (e.g. `<name>-pro` and `<name>`), and replacing
    the shorter first would leave the suffix dangling in the output.

    The resolvers read os.environ, which the pipeline populates via
    ensure_pipeline_runtime_env(). If that has not run -- a bare import, a unit
    test, a maintenance script -- this falls back to reading the MODEL
    variables out of the env file so redaction cannot silently become a no-op.
    A silent no-op is the failure mode worth avoiding here: the caller would
    report success while publishing the name it was asked to remove.

    Only `*_MODEL`-shaped variables are read. Keys and secrets in the same file
    are neither read nor retained.
    """
    names: set[str] = set()
    for fn in ("get_default_model", "get_planner_model", "get_verdict_model"):
        try:
            from v2_lib import fn as _fn  # type: ignore
            v = _fn()
        except Exception:
            continue
        if v and isinstance(v, str):
            names.add(v.strip())
    for var in ("REVAI_LLM_MODEL", "REVAI_LLM_PLANNER_MODEL",
                "REVAI_LLM_VERDICT_MODEL", "REVAI_FORCE_MODEL"):
        v = os.environ.get(var, "").strip()
        if v:
            names.add(v)
    if not names:
        _env_override = os.environ.get("REVAI_LLM_ENV", "").strip()
        _fallback_paths: list[Path] = []
        if _env_override:
            _fallback_paths.append(Path(_env_override))
        _fallback_paths.extend([
            Path("/opt/revai/config/llm.env"),
            Path(__file__).resolve().parent.parent.parent / "config" / "llm.env",
        ])
        for path in _fallback_paths:
            try:
                if not path.is_file():
                    continue
                for line in path.read_text(
                        encoding="utf-8", errors="replace").splitlines():
                    s = line.strip()
                    if not s or s.startswith("#") or "=" not in s:
                        continue
                    k, _, v = s.partition("=")
                    k, v = k.strip(), v.strip()
                    if k.endswith("_MODEL") and v and len(v) >= 3:
                        names.add(v)
            except Exception:
                continue
            if names:
                break
    return sorted((n for n in names if len(n) >= 3), key=len, reverse=True)


def redact_model_names(markdown: str) -> tuple[str, list[str]]:
    """Replace configured model names in published markdown with the public label.

    Two reasons this exists rather than only fixing the injection site:

    1. The technical evidence pack renders the verdict's `model` field, and the
       model then COPIES that string into its own prose. Fixing the injection
       stops the source but not the copy.
    2. A published report is a document a reader may screenshot or quote; the
       provider name is not part of the analysis.

    Only names this deployment is actually configured with are replaced, so
    prose that happens to contain a similar word is untouched. Exact-match
    rather than a fuzzy model-name regex, on purpose: a regex broad enough to
    catch unknown vendors is also broad enough to mangle analysis text.
    """
    if not markdown:
        return markdown, []
    replaced: list[str] = []
    out = markdown
    for name in configured_model_names():
        if name and name in out:
            out = out.replace(name, PUBLIC_MODEL_LABEL)
            replaced.append(name)
    return out, sorted(set(replaced))


_REPORT_CREDENTIAL_PATTERNS = (
    ("telegram-bot-token", re.compile(
        r"(?<![A-Za-z0-9])\d{6,12}:[A-Za-z0-9_-]{25,}(?![A-Za-z0-9_-])")),
    ("github-personal-access-token", re.compile(
        r"(?i)\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,})\b")),
)


def redact_credential_like_values(markdown: str) -> tuple[str, list[str]]:
    """Mask high-confidence credential formats in human-facing Markdown.

    Raw tool evidence and LLM call records remain untouched for authorized
    analysis. The report keeps its surrounding claim and source locator, while
    the credential itself is replaced before quality checks and publication.
    Return category names only; never return or log the matched values.
    """
    if not markdown:
        return markdown, []
    out = markdown
    categories: list[str] = []
    for category, pattern in _REPORT_CREDENTIAL_PATTERNS:
        out, count = pattern.subn(f"[REDACTED {category.upper()}]", out)
        if count:
            categories.append(category)
    return out, categories


def _flex_claim_re(value: str) -> re.Pattern:
    """Match any markdown rendering of one indicator value.

    The body is built from the PLAIN (undefanged) value, and the characters
    that defanging rewrites match either spelling: `.` matches `[.]`, `(.)` and
    `[dot]`, `:` matches `[:]`, `@` matches `[@]`/`[at]`, and an `http` prefix
    matches its `hxxp` rendering. Without this, whichever spelling came first
    in the report was removed and the other survived -- `remaining_unverified`
    stayed above zero while the scrub reported success (2026-10-03: `evil.com`
    in prose and `evil[.]com` in a table row are one claim).

    Registry paths reach us escaped (``HKCU\\\\Software\\\\...``) as often as
    plain (``HKCU\\Software\\...``), so each separator matches one or two
    backslashes. The boundaries stop a claim from matching inside a longer
    token, and deliberately allow ``*`` and a backtick to follow, so the
    typography that broke URL claims does not also defeat removal.

    The trailing boundary rejects a following separator, which is what stops a
    shorter claim from being cut out of the middle of a longer one. That is not
    hypothetical: `HKLM\\...\\Microsoft\\Windows` is a prefix of
    `HKLM\\...\\Microsoft\\Windows\\CurrentVersion\\Run`, and the LONGER path is
    excluded from `unverified` by _CANONICAL_REGISTRY_TEMPLATE_RE -- so it is
    absent from the scrubber's work list while the shorter one still matches
    inside it, leaving a dangling `\\CurrentVersion\\Run` in the published report.

    A `.` that continues a longer indicator is rejected in both directions:
    `evil.com` must not be cut out of the verified `sub.evil.com` (lookbehind:
    preceded by a letter + dot), and `1.2.3.4` must not be cut out of
    `1.2.3.4.5` (lookahead: followed by a dot + digit). A sentence-final period
    passes both, because it is followed by space or end of line.

    A placeholder value name is the one legitimate way a separator may follow,
    because `...\\CurrentVersion\\Run\\<value_name>` names the same key the
    report was claiming. An ellipsis tail (`...\\Run\\...`, the report naming
    the key as a location class without a concrete value -- winservices
    2026-10-03: `HKCU\\...\\Run\\...` in "no specific registry key path
    appears in the evidence") is the same shape and is consumed too, so the
    strict boundary still applies to what comes after it.

    Segments containing a space are matched whole rather than truncated at it.
    That is not cosmetic: `SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon`
    is a real key, and an earlier version of this stopped at the space, so the
    claim was read as `...\\Microsoft\\Windows` and the scrubber then replaced
    that prefix and published the orphan tail ` NT\\CurrentVersion\\Winlogon`
    beside the marker. `remaining_unverified` stayed at 0, because the leftover
    is not itself a registry claim -- which is why the fragment check in
    `scrub_unverified_indicators` exists alongside it.
    """
    plain = _plain_claim(value)
    body_parts: list[str] = []
    for ch in plain:
        if ch == "\\":
            body_parts.append(r"\\{1,2}")
        elif ch == ".":
            body_parts.append(r"(?:\.|\[\.\]|\(\.\)|\[dot\])")
        elif ch == ":":
            body_parts.append(r"(?:\[:\]|:)")
        elif ch == "@":
            body_parts.append(r"(?:\[@\]|\[at\]|@)")
        else:
            body_parts.append(re.escape(ch))
    body = "".join(body_parts)
    # hxxp/hxxps is the same URL as http/https for claim purposes; the plain
    # body starts with `http`, so widen exactly that prefix.
    body = re.sub(r"^h(?:t{2}p)", r"h(?:ttp|x{2}p)", body)
    placeholder = r"(?:\\{1,2}(?:<[^>\n]*>|\.{3}|…))?"
    return re.compile(
        r"(?<![A-Za-z0-9_\\])(?<![A-Za-z]\.)" + body + placeholder
        + r"(?![A-Za-z0-9_\\-])(?!\.[A-Za-z0-9])(?!\[\.\][0-9])",
        re.IGNORECASE)


def scrub_unverified_indicators(
    markdown: str,
    evidence_text: str,
    *,
    provenance_commit: str | None = None,
) -> tuple[str, list[dict], dict]:
    """Legacy diagnostic transform; report publishers must not call this.

    Production publishing preserves unsupported claims and lets the quality
    gate fail; this utility remains only for historical/offline comparisons.

    Plan item #42. Two prompt-level attempts to stop the model naming canonical
    registry paths failed, so this does not try to out-prompt it: the report is
    made accurate after the fact. Every claim that `verify_claimed_iocs` calls
    unverified is replaced with a marker naming the kind of thing that was
    removed, and the removal is recorded so the audit can see it happened.

    What this is NOT: an exemption. Nothing is added to an exclusion list and no
    check is relaxed -- the text simply stops asserting values that no tool
    produced, so there is nothing left to fail. `remaining_unverified` re-verifies
    the result, so a scrub that silently fails to take effect is visible rather
    than assumed.

    Fenced blocks are preserved: claims are collected outside them, so a value
    appearing inside a code fence is an illustration and must survive.

    The third element always carries the same keys, including on the no-op paths,
    so a caller can read `indicators_removed` unconditionally rather than
    branching on whether anything was found.
    """
    if not markdown:
        return markdown, [], {
            "indicators_removed": 0, "indicators_removed_detail": [],
            "unverified_before": 0, "remaining_unverified": 0,
            "verified_after": 0, "orphan_fragments": [],
        }
    verification = verify_claimed_iocs(
        markdown, evidence_text, provenance_commit=provenance_commit)
    unverified = verification.get("unverified_items") or []
    if not unverified:
        return markdown, [], {
            "indicators_removed": 0, "indicators_removed_detail": [],
            "unverified_before": verification.get("unverified", 0),
            "remaining_unverified": verification.get("unverified", 0),
            "verified_after": verification.get("verified", 0),
            "orphan_fragments": [],
        }

    parts = _FENCE_BLOCK_SPLIT_RE.split(markdown)
    removed: list[dict] = []
    out: list[str] = []
    # Longest value first. Defensive rather than load-bearing: the strict
    # trailing boundary in _flex_claim_re is what actually prevents a prefix
    # from matching inside a longer path, since a longer path may be verified or
    # excluded and therefore absent from `unverified` entirely.
    ordered = sorted(unverified,
                     key=lambda it: len(str(it.get("value") or "")), reverse=True)
    for part in parts:
        if part.startswith("```"):
            out.append(part)
            continue
        for item in ordered:
            kind = str(item.get("type") or "value")
            value = str(item.get("value") or "")
            if not value:
                continue
            marker = _UNVERIFIED_MARKERS.get(kind, _UNVERIFIED_MARKERS["value"])
            part, n = _flex_claim_re(value).subn(marker, part)
            if n:
                removed.append({"type": kind, "value": value,
                                "occurrences": n, "replaced_with": marker})
        out.append(part)

    scrubbed = "".join(out)
    # A fragment is text left adjacent to a marker that continues the path it
    # replaced -- "NT\CurrentVersion\Winlogon" after
    # "...\Microsoft\Windows" was removed. It is NOT an unverified CLAIM, so
    # the count above cannot see it, and it ships as orphan prose naming a
    # registry location nothing observed. Remove it (the marker stays, the
    # leftover tail goes) and report what was cut; leaving it in the published
    # document while merely counting it was the 2026-10-03 review finding.
    fragments = [m.group(0) for m in _ORPHAN_FRAGMENT_RE.finditer(scrubbed)]
    if fragments:
        scrubbed = _ORPHAN_FRAGMENT_RE.sub(
            lambda m: m.group(0)[:m.group(0).index("]") + 1], scrubbed)
    after = verify_claimed_iocs(
        scrubbed, evidence_text, provenance_commit=provenance_commit)
    return scrubbed, removed, {
        "indicators_removed": len(removed),
        "indicators_removed_detail": removed[:40],
        "unverified_before": verification.get("unverified", 0),
        "remaining_unverified": after.get("unverified", 0),
        "verified_after": after.get("verified", 0),
        "orphan_fragments": fragments[:10],
    }


def scrub_report_indicators(
    case: Path, markdown: str, label: str,
) -> tuple[str, dict]:
    """Legacy diagnostic wrapper; do not use this to publish a report.

    Kept for offline comparisons of historic reports. Production publishers
    preserve generated claims and use evaluate_report_markdown to record
    unsupported values as quality failures.

    `case` is the mode-keyed case directory. The evidence files consulted are
    the same ones the audit uses later, and all of them are pre-report tool
    artifacts, so the decision is made against the same material the gate will
    judge.

    Never raises: a report that cannot be scrubbed is published unchanged and
    the audit still sees the unverified claims. Failing closed here would mean
    losing the report entirely, which is worse than losing one sentence.
    """
    try:
        evidence, evidence_files = collect_evidence_text(case)
    except Exception as exc:  # noqa: BLE001
        return markdown, {"label": label, "indicators_removed": 0,
                          "error": f"evidence unavailable: {type(exc).__name__}"}
    if not evidence_files:
        # An EMPTY corpus is the dangerous case, not an absent one.
        #
        # collect_evidence_text returns ("", []) with NO exception when the root
        # holds none of _EVIDENCE_FILES, so the `except` above never fires. Every
        # claim then fails its evidence match, every claim is "unverified", and
        # every claim gets deleted -- including the sample's own sha256 and its
        # C2 URLs -- with `remaining_unverified: 0` self-certifying the success.
        #
        # That is the e879318 failure (wrong evidence root) reproducing silently:
        # the report loses all its indicators and the audit never sees a removal
        # record. Refuse to scrub against nothing. Reproduced 2026-10-03 with an
        # empty root: 3 claims in, 2 indicators removed, 0 remaining, no error.
        return markdown, {
            "label": label,
            "indicators_removed": 0,
            "error": "empty evidence corpus - scrub skipped",
            "evidence_files": [],
            "remaining_unverified": None,
        }
    scrubbed, removed, meta = scrub_unverified_indicators(markdown, evidence)
    meta["label"] = label
    meta["evidence_files"] = evidence_files
    if removed:
        print(f"[report_quality] {label}: removed {meta['indicators_removed']} "
              f"unobserved indicator value(s); unverified "
              f"{meta['unverified_before']} -> {meta['remaining_unverified']}",
              flush=True)
    return scrubbed, meta


def _ioc_factcheck_issue(claims: dict) -> str | None:
    """Gate message for unverified claims, or None when clean.

    An unverified report claim is never promoted to green by a configuration
    switch: external context must be represented in the evidence pack and cited.
    """
    count = int(claims.get("unverified") or 0)
    return f"report:unverified_iocs:{count}" if count else None


def _iocs_rendered_evidence(root: Path) -> str:
    """The attested iocs.json values, rendered exactly as the deterministic
    IoC section renders them (RC-38, 2026-10-31).

    Design call (operator-delegated): the extractor output IS tool evidence.
    iocs.json is an attested, digest-verified artifact produced by the
    deterministic extractors; a value the deterministic IoC section rendered
    from it must VERIFY, not fail on a raw-vs-rendered form mismatch (NUL
    padding, control characters). An indicator that is nowhere in iocs.json
    AND nowhere in the raw corpus stays unverified -- the fabrication check
    is untouched.
    """
    path = root / "iocs.json"
    if not path.is_file():
        return ""
    try:
        data = json.loads(path.read_text(errors="replace")) or {}
    except Exception:                         # noqa: BLE001
        return ""
    vals: list[str] = []
    for key in ("hashes", "domains", "urls", "ips", "files", "registry_keys",
                "mutexes", "emails", "wallets_btc", "wallets_eth"):
        v = data.get(key) or []
        if isinstance(v, dict):
            v = [v]
        for item in v:
            candidates = item.values() if isinstance(item, dict) else [item]
            for cand in candidates:
                text = str(cand)
                # Same cleanup the deterministic renderer applies: cut at the
                # first NUL, strip control characters.
                if "\x00" in text:
                    text = text.split("\x00", 1)[0]
                text = "".join(ch for ch in text
                               if ch.isprintable() or ch == " ").strip()
                if text:
                    vals.append(text)
    return " ".join(vals)


def collect_evidence_text(root: Path, max_bytes: int = 40 * 1024 * 1024) -> tuple[str, list[str]]:
    """Concatenate a case's raw evidence for claim verification (bounded)."""
    chunks: list[str] = []
    used: list[str] = []
    total = 0
    for rel in _EVIDENCE_FILES:
        path = root / rel
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        remaining = max_bytes - total
        if remaining <= 0:
            break
        chunks.append(text[:remaining])
        used.append(rel)
        total += len(chunks[-1])
    # WinRE dynamic pack (optional companion): the corroboration block's network
    # intel and Frida-decoded paths are raw evidence, so a report citing them
    # must verify. Presence-gated: no pack -> byte-identical corpus (users
    # without WinRE keep the exact previous behavior).
    try:
        dyn_text, dyn_files = _dynamic_pack_evidence_text(root)
    except Exception:
        dyn_text, dyn_files = "", []
    if dyn_text:
        remaining = max_bytes - total
        if remaining > 0:
            chunks.append(dyn_text[:remaining])
            used.extend(dyn_files)
    return "\n".join(chunks), used


def _dynamic_pack_evidence_text(root: Path) -> tuple[str, list[str]]:
    """Evidence text contributed by the case's WinRE dynamic pack, if any.

    Values come from v2_lib's pack loader, so a report that cites the dynamic
    block verifies against the same numbers the block rendered.

    Gated on the SAME shared opt-out as the block itself
    (`v2_lib.dynamic_corroboration_enabled()`). Without it, a run with
    REVAI_DISABLE_DYNAMIC_CORROBORATION=1 still loads the pack into the
    grounding corpus: the report carries no dynamic block, so a reader cannot see
    where a value came from, while a claim that happens to coincide with a pack
    value is still certified "verified" against it. Grounding a published claim
    against a source the published report does not show is exactly what the
    "verified/unverified" distinction is for.
    """
    sha = root.name if re.fullmatch(r"[0-9a-fA-F]{64}", root.name or "") else root.parent.name
    if not re.fullmatch(r"[0-9a-fA-F]{64}", sha or ""):
        return "", []
    from v2_lib import dynamic_corroboration_enabled
    if not dynamic_corroboration_enabled():
        return "", []
    winre_root = Path(os.environ.get("REVAI_WINRE_LOGS") or "/opt/winre/logs")
    if not winre_root.is_dir():
        return "", []
    from v2_lib import load_dynamic_pack

    expected_run_id = None
    try:
        context = json.loads((root / "execution-context.json").read_text(
            encoding="utf-8"))
        if isinstance(context, dict):
            expected_run_id = str(context.get("run_id") or "") or None
    except (OSError, json.JSONDecodeError):
        pass
    pack = load_dynamic_pack(
        sha, winre_root=winre_root, expected_run_id=expected_run_id)
    if not pack or not pack.get("present"):
        return "", []
    ni = pack.get("network_intel") or {}
    caps = ((ni.get("captures") or [{}])[0] if isinstance(ni, dict) else {}) or {}
    src = pack.get("source") or "pack"
    values: list[str] = [f"winre dynamic pack source={src}"]
    for label in ("META.json", "META.job.json"):
        payload = pack.get("meta" if label == "META.json" else "job_meta") or {}
        if isinstance(payload, dict) and payload:
            values.append(f"{label}: {json.dumps(payload, sort_keys=True, default=str)}")
    values.append("META.json fields: producer/source, ok, error, schema_version, "
                  "verdict_policy.static_yara_wins")
    values.append("META.job.json fields: detonation_ran, sample_pid, window.requested_s, "
                  "window.effective_s, window.adaptive, window.stop_reason")

    # Preserve the exact source rows for sample-PID Procmon citations before
    # other dynamic evidence, so a large IOC list cannot push them past the
    # audit corpus limit.
    for event in pack.get("procmon_sample_events") or []:
        if not isinstance(event, dict):
            continue
        values.append(
            f"Procmon data row {event.get('row')}; PID {event.get('pid')}; "
            f"operation {event.get('operation')}; process {event.get('process')}; "
            f"time {event.get('time')}; path {event.get('path')}; "
            f"result {event.get('result')}; detail {event.get('detail')}"
        )
    for file_record in pack.get("procmon_created_written_files") or []:
        if not isinstance(file_record, dict):
            continue
        for operation in ("create", "write"):
            event = file_record.get(operation) or {}
            if not isinstance(event, dict):
                continue
            values.append(
                f"Procmon data row {event.get('row')}; PID {event.get('pid')}; "
                f"operation {event.get('operation') or operation}; "
                f"path {event.get('path')}; "
                f"result {event.get('result')}; detail {event.get('detail')}"
            )
    for event in pack.get("procmon_instrumentation_exclusions") or []:
        if not isinstance(event, dict):
            continue
        values.append(
            f"Procmon data row {event.get('row')}; PID {event.get('pid')}; "
            f"operation {event.get('operation')}; path {event.get('path')}; "
            f"result {event.get('result')}; Frida instrumentation exclusion "
            f"count={event.get('count')}"
        )
    for key in ("dns_queries", "tls_sni", "http_requests"):
        cap = 20 if key == "dns_queries" else 12
        entries = (caps.get(key) or [])[:cap]
        if entries:
            values.append(f"captures[0].{key}: " + ", ".join(str(x) for x in entries))
    network = pack.get("network") or {}
    if isinstance(network, dict) and network.get("domains_guess"):
        values.append("network.json domains_guess: " + ", ".join(
            str(x) for x in network["domains_guess"][:20]
        ))
    frida = pack.get("frida_summary") or {}
    for p in (frida.get("decoded_paths") or []) if isinstance(frida, dict) else []:
        values.append(f"frida_summary.json decoded_paths entry: {p}")
    if isinstance(frida, dict) and frida.get("events") is not None:
        values.append(f"frida_summary.json events={frida.get('events')}")
    if isinstance(frida, dict):
        scalar_fields = [key for key, value in frida.items()
                         if isinstance(value, (int, float, str) )][:6]
        if scalar_fields:
            values.append("frida_summary.json fields: " + ", ".join(scalar_fields))
        for key, value in frida.items():
            if isinstance(value, list) and value and "api" in key.lower():
                values.append(f"frida_summary.json {key}: " + json.dumps(value[:8], default=str))
    trace = pack.get("frida_trace") or {}
    if isinstance(trace, dict):
        values.append(
            "frida_trace provenance: " + json.dumps({key: trace.get(key) for key in (
                "status", "sample_sha256", "run_id", "artifact_sha256",
                "manifest_sha256", "record_count", "attributed_record_count",
                "attributed_call_count", "endpoint_count",
                "process_coverage_complete", "attributed_pids",
                "attribution_status", "reason",
            )}, sort_keys=True, default=str)
        )
        if trace.get("status") == "valid":
            for invocation in trace.get("invocations") or []:
                if not isinstance(invocation, dict):
                    continue
                index = invocation.get("index")
                values.append(
                    f"frida_trace.invocations[{index}]: "
                    + json.dumps(invocation, ensure_ascii=False,
                                 sort_keys=True, default=str)
                )
            for collection in ("endpoints", "process_events"):
                for index, item in enumerate(trace.get(collection) or []):
                    if isinstance(item, dict):
                        values.append(
                            f"frida_trace.{collection}[{index}]: "
                            + json.dumps(item, ensure_ascii=False,
                                         sort_keys=True, default=str)
                        )
            for index, item in enumerate(trace.get("raw_rows") or []):
                if (not isinstance(item, dict)
                        or item.get("sample_attributed") is not True):
                    continue
                values.append(
                    f"frida_trace.raw_rows[{index}]: "
                    + json.dumps(item, ensure_ascii=False,
                                 sort_keys=True, default=str)
                )
    capture = pack.get("external_capture") or {}
    if isinstance(capture, dict) and capture:
        values.append("external_capture.json fields: status, packets_captured, elapsed_s, pcap_sha256")
        values.append("external_capture.json " + "; ".join(
            f"{key}={capture.get(key)}" for key in (
                "status", "packets_captured", "elapsed_s", "pcap_sha256"
            ) if capture.get(key) is not None
        ))
    art = pack.get("unpack_artifact") or {}
    if isinstance(art, dict) and art.get("name"):
        values.append(f"unpacked artifact analysis: {art['name']}")
        values.append("agentic-dbg artifact metadata: " + "; ".join(
            f"{key}={art.get(key)}" for key in (
                "dump_kind", "dump_source", "rebuild_hint", "bytes"
            ) if art.get(key) is not None
        ))
    return "\n".join(values), [
        f"winre:{src}:META.json",
        f"winre:{src}:META.job.json",
        f"winre:{src}:network_intel.json",
        f"winre:{src}:frida_summary.json",
        f"winre:{src}:frida_trace.jsonl",
        f"winre:{src}:procmon.csv",
    ]
