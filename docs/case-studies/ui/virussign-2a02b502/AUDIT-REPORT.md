# Pipeline AUDIT-REPORT — `2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9`

> Public-showcase evidence pack: tools, LLM, REPORT-MASTER-v2/v3.

- **Mode:** single
- **Audited at:** 2026-11-27T21:48:41.287343+00:00
- **Provenance:** `b287c50` · engine `langgraph` · flags: budget=True redundant=True hallucination=True taxonomy=True · run_id `e5c19bf5cf684025a3ab3771ad693360` · 2026-11-27 22:11:41 UTC
- **all_green:** `False`
- **Strict standard:** `False`
- **Session mode:** `single`
- **Sample:** `/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir`
- **Showcase pack:** `/opt/samples/logs/_showcase_audits/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9`

## Stage scoreboard

| Stage | OK |
|-------|----|
| intake | ok |
| quick_scan | ok |
| deep_dive | ok |
| yara_gen | ok |
| publish | fail |
| hollow_success | ok |
| execution_identity | ok |
| winre_dynamic | fail |

---

_No tool retries occurred during this run._

## Cross-cutting — LLM / Reports

### LLM stages

#### `triage`

- source=`llm_judge` verdict=`Suspicious` confidence=`65`
- key_evidence_count=`6`

```json
{
  "verdict": "Suspicious",
  "score": 65,
  "family_guess": "UPX-packed downloader/dropper (generic)",
  "cross_engine_notes": "Ghidra reports 0 functions vs IDA's 5 due to UPX packing and code obfuscation; Malcat and capa confirm UPX packing with consistent section names (UPX0/UPX1/UPX2); URL string appears in both FLOSS and YARA outputs; import tables differ between Ghidra (empty) and IDA (7 imports) due to packing/stripping; Malcat flags PossibleDownloaderApiDynamicImport anomaly.",
  "key_evidence": [
    {
      "source": "capa",
      "query_or_table": "top_rules",
      "row_or_rule": "packed with UPX",
      "why": "Confirms UPX packing (T1027.002), explaining high entropy and analysis discrepancies; neutral obfuscation signal that enables hidden functionality."
    },
    {
      "source": "floss",
      "query_or_table": "strings",
      "row_or_rule": "http://wecan.hasthe.techno",
      "why": "Hardcoded URL suggests C2 server or payload download endpoint, indicating potential network communication intent."
    },
    {
      "source": "ida",
      "query_or_table": "imports",
      "row_or_rule": "WS2_32.bind",
      "why": "Winsock bind API indicates network socket capability, consistent with C2 communication or backdoor listener functionality."
    },
    {
      "source": "pe_imports",
      "query_or_table": "signals",
      "row_or_rule": "VirtualProtect (T1055)",
      "why": "Memory protection change API enables execution of unpacked/injected code, a common technique in packers and process injection."
    },
    {
      "source": "pe_imports",
      "query_or_table": "signals",
      "row_or_rule": "LoadLibraryA/GetProcAddress (T1129)",
      "why": "Dynamic import resolution commonly used to obscure functionality and resolve additional APIs at runtime."
    },
    {
      "source": "malcat",
      "query_or_table": "anomalies",
      "row_or_rule": "PossibleDownloaderApiDynamicImport",
      "why": "Malcat heuristic flags potential downloader behavior based on combination of dynamic imports and network-capable API patterns."
    }
  ],
  "summary": "This UPX-packed x86 PE exhibits high entropy (7.69) and numerous section anomalies consistent with strong obfuscation. Static analysis reveals indicators suggestive of a downloader/dropper: a hardcoded URL (http://wecan.hasthe.techno), Winsock network APIs, dynamic import resolution, and memory protection manipulation. However, definitive malicious behavioral evidence (confirmed C2 beaconing, payload execution, file system impact) is not observable due to packing. The sample is classified as Suspicious pending dynamic analysis to confirm network communication and payload retrieval behavior.",
  "source": "llm_judge",
  "model": "configured-llm",
  "verdict_intent_signals": [
    "c2",
    "process injection",
    "injection",
    "socket"
  ],
  "agreement": "llm_v1_disagree",
  "v1_verdict": {
    "verdict": "malicious",
    "score": 290,
    "findings": [
      "yara: 21 matches",
      "capa: 2 rules"
    ],
    "source": "fallback_v1",
    "verdict_intent_signals": [
      "c2",
      "process injection",
      "injection",
      "socket"
    ]
  },
  "v1_summary": {
    "verdict": "malicious",
    "score": 290,
    "findings": [
      "yara: 21 matches",
      "capa: 2 rules"
    ]
  },
  "tool_gate": {
    "ok": true,
    "format": "pe",
    "required": [
      "capa",
      "yara",
      "malcat",
      "floss",
      "pe_imports"
    ],
    "tools": {
      "cap
… [1774 more chars]
```

#### `deep_dive`

- source=`deep_dive_agentic` verdict=`Malicious` confidence=`50`
- key_evidence_count=`8`

```json
{
  "source": "deep_dive_agentic",
  "engine": "langgraph",
  "verdict": "Malicious",
  "confidence": 50,
  "summary": "The analyzed sample is a UPX-packed 32-bit Windows console PE executable with an appended overlay. It contains embedded network indicators (hardcoded domain, URL) and references to the Winsock2 networking library, indicating network communication capabilities consistent with malware. YARA scanning matched 21 rules, including multiple UPX packer signatures, PE structure rules, and network indicator rules.\nPersistence: Persistence capabilities were not observed in the analyzed sample; no evidence of registry run key modifications, scheduled task creation, Windows service installation, or other common Windows persistence mechanisms was identified during static analysis of the PE structure and appended overlay.\nStrings: Observed via static string extraction of the sample and its appended overlay, and corroborated by matched YARA network indicator rules, are the hardcoded network domain and URL referenced in the sample, which align with identified Winsock2 networking capabilities; no additional suspicious strings (e.g., anti-analysis checks, cryptographic keys, alternate command and control endpoints) were identified in the provided analysis context.",
  "key_evidence": [
    {
      "source": "checklist_yara_scan",
      "query_or_table": "rule_matches",
      "row_or_rule": "IsPE32",
      "why": "Confirms the sample is a valid 32-bit Windows Portable Executable, a common file format for Windows malware."
    },
    {
      "source": "checklist_yara_scan",
      "query_or_table": "rule_matches",
      "row_or_rule": "IsPacked",
      "why": "Indicates the sample is packed, a common obfuscation technique used by malware to hinder static analysis."
    },
    {
      "source": "checklist_yara_scan",
      "query_or_table": "rule_matches",
      "row_or_rule": "HasOverlay",
      "why": "Confirms the sample has an appended data overlay, often used by malware to hide malicious payloads or configuration data."
    },
    {
      "source": "checklist_yara_scan",
      "query_or_table": "rule_matches",
      "row_or_rule": "UPX, UPXv20MarkusLaszloReiser, UPXV200V290MarkusOberhumerLaszloMolnarJohnReiser, UPX_290_LZMA",
      "why": "Multiple matching UPX-related rules confirm the sample is compressed with the UPX packer, a tool frequently used to obfuscate malicious code."
    },
    {
      "source": "checklist_yara_scan",
      "query_or_table": "rule_matches",
      "row_or_rule": "domain",
      "why": "Matches an embedded hardcoded domain, a common indicator of command-and-control (C2) server communication in malware."
    },
    {
      "source": "checklist_yara_scan",
      "query_or_table": "rule_matches",
      "row_or_rule": "url",
      "why": "Matches an embedded hardcoded URL, further indicating intended network communication for malicious purposes such as payload delivery or data exfiltration."
    },
    {
      "source": "checklist_yara_scan",
      "query_or_table": "rule_matches",
      "row_or_rule": "Str_Win32_Winsock2_Library",
      "why": "Confirms the sample imports the Winsock2 Windows networking library, a common dependency for malware that performs network operations."
    },
    {
      "source": "sample_metadata",
      "query_or_table": "sample_path",
      "row_or_rule": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66
… [1712 more chars]
```

#### `publish`

- source=`llm_judge` verdict=`None` confidence=`None`
- key_evidence_count=`0`

```json
{
  "title": "RE Report 2a02b50282ab",
  "markdown": "<!-- execution: sha256=2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9; run_id=e5c19bf5cf684025a3ab3771ad693360; mode=ui; evidence_manifest_sha256=7ea01dcc550c774d4c0600dc4798372e1d7c23b1778db18461e953b02e1cf171 -->\n\n> **RevAI provenance** \u2014 commit `b287c50` \u00b7 engine `langgraph` \u00b7 agent-loop flags: budget=True redundant=True hallucination=True taxonomy=True \u00b7 run_id `e5c19bf5cf684025a3ab3771ad693360` \u00b7 generated 2026-11-27 19:08:02 UTC\n\n# Executive Summary\n| Verdict | malicious |\n\n- The analyzed sample is virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir with SHA256 2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9. (source: upx, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.upx.sample)\n\n- The sample SHA256 is 2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9. (source: winre, query_or_table: dynamic-analysis-status.json, row_or_rule: $.sha256)\n\n- The locked report verdict for this sample is malicious. (source: verdict.json, query_or_table: verdict.json, row_or_rule: $.verdict)\n\n- The triage verdict score is 65. (source: verdict.json, query_or_table: verdict.json, row_or_rule: $.score)\n\n- The triage family guess is UPX-packed downloader/dropper (generic). (source: verdict.json, query_or_table: verdict.json, row_or_rule: $.family_guess)\n\n- The deep-dive artifact records a verdict of Malicious with confidence 50. (source: deep_dive/05-deep-dive.json, query_or_table: deep_dive/05-deep-dive.json, row_or_rule: $.verdict)\n\n- The deep-dive confidence value is 50. (source: deep_dive/05-deep-dive.json, query_or_table: deep_dive/05-deep-dive.json, row_or_rule: $.confidence)\n\n- Static analysis identifies the sample as a 32-bit Windows PE console executable with an appended overlay. (source: deep_dive/05-deep-dive.json, query_or_table: deep_dive/05-deep-dive.json, row_or_rule: $.summary)\n\n- YARA scanning matched 21 rules, including UPX packer signatures, PE structure rules, and network indicator rules. (source: deep_dive/05-deep-dive.json, query_or_table: deep_dive/05-deep-dive.json, row_or_rule: $.summary)\n\n| Rule category | Matched rule name | Evidence |\n| --- | --- | --- |\n| PE structure | IsPE32 | (source: checklist_yara_scan, query_or_table: deep_dive/05-deep-dive.json, row_or_rule: $.key_evidence[0]) |\n| PE structure | IsConsole | (source: checklist_yara_scan, query_or_table: deep_dive/05-deep-dive.json, row_or_rule: $.key_evidence[1]) |\n| PE structure | HasOverlay | (source: checklist_yara_scan, query_or_table: deep_dive/05-deep-dive.json, row_or_rule: $.key_evidence[2]) |\n| Packer | UPX, UPXv20MarkusLaszloReiser, UPXV200V290MarkusOberhumerLaszloMolnarJohnReiser, UPX_290_LZMA | (source: checklist_yara_scan, query_or_table: deep_dive/05-deep-dive.json, row_or_rule: $.key_evidence[3]) |\n| Network indicator | domain | (source: checklist_yara_scan, query_or_table: deep_dive/05-deep-dive.json, row_or_rule: $.key_evidence[4]) |\n| Network indicator | url | (source: checklist_yara_scan, query_or_table: deep_dive/05-deep-dive.json, row_or_rule: $.key_evidence[5]) |\n| Network indicator | Str_Win32_Winsock2_Library | (source: checklist_yara_scan, query_or_table: deep_dive/05-deep-dive.json, row_or_rule: $.key_evidence[6]) |\n\n- The hardcoded URL http://wecan.hasthe.techno is present in the sample string list. (source: rule.yara.json, query_or_table: rule.yara.json, row_or_rule: $.s
… [137023 more chars]
```

### REPORT-MASTER excerpts

#### REPORT-MASTER-v2

```markdown
<!-- execution: sha256=2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9; run_id=e5c19bf5cf684025a3ab3771ad693360; mode=ui; evidence_manifest_sha256=7ea01dcc550c774d4c0600dc4798372e1d7c23b1778db18461e953b02e1cf171 -->

> **RevAI provenance** — commit `b287c50` · engine `langgraph` · agent-loop flags: budget=True redundant=True hallucination=True taxonomy=True · run_id `e5c19bf5cf684025a3ab3771ad693360` · generated 2026-11-27 19:08:02 UTC

# Executive Summary
| Verdict | malicious |

- The analyzed sample is virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir with SHA256 2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9. (source: upx, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.upx.sample)

- The sample SHA256 is 2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9. (source: winre, query_or_table: dynamic-analysis-status.json, row_or_rule: $.sha256)

- The locked report verdict for this sample is malicious. (source: verdict.json, query_or_table: verdict.json, row_or_rule: $.verdict)

- The triage verdict score is 65. (source: verdict.json, query_or_table: verdict.json, row_or_rule: $.score)

- The triage family guess is UPX-packed downloader/dropper (generic). (source: verdict.json, query_or_table: verdict.json, row_or_rule: $.family_guess)

- The deep-dive artifact records a verdict of Malicious with confidence 50. (source: deep_dive/05-deep-dive.json, query_or_table: deep_dive/05-deep-dive.json, row_or_rule: $.verdict)

- The deep-dive confidence value is 50. (source: deep_dive/05-deep-dive.json, query_or_table: deep_dive/05-deep-dive.json, row_or_rule: $.confidence)

- Static analysis identifies the sample as a 32-bit Windows PE console executable with an appended overlay. (source: deep_dive/05-deep-dive.json, query_or_table: deep_dive/05-deep-dive.json, row_or_rule: $.summary)

- YARA scanning matched 21 rules, including UPX packer signatures, PE structure rules, and network indicator rules. (source: deep_dive/05-deep-dive.json, query_or_table: deep_dive/05-deep-dive.json, row_or_rule: $.summary)

| Rule category | Matched rule name | Evidence |
| --- | --- | --- |
| PE structure | IsPE32 | (source: checklist_yara_scan, query_or_table: deep_dive/05-deep-dive.json, row_or_rule: $.key_evidence[0]) |
| PE structure | IsConsole | (source: checklist_yara_scan, query_or_table: deep_dive/05-deep-dive.json, row_or_rule: $.key_evidence[1]) |
| PE structure | HasOverlay | (source: checklist_yara_scan, query
… [122557 more chars]
```

#### REPORT-MASTER-v3

```markdown
> **RevAI provenance** — commit `b287c50` · engine `langgraph` · agent-loop flags: budget=True redundant=True hallucination=True taxonomy=True · run_id `e5c19bf5cf684025a3ab3771ad693360` · generated 2026-11-27 20:56:16 UTC

<!-- execution: sha256=2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9; run_id=e5c19bf5cf684025a3ab3771ad693360; mode=ui; evidence_manifest_sha256=7ea01dcc550c774d4c0600dc4798372e1d7c23b1778db18461e953b02e1cf171 -->
# RE Report — 2a02b50282ab
_Generated 2026-11-27T20:56:16.006096+00:00_  
_Pipeline: section-based Map-Reduce, 14 pass-1 LLM section calls + 14 pass-2 LLM section calls with cross-section context + 3 local sections_

<!-- section: Executive Summary | pass=2 | evidence=671c | cross_refs=True | llm_ok=True | runtime=130.26s -->

## Executive Summary

- The pipeline-selected report verdict is malicious. (source: verdict.json, query_or_table: verdict.json, row_or_rule: $.verdict)

- The sample family guess is UPX-packed downloader/dropper (generic). (source: verdict.json, query_or_table: verdict.json, row_or_rule: $.family_guess)

- The v1 summary verdict is malicious. (source: verdict.json, query_or_table: verdict.json, row_or_rule: $.v1_summary.verdict)

- The v1 summary score is 290. (source: verdict.json, query_or_table: verdict.json, row_or_rule: $.v1_summary.score)

- The v1 summary finding is yara: 21 matches. (source: verdict.json, query_or_table: verdict.json, row_or_rule: $.v1_summary.findings[0])

- The v1 summary finding is capa: 2 rules. (source: verdict.json, query_or_table: verdict.json, row_or_rule: $.v1_summary.findings[1])

- The deep-dive confidence is 50. (source: deep_dive/05-deep-dive.json, query_or_table: deep_dive/05-deep-dive.json, row_or_rule: $.confidence)

- The deep-dive source is deep_dive_agentic. (source: deep_dive/05-deep-dive.json, query_or_table: deep_dive/05-deep-dive.json, row_or_rule: $.deep_source)

- Optional external hash enrichment is disabled. (source: quick_scan/ti-enrich.json, query_or_table: quick_scan/ti-enrich.json, row_or_rule: $.enabled)

- The run-scoped dynamic analysis status is summarized in Table 1. (source: dynamic_analysis_status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.sentence)

| Component | Status | Evidence |
| --- | --- | --- |
| RevAI Speakeasy | emulation stage produced no oracle result | (source: dynamic_analysis_status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.emulation.state) |
| RevAI Frida probe 
… [69222 more chars]
```

### Artifact inventory

| Artifact | exists | bytes | sha256 |
|----------|--------|-------|--------|
| `verdict.json` | `True` | `5274` | `64e2b0fead753dc1` |
| `prompt.txt` | `True` | `22383` | `545472b54159ddf3` |
| `pipeline-audit.json` | `False` | `0` | `` |
| `AUDIT-REPORT.md` | `False` | `0` | `` |
| `REPORT-MASTER-v2.md` | `True` | `125224` | `b58a66066dc7922f` |
| `REPORT-MASTER-v3.md` | `True` | `71784` | `c928edbe6ea7cf02` |
| `REPORT-v2.md` | `True` | `125224` | `b58a66066dc7922f` |
| `REPORT-TECHNICAL.md` | `False` | `0` | `` |
| `REPORT-TECHNICAL-v3.md` | `True` | `199757` | `5dde437dce91ad05` |
| `rule.yar` | `True` | `1109` | `3e385116d7723613` |
| `intake-validation.json` | `True` | `2030` | `824d44a967813c7b` |
| `source-decisions.json` | `True` | `806` | `d76bc4c6eece4232` |
| `malcat-triage.json` | `True` | `22733` | `ce201b2637c2439f` |
| `deep_dive/01-tools-raw.json` | `True` | `79690` | `a7011b2b41b703e6` |
| `deep_dive/01-tools-gate.json` | `True` | `921` | `f3d89b0704908331` |
| `deep_dive/05-deep-dive.json` | `True` | `5212` | `5d39d4f542b1e5b4` |
| `deep_dive/03-prompt.txt` | `False` | `0` | `` |
| `quick_scan/00-tools-raw.json` | `True` | `67461` | `ecb3b6834d769ebc` |

---

## Stage: intake

**ok:** `True`

### Checks

| Check | Result |
|-------|--------|
| intake_validation | `True` |
| has_source_decisions | `True` |
| ghidra_mentioned | `True` |

### Artifact paths (verify on disk)

- **intake_validation:** `/opt/samples/logs/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/ui/intake-validation.json` exists=`True` bytes=`2030` mtime=`2026-11-27T17:59:37.044340+00:00`
  - sha256: `824d44a967813c7b1767f0b237508ce502caa796d36aabda6459a9f2293f21ad`
- **malcat_triage:** `/opt/samples/logs/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/ui/malcat-triage.json` exists=`True` bytes=`22733` mtime=`2026-11-27T17:59:14.223410+00:00`
  - sha256: `ce201b2637c2439f1b425da3a4befb6492f596b129fcaf699596ae458f83fe8e`
- **source_decisions:** `/opt/samples/logs/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/ui/source-decisions.json` exists=`True` bytes=`806` mtime=`2026-11-27T17:59:37.044340+00:00`
  - sha256: `d76bc4c6eece42323bd52a1ddaa62eb928ce75d1a89c5a7631bea197e625d0e0`
- **ghidra_import_log:** `/opt/samples/logs/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/ui/intake-analyzeHeadless.log` exists=`False` bytes=`0` mtime=`None`
- **ida_bootstrap_log:** `/opt/samples/logs/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/ui/intake-idasql.log` exists=`True` bytes=`256` mtime=`2026-11-27T17:59:15.364628+00:00`
  - sha256: `7116c59e8236992f228903ab9c0e7bec8bb38cea77d6cdf5f6a112df0e28a676`

#### source_decisions_excerpt

```
{
  "sha256": "2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9",
  "imports": {
    "source": "ghidra",
    "confidence": "medium",
    "reason": "Ghidra=7, IDA=7; within 20%."
  },
  "functions": {
    "source": "ida",
    "confidence": "medium",
    "reason": "Ghidra has 0 functions; IDA has 5."
  },
  "strings": {
    "source": "both",
    "confidence": "high",
    "reason": "use both engines"
  },
  "decompilation": {
    "source": "ghidra",
    "confidence": "medium",
    "reason": "default to Ghidra"
  },
  "cff": {
    "source": "ghidra",
    "confidence": "medium",
    "reason": "default to Ghidra"
  },
  "static_profile": {
    "source": "malcat",
    "confidence": "high",
    "reason": "Malcat provides fast file summary, anomalies (19), imports (7), and strings."
… [29 more chars]
```


#### malcat_triage_excerpt

```
{
  "analysis_id": 1,
  "path": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
  "profile": "triage",
  "limits": {
    "strings_max": 100,
    "imports_max": 100,
    "functions_max": 10,
    "anomaly_locations_max": 5,
    "decompile_top_n": 1
  },
  "file_summary": {
    "analysis_id": 1,
    "file_name": "virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
    "file_path": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
    "file_size": 85172,
    "type": "PE",
    "architecture": "X86",
    "entropy": 7.69,
    "sha256": "2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5db
… [21933 more chars]
```


---

## Stage: quick_scan

**ok:** `True`

### Checks

| Check | Result |
|-------|--------|
| prompt | `True` |
| verdict | `True` |
| has_capa_section | `True` |
| has_yara_section | `True` |
| has_malcat_section | `True` |
| has_floss_section | `True` |
| verdict_has_family | `True` |
| llm_source | `True` |
| tools_all_ok | `True` |
| citations_grounded | `True` |
| capa_salvage_used | `None` |
| evidence_pack_present | `True` |
| benign_blocked_if_incomplete | `True` |
| yara_family_not_cleared | `True` |

### Tools (full evidence excerpts)

#### `capa` — ok=`True` why=`ok`

```json
{
  "rule_count": 2,
  "top_rules": [
    {
      "name": "packed with generic packer",
      "attack": [
        {
          "parts": [
            "Defense Evasion",
            "Obfuscated Files or Information",
            "Software Packing"
          ],
          "tactic": "Defense Evasion",
          "technique": "Obfuscated Files or Information",
          "subtechnique": "Software Packing",
          "id": "T1027.002"
        }
      ],
      "mbc": [
        {
          "parts": [
            "Anti-Static Analysis",
            "Software Packing",
            "Standard Compression"
          ],
          "objective": "Anti-Static Analysis",
          "behavior": "Software Packing",
          "method": "Standard Compression",
          "id": "F0001.002"
        }
      ]
    },
    {
      "name": "packed with UPX",
      "attack": [
        {
          "parts": [
            "Defense Evasion",
            "Obfuscated Files or Information",
            "Software Packing"
          ],
          "tactic": "Defense Evasion",
          "technique": "Obfuscated Files or Information",
          "subtechnique": "Software Packing",
          "id": "T1027.002"
        }
      ],
      "mbc": [
        {
          "parts": [
            "Anti-Static Analysis",
            "Software Packing",
            "UPX"
          ],
          "objective": "Anti-Static Analysis",
          "behavior": "Software Packing",
          "method": "UPX",
          "id": "F0001.008"
        }
      ]
    }
  ],
  "timeout_s": 300,
  "sample_size": 85172,
  "duration_s": 1.42,
  "engine": "malcat-capa",
  "capa_bin": "/opt/malcat/bin/malcat.capa.py"
}
```

#### `yara` — ok=`True` why=`ok`

```json
{
  "rule_count": 21,
  "matches": [
    {
      "rule": "domain",
      "path": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
      "strings": [
        {
          "id": "$domain_regex",
          "offset": 0,
          "length": 2,
          "xor_key": null
        }
      ]
    },
    {
      "rule": "contains_base64",
      "path": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
      "strings": [
        {
          "id": "$a",
          "offset": 75226,
          "length": 12,
          "xor_key": null
        }
      ]
    },
    {
      "rule": "url",
      "path": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
      "strings": [
        {
          "id": "$url_regex",
          "offset": 75362,
          "length": 26,
          "xor_key": null
        }
      ]
    },
    {
      "rule": "UPX",
      "path": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
      "strings": [
        {
          "id": "$a",
          "offset": 376,
          "length": 4,
          "xor_key": null
        },
        {
          "id": "$b",
          "offset": 416,
          "length": 4,
          "xor_key": null
        },
        {
          "id": "$c",
          "offset": 501,
          "length": 4,
          "xor_key": null
        }
      ]
    },
    {
      "rule": "UPXv20MarkusLaszloReiser",
      "path": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
      "strings": [
        {
          "id": "$a0",
          "offset": 84294,
          "length": 85,
          "xor_key": null
        }
      ]
    },
    {
      "rule": "UPXV200V290MarkusOberhumerLaszloMolnarJohnReiser",
      "path": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
      "strings": [
        {
          "id": "$a0",
          "offset": 84341,
          "length": 39,
          "xor_key": null
        }
      ]
    },
    {
      "rule": "UPX20030XMarkusOberhumerLaszloMolnarJohnReiser",
      "path": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
      "strings": [
        {
          "id": "$a0",
          "offset": 84194,
          "length": 186,
          "xor_key": null
        }
      ]
    },
    {
      "rule": "UPX290LZMAMarkusOberhumerLaszloMolnarJohnReiser",
      "path": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
      "strings": [
        {
          "id": "$a1",
          "offset": 83984,
          "length": 63,
          "xor_key": null
        }
      ]
    },
    {
      "rule": "IsPE32",
      "path": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
      "strings": []
    },
    {
      "rule": "IsConsole",
      "path": "/opt/samples/corpus/ui_s
… [6644 more chars]
```

#### `floss` — ok=`True` why=`ok`

```json
{
  "floss_ok": true,
  "string_count": 312,
  "strings_sampled": 80,
  "strings": [
    "2-%s.exe-gy*orn h",
    "http://wecan.hasthe.techno",
    "!This program cannot be run in DOS mode.",
    "Sj&,Ph$",
    "t[QQVP",
    "s!(h2$Q",
    "3QQj4j",
    "t\"}7h&'",
    "<]KJH1.",
    "t)mgfp",
    "v\tl?8G",
    "j@ke=v",
    "VSQRPh 0",
    "t'QQhh\tx+",
    "w@V5]1",
    "Wj:6&t",
    "Ph]mEu",
    "hayKxm",
    "\"PPhsVlV",
    "0PPShz",
    "#+zM4t",
    "g @&{#",
    "Bx`1e^1",
    "$,e]7C",
    "QX!RCHP",
    "oEo fM",
    "} QP(V1uhE",
    "7}h,E@",
    "P#Ce7?s",
    "hOz364",
    "P\tSLH^m",
    ".~uGjy",
    "d####`XdT",
    "oLwC=m6",
    "NPrj$E",
    "&PPh}$",
    "XrE\"0G",
    "uC$}|7",
    "CdP)VS",
    "PQVe;~",
    "w&RPh|,8",
    "GPp5Bu",
    "UuEjT\\",
    "@VVD[\"",
    "FPZdBT",
    "dqfztB4",
    "WFTo8Ru;",
    "CCV#580E",
    "po0DO5",
    "> MrxFzVS",
    "3\\_ND^i",
    "VShu)c",
    "a0wqh>}",
    "tk<ntA<g",
    "7<utK<",
    "_mMQQ+",
    "uf NlC",
    "aDo`XW_",
    "QQj jg.F",
    "= zpVp",
    "g&PRhShh",
    "XZj]J\t+",
    "Bu'@u$u",
    "7HO=c]D",
    "A($t[V",
    "^P\\_PPj",
    "^dPSQ;",
    "&=%\\Sh",
    "_l%8`[M8",
    "Wj3lU&",
    "Pj\t_hh",
    "XyM\\FP",
    "G4<H3b",
    "BPPh3D",
    "t.^/h9",
    "VVhD+/",
    "glBt|;",
    "uA[[.v",
    "]yMhhH",
    "WWhHPc"
  ],
  "per_category": {
    "decoded_strings": 0,
    "stack_strings": 0,
    "tight_strings": 0,
    "language_strings": 0,
    "language_strings_missed": 0,
    "static_strings": 312
  },
  "ioc_shaped_total": 2,
  "ioc_shaped_unique": 2,
  "ioc_shaped_sampled": 2,
  "ioc_shaped_dropped": 0,
  "sample_budget": 80,
  "raw_key_total": 3,
  "floss_profile": "full",
  "floss_language": "none",
  "duration_s": 6.3,
  "size_bytes": 85172,
  "static_only": false,
  "size_exceeded_deobfuscate_limit": false
}
```

#### `malcat` — ok=`True` why=`not_applicable:pe`

```json
{
  "analysis_id": 1,
  "path": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
  "profile": "deep",
  "limits": {
    "strings_max": 300,
    "imports_max": 300,
    "functions_max": 30,
    "anomaly_locations_max": 50,
    "decompile_top_n": 3
  },
  "file_summary": {
    "analysis_id": 1,
    "file_name": "virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
    "file_path": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
    "file_size": 85172,
    "type": "PE",
    "architecture": "X86",
    "entropy": 7.69,
    "sha256": "2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9",
    "metadata": {
      "Exports::Exports date": "2074-07-12 09:54:22"
    },
    "entrypoint_ea": 83984,
    "layout": [
      {
        "name": "header",
        "effective_address": 0,
        "physical_size": 512,
        "virtual_size": 0,
        "rights": "",
        "entropy": 60
      },
      {
        "name": "UPX1",
        "effective_address": 512,
        "physical_size": 83968,
        "virtual_size": 86016,
        "rights": "RWX",
        "entropy": 200
      },
      {
        "name": "UPX2",
        "effective_address": 86528,
        "physical_size": 512,
        "virtual_size": 4096,
        "rights": "RW",
        "entropy": 0
      },
      {
        "name": "overlay",
        "effective_address": 90624,
        "physical_size": 180,
        "virtual_size": 0,
        "rights": "",
        "entropy": 0
      },
      {
        "name": "UPX0",
        "effective_address": 90804,
        "physical_size": 0,
        "virtual_size": 77824,
        "rights": "RWX",
        "entropy": 0
      }
    ],
    "kesakode_verdict": [],
    "entropy_malcat_raw": 199,
    "entropy_source": "whole_file_shannon_revai"
  },
  "views": {
    "anomalies": [
      {
        "name": "BigBufferNoXrefMediumToHighEntropy",
        "desc": "a medium-to-high-entropy 10KB+ buffer, which is not part of a known structure and has no cross-reference inside: most likely a big crypto data block. File must have at least one function for this anomaly to run",
        "category": "entropy",
        "level": 3,
        "num_hits": 2
      },
      {
        "name": "CrossSectionJump",
        "desc": "Control flow jumps across section, could be a packed file, a patched file or a file infector",
        "category": "code",
        "level": 4,
        "num_hits": 1
      },
      {
        "name": "EmptyExportTable",
        "desc": "Export Table is empty (no valid export but ExportDirectory found)",
        "category": "exports",
        "level": 4,
        "num_hits": 1
      },
      {
        "name": "ExecutableSectionNoCode",
        "desc": "executable section has the flag code not set",
        "category": "sections",
        "level": 4,
        "num_hits": 2
      },
      {
        "name": "ExportTimeDateStampInTheFuture",
        "desc": "Export TimeDateStamp is in the future",
        "category": "time",
        "level": 4,
        "num_hits": 1
      },
      {
        "name": "ExportTimeDifferentThanTimeDateStamp",
        "desc": "Difference between PE TimeDateStamp and export TimeDateStamp is bigger than 10 minutes (and both are sets)",
        "category": "time",
        "level": 2,
        "num_hits": 1
      },
      {
        "name": "HugeGapBet
… [40216 more chars]
```

### LLM citation grounding

```json
{
  "ok": true,
  "checked": 6,
  "hits": 6,
  "misses": [],
  "hit_examples": [
    "packed with UPX top_rules Confirms UPX packing (T1027.002), explaining high entropy and analysis discrepancies; neutral ",
    "http://wecan.hasthe.techno strings Hardcoded URL suggests C2 server or payload download endpoint, indicating potential n",
    "WS2_32.bind imports Winsock bind API indicates network socket capability, consistent with C2 communication or backdoor l",
    "VirtualProtect (T1055) signals Memory protection change API enables execution of unpacked/injected code, a common techni",
    "LoadLibraryA/GetProcAddress (T1129) signals Dynamic import resolution commonly used to obscure functionality and resolve"
  ],
  "reason": ""
}
```

### LLM / outcome preview

```json
{
  "verdict": "Suspicious",
  "family": "UPX-packed downloader/dropper (generic)",
  "score": 65,
  "agreement": "llm_v1_disagree",
  "source": "llm_judge",
  "model": "configured-llm",
  "key_evidence": [
    {
      "source": "capa",
      "query_or_table": "top_rules",
      "row_or_rule": "packed with UPX",
      "why": "Confirms UPX packing (T1027.002), explaining high entropy and analysis discrepancies; neutral obfuscation signal that enables hidden functionality."
    },
    {
      "source": "floss",
      "query_or_table": "strings",
      "row_or_rule": "http://wecan.hasthe.techno",
      "why": "Hardcoded URL suggests C2 server or payload download endpoint, indicating potential network communication intent."
    },
    {
      "source": "ida",
      "query_or_table": "imports",
      "row_or_rule": "WS2_32.bind",
      "why": "Winsock bind API indicates network socket capability, consistent with C2 communication or backdoor listener functionality."
    },
    {
      "source": "pe_imports",
      "query_or_table": "signals",
      "row_or_rule": "VirtualProtect (T1055)",
      "why": "Memory protection change API enables execution of unpacked/injected code, a common technique in packers and process injection."
    },
    {
      "source": "pe_imports",
      "query_or_table": "signals",
      "row_or_rule": "LoadLibraryA/GetProcAddress (T1129)",
      "why": "Dynamic import resolution commonly used to obscure functionality and resolve additional APIs at runtime."
    },
    {
      "source": "malcat",
      "query_or_table": "anomalies",
      "row_or_rule": "PossibleDownloaderApiDynamicImport",
      "why": "Malcat heuristic flags potential downloader behavior based on combination of dynamic imports and network-capable API patterns."
    }
  ],
  "summary": "This UPX-packed x86 PE exhibits high entropy (7.69) and numerous section anomalies consistent with strong obfuscation. Static analysis reveals indicators suggestive of a downloader/dropper: a hardcoded URL (http://wecan.hasthe.techno), Winsock network APIs, dynamic import resolution, and memory protection manipulation. However, definitive malicious behavioral evidence (confirmed C2 beaconing, payl"
}
```

### Artifact paths (verify on disk)

- **prompt:** `/opt/samples/logs/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/ui/prompt.txt` exists=`True` bytes=`22383` mtime=`2026-11-27T17:59:50.999676+00:00`
  - sha256: `545472b54159ddf3edc8d841aa5e568a111be2971eced15a654db87a99c39916`
- **verdict:** `/opt/samples/logs/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/ui/verdict.json` exists=`True` bytes=`5274` mtime=`2026-11-27T18:00:32.058007+00:00`
  - sha256: `64e2b0fead753dc12a5961c7feb4d209818fadf21e32b02f718dd4f48232dae7`

#### prompt_excerpt

```
# Triage evidence
sha256: 2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9
sample_path: /opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir
ghidra_session: ghidra-pe-2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9
ida_session: ida-2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9

## Source decisions (from intake validation)
- imports: ghidra (confidence=medium) — Ghidra=7, IDA=7; within 20%.
- functions: ida (confidence=medium) — Ghidra has 0 functions; IDA has 5.
- strings: both (confidence=high) — use both engines
- decompilation: ghidra (confidence=medium) — default to Ghidra
- cff: ghidra (confidence=medium) — default to Ghidra
- static_profile: malcat (confidence=high) — Malcat provides fast file summary, anomalies (19), imports (7), and strings.
- llm_revised: True

## Ghidra SQL (capped)
### engine: ghidra
label: Total function count (Gh
… [21331 more chars]
```


#### verdict_excerpt

```
{
  "verdict": "Suspicious",
  "score": 65,
  "family_guess": "UPX-packed downloader/dropper (generic)",
  "cross_engine_notes": "Ghidra reports 0 functions vs IDA's 5 due to UPX packing and code obfuscation; Malcat and capa confirm UPX packing with consistent section names (UPX0/UPX1/UPX2); URL string appears in both FLOSS and YARA outputs; import tables differ between Ghidra (empty) and IDA (7 imports) due to packing/stripping; Malcat flags PossibleDownloaderApiDynamicImport anomaly.",
  "key_evidence": [
    {
      "source": "capa",
      "query_or_table": "top_rules",
      "row_or_rule": "packed with UPX",
      "why": "Confirms UPX packing (T1027.002), explaining high entropy and analysis discrepancies; neutral obfuscation signal that enables hidden functionality."
    },
    {
      "source": "floss",
      "query_or_table": "strings",
      "row_or_rule": "http://wecan.hasthe.techno",
      "why": "Hardcoded URL suggests C2 server or payload download endpoint, indicating poten
… [4274 more chars]
```


---

## Stage: deep_dive

**ok:** `True`

### Checks

| Check | Result |
|-------|--------|
| 01_tools_raw | `True` |
| 00_sql_evidence | `None` |
| 03_prompt | `None` |
| 04_llm | `None` |
| 05_deep | `True` |
| tools_all_ok | `True` |
| llm_source | `None` |
| citations_grounded | `True` |
| engine_citation_ok | `True` |
| upx_second_pass_ok | `True` |
| no_incomplete_tooling | `True` |
| confidence_sane | `True` |
| evidence_pack_present | `True` |
| depth_coverage | `True` |
| agentic_json | `True` |
| sql_deep_re | `True` |
| complete_verdict | `True` |
| not_incomplete | `True` |
| checklist_ok_flag | `True` |
| agentic_confidence_sane | `True` |
| engine_path | `agentic` |

### Tools (full evidence excerpts)

#### `malcat` — ok=`True` why=`not_applicable:pe`

```json

```

#### `capa` — ok=`True` why=`ok`

```json
{
  "rule_count": 2,
  "top_rules": [
    {
      "name": "packed with generic packer",
      "attack": [
        {
          "parts": [
            "Defense Evasion",
            "Obfuscated Files or Information",
            "Software Packing"
          ],
          "tactic": "Defense Evasion",
          "technique": "Obfuscated Files or Information",
          "subtechnique": "Software Packing",
          "id": "T1027.002"
        }
      ],
      "mbc": [
        {
          "parts": [
            "Anti-Static Analysis",
            "Software Packing",
            "Standard Compression"
          ],
          "objective": "Anti-Static Analysis",
          "behavior": "Software Packing",
          "method": "Standard Compression",
          "id": "F0001.002"
        }
      ]
    },
    {
      "name": "packed with UPX",
      "attack": [
        {
          "parts": [
            "Defense Evasion",
            "Obfuscated Files or Information",
            "Software Packing"
          ],
          "tactic": "Defense Evasion",
          "technique": "Obfuscated Files or Information",
          "subtechnique": "Software Packing",
          "id": "T1027.002"
        }
      ],
      "mbc": [
        {
          "parts": [
            "Anti-Static Analysis",
            "Software Packing",
            "UPX"
          ],
          "objective": "Anti-Static Analysis",
          "behavior": "Software Packing",
          "method": "UPX",
          "id": "F0001.008"
        }
      ]
    }
  ],
  "timeout_s": 60,
  "sample_size": 85172,
  "duration_s": 0.88,
  "engine": "malcat-capa",
  "capa_bin": "/opt/malcat/bin/malcat.capa.py"
}
```

#### `pe_imports` — ok=`True` why=`ok`

```json
{
  "engine": "pe_imports",
  "sample_size": 85172,
  "duration_s": 0.04,
  "import_count": 7,
  "signal_count": 3,
  "signals": [
    {
      "label": "load_library",
      "api_match": "LoadLibrary",
      "attack": [
        "T1129"
      ]
    },
    {
      "label": "get_proc_address",
      "api_match": "GetProcAddress",
      "attack": [
        "T1129"
      ]
    },
    {
      "label": "change_memory_protection",
      "api_match": "VirtualProtect",
      "attack": [
        "T1055"
      ]
    }
  ],
  "hint": "PE import high-signal map (pefile). Not capa."
}
```

#### `yara` — ok=`True` why=`ok`

```json
{
  "rule_count": 21,
  "matches": [
    {
      "rule": "domain",
      "path": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
      "strings": [
        {
          "id": "$domain_regex",
          "offset": 0,
          "length": 2,
          "xor_key": null
        }
      ]
    },
    {
      "rule": "contains_base64",
      "path": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
      "strings": [
        {
          "id": "$a",
          "offset": 75226,
          "length": 12,
          "xor_key": null
        }
      ]
    },
    {
      "rule": "url",
      "path": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
      "strings": [
        {
          "id": "$url_regex",
          "offset": 75362,
          "length": 26,
          "xor_key": null
        }
      ]
    },
    {
      "rule": "UPX",
      "path": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
      "strings": [
        {
          "id": "$a",
          "offset": 376,
          "length": 4,
          "xor_key": null
        },
        {
          "id": "$b",
          "offset": 416,
          "length": 4,
          "xor_key": null
        },
        {
          "id": "$c",
          "offset": 501,
          "length": 4,
          "xor_key": null
        }
      ]
    },
    {
      "rule": "UPXv20MarkusLaszloReiser",
      "path": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
      "strings": [
        {
          "id": "$a0",
          "offset": 84294,
          "length": 85,
          "xor_key": null
        }
      ]
    },
    {
      "rule": "UPXV200V290MarkusOberhumerLaszloMolnarJohnReiser",
      "path": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
      "strings": [
        {
          "id": "$a0",
          "offset": 84341,
          "length": 39,
          "xor_key": null
        }
      ]
    },
    {
      "rule": "UPX20030XMarkusOberhumerLaszloMolnarJohnReiser",
      "path": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
      "strings": [
        {
          "id": "$a0",
          "offset": 84194,
          "length": 186,
          "xor_key": null
        }
      ]
    },
    {
      "rule": "UPX290LZMAMarkusOberhumerLaszloMolnarJohnReiser",
      "path": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
      "strings": [
        {
          "id": "$a1",
          "offset": 83984,
          "length": 63,
          "xor_key": null
        }
      ]
    },
    {
      "rule": "IsPE32",
      "path": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
      "strings": []
    },
    {
      "rule": "IsConsole",
      "path": "/opt/samples/corpus/ui_s
… [6622 more chars]
```

#### `floss` — ok=`True` why=`ok`

```json
{
  "floss_ok": true,
  "string_count": 312,
  "strings_sampled": 300,
  "strings": [
    "2-%s.exe-gy*orn h",
    "http://wecan.hasthe.techno",
    "!This program cannot be run in DOS mode.",
    "Sj&,Ph$",
    "t[QQVP",
    "s!(h2$Q",
    "3QQj4j",
    "t\"}7h&'",
    "<]KJH1.",
    "t)mgfp",
    "v\tl?8G",
    "j@ke=v",
    "VSQRPh 0",
    "t'QQhh\tx+",
    "w@V5]1",
    "Wj:6&t",
    "Ph]mEu",
    "hayKxm",
    "\"PPhsVlV",
    "0PPShz",
    "#+zM4t",
    "g @&{#",
    "Bx`1e^1",
    "$,e]7C",
    "QX!RCHP",
    "oEo fM",
    "} QP(V1uhE",
    "7}h,E@",
    "P#Ce7?s",
    "hOz364",
    "P\tSLH^m",
    ".~uGjy",
    "d####`XdT",
    "oLwC=m6",
    "NPrj$E",
    "&PPh}$",
    "XrE\"0G",
    "uC$}|7",
    "CdP)VS",
    "PQVe;~",
    "w&RPh|,8",
    "GPp5Bu",
    "UuEjT\\",
    "@VVD[\"",
    "FPZdBT",
    "dqfztB4",
    "WFTo8Ru;",
    "CCV#580E",
    "po0DO5",
    "> MrxFzVS",
    "3\\_ND^i",
    "VShu)c",
    "a0wqh>}",
    "tk<ntA<g",
    "7<utK<",
    "_mMQQ+",
    "uf NlC",
    "aDo`XW_",
    "QQj jg.F",
    "= zpVp",
    "g&PRhShh",
    "XZj]J\t+",
    "Bu'@u$u",
    "7HO=c]D",
    "A($t[V",
    "^P\\_PPj",
    "^dPSQ;",
    "&=%\\Sh",
    "_l%8`[M8",
    "Wj3lU&",
    "Pj\t_hh",
    "XyM\\FP",
    "G4<H3b",
    "BPPh3D",
    "t.^/h9",
    "VVhD+/",
    "glBt|;",
    "uA[[.v",
    "]yMhhH",
    "WWhHPc",
    "<\\tI<]:",
    "pa YKuM",
    "?PhV'h\\",
    "H.t2Pj",
    "A)*i'D",
    "|! 7{G",
    "7U\tcwh",
    "?@1B8[*",
    "(v/u\"v",
    "uo<tfl",
    "~%w;>P",
    "&!@u5]",
    "RRt6#h",
    "]GuE$e",
    "Z?#739",
    "(90u!N",
    "H/C2dC8",
    "?C2dCl",
    "2$C2xt",
    "$C2$pX2$C2T`\\",
    "2$CLP{]",
    "libgcj_s.dll",
    "_Jv_Reg",
    "isterClasses",
    "ma num`",
    "wa rifaien yanje v1.0",
    "yzik %s",
    "\"c we\tNODE%",
    "file[]",
    "logy/upload",
    "curl_easy_perform() w",
    "[[UNIQUE]]",
    "efghijklmnopqrstuvwxyzABCDEFGHIJ",
    "TUVWXYZ01234",
    "CONNECT_ONLY is required!",
    "d to get",
    "cent socket",
    "handle already used in mu",
    "; \\name=\"%",
    "Conto-Type:Rpart/",
    "?7-data",
    "%s; boundary=%s",
    "=Disposit",
    "ion: :; g",
    "*hmixedaO",
    "`4_att",
    "couldn't ope",
    "applica",
    "/octet-stmm",
    "image/\t.jpg",
    "s?jpeg",
    "text/plain",
    "No error",
    "Unknown",
    "%d (%#xO",
    "%255[^:]",
    "/etc/ssl/certs/ca-",
    "es.crt",
    "_PROXY",
    "all\tALL%",
    "[%*45[?i",
    "er ou8f range",
    "1CVresolve host '%s'lX0LLq",
    "User-Ag",
    "vr%1M[^",
    "sm+POP3.",
    "Protocol$ no",
    "lor disabB",
    "memory sh-",
    "nymous",
    "@example.com",
    "%I64u-",
    "MwCookie:",
    "CURLOPT_SSL_VERIF",
    "1 as valueyP",
    "4M^elsz",
    "statemwith",
    "onn, b",
    "?ing tim",
    "%ld millise5ds",
    "nneL\\e",
    "023[^;",
    "]=%4999",
    "exp's+",
    "# Netscape HTTP ^",
    "lOxx.se/docs/",
    "Fwpgener",
    "! Edit at",
    "youBIrisk.",
    "@FNl+c",
    "Wri\"c#;pu",
    "AUSE wh",
    "Vw93bo",
    ":(%zu !=",
    "hwRecv.u3",
    "Mhsa_addr#et_ntopp1+Iy:d\tW",
    "Qssrem",
    "'(nil)",
    "AvoBd gian",
    "(maxd%d)",
    "id TIMEVAL;%s,^",
    "If-Mod4ed-Sin",
    "aQnt-Leng",
    "ntinue",
    "Basic(xy-aut",
    "Ghiz;:",
    "%s:u8S",
    "ferer:",
    "uccept-EncWg+",
    "\\sH(ch",
    "=,I@L0",
    "Keep-Al",
    "dm(>ne",
    "(-www-",
    "m-urle",
    "Maximum",
    "size excee",
    "closeu+",
    "d41d8cd98f00b2",
    "04e9800998ecf8427e1s",
    "uri\t\"PW",
    "s\"h,6g",
   
… [2061 more chars]
```

#### `dotnet` — ok=`True` why=`ok`

```json
{
  "is_dotnet": false,
  "runtime_version": null,
  "assembly_name": null,
  "module_name": null,
  "language_hint": null,
  "external_assembly_refs": [],
  "suspicious_native_refs": [],
  "suspicious_methods": [],
  "interesting_pinvoke": [],
  "has_suppress_ildasm": false,
  "shellcode_embed_hint": false,
  "il_total_lines": 0,
  "il_excerpt": ""
}
```

#### `r2_decomp` — ok=`True` why=`ok`

```json
{
  "r2_ok": true,
  "sample": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
  "disassembly": {
    "0x00428610": "\u250c 393: entry0 ();\n\u2502       \u254e   0x00428610      60             pushal\n\u2502       \u254e   0x00428611      be15404100     mov esi, 0x414015           ; '\\x15@A'\n\u2502       \u254e   0x00428616      8dbeebcffeff   lea edi, [esi - 0x13015]\n\u2502       \u254e   0x0042861c      57             push edi\n\u2502       \u254e   0x0042861d      83cdff         or ebp, 0xffffffff          ; -1\n\u2502      \u250c\u2500\u2500< 0x00428620      eb10           jmp 0x428632\n..\n\u2502     \u250c\u2500\u2500\u2500> 0x00428628      8a06           mov al, byte [esi]\n\u2502     \u254e\u2502\u254e   0x0042862a      46             inc esi\n\u2502     \u254e\u2502\u254e   0x0042862b      8807           mov byte [edi], al\n\u2502     \u254e\u2502\u254e   0x0042862d      47             inc edi\n\u2502     \u254e\u2502\u254e   ; CODE XREFS from entry0 @ 0x4286c6(x), 0x4286dd(x)\n\u2502   \u250c\u250c\u2500\u2500\u2500\u2500> 0x0042862e      01db           add ebx, ebx\n\u2502  \u250c\u2500\u2500\u2500\u2500\u2500\u2500< 0x00428630      7507           jne 0x428639\n\u2502  \u2502\u254e\u254e\u254e\u2502\u254e   ; CODE XREF from entry0 @ 0x428620(x)\n\u2502  \u2502\u254e\u254e\u254e\u2514\u2500\u2500> 0x00428632      8b1e           mov ebx, dword [esi]\n\u2502  \u2502\u254e\u254e\u254e \u254e   0x00428634      83eefc         sub esi, 0xfffffffc\n\u2502  \u2502\u254e\u254e\u254e \u254e   0x00428637      11db           adc ebx, ebx\n\u2502  \u2514\u2500\u2500\u2514\u2500\u2500\u2500< 0x00428639      72ed           jb 0x428628\n\u2502   \u254e\u254e  \u254e   0x0042863b      b801000000     mov eax, 1\n\u2502   \u254e\u254e\u250c\u250c\u2500\u2500> 0x00428640      01db           add ebx, ebx\n\u2502  \u250c\u2500\u2500\u2500\u2500\u2500\u2500< 0x00428642      7507           jne 0x42864b\n\u2502  \u2502\u254e\u254e\u254e\u254e\u254e   0x00428644      8b1e           mov ebx, dword [esi]\n\u2502  \u2502\u254e\u254e\u254e\u254e\u254e   0x00428646      83eefc         sub esi, 0xfffffffc\n\u2502  \u2502\u254e\u254e\u254e\u254e\u254e   0x00428649      11db           adc ebx, ebx\n\u2502  \u2514\u2500\u2500\u2500\u2500\u2500\u2500> 0x0042864b      11c0           adc eax, eax\n\u2502   \u254e\u254e\u254e\u254e\u254e   0x0042864d      01db           add ebx, ebx\n\u2502   \u254e\u254e\u2514\u2500\u2500\u2500< 0x0042864f      73ef           jae 0x428640\n\u2502   \u254e\u254e\u250c\u2500\u2500\u2500< 0x00428651      7509           jne 0x42865c\n\u2502   \u254e\u254e\u2502\u254e\u254e   0x00428653      8b1e           mov ebx, dword [esi]\n\u2502   \u254e\u254e\u2502\u254e\u254e   0x00428655      83eefc         sub esi, 0xfffffffc\n\u2502   \u254e\u254e\u2502\u254e\u254e   0x00428658      11db           adc ebx, ebx\n\u2502   \u254e\u254e\u2502\u2514\u2500\u2500< 0x0042865a      73e4           jae 0x428640\n\u2502   \u254e\u254e\u2514\u2500\u2500\u2500> 0x0042865c      31c9           xor ecx, ecx\n\u2502   \u254e\u254e  \u254e   0x0042865e      83e803         sub eax, 3\n\u2502   \u254e\u254e \u250c\u2500\u2500< 0x00428661      720d           jb 0x428670\n\u2502   \u254e\u254e \u2502\u254e   0x00428663      c1e008         shl eax, 8\n\u2502   \u254e\u254e \u2502\u254e   0x00428666      8a06           mov al, byte [esi]\n\u2502   \u254e\u254e \
… [1336 more chars]
```

#### `upx` — ok=`True` why=`ok`

```json
{
  "upx_ok": false,
  "is_packed": false,
  "sample": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
  "upx_probe_stdout": "                       Ultimate Packer for eXecutables\n                          Copyright (C) 1996 - 2026\nUPX 5.1.0       Markus Oberhumer, Laszlo Molnar & John Reiser    Jan 7th 2026\n\ntesting /opt/s"
}
```

#### `xor` — ok=`True` why=`ok`

```json
{
  "xorsearch_ok": true,
  "sample": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
  "candidates": [
    "Found XOR 00 position 00000000: 00000080 ........!..L.!This program cannot be r"
  ],
  "xorsearch_stdout": "Found XOR 00 position 00000000: 00000080 ........!..L.!This program cannot be r\n",
  "xorsearch_stderr": "",
  "xorsearch_returncode": 0
}
```

#### `speakeasy` — ok=`True` why=`ok`

```json
{
  "speakeasy_ok": true,
  "sample": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
  "module_base": null,
  "entry_point": null,
  "key_events": [],
  "api_calls": [],
  "strings": []
}
```

#### `frida_probe` — ok=`True` why=`ok`

```json
{
  "frida_available": true,
  "probe_kind": "static",
  "executed": false,
  "runtime_events": null,
  "note": "This RevAI component is a static probe only: Frida availability/version plus PE import-derived hook CANDIDATES. No sample code was executed and no injection occurred through this component. Runtime traces are collected and attributed through separate paths such as WinRE. hook_candidates are import references a future runtime probe COULD hook, not hooks that ran.",
  "frida_version": "17.18.0",
  "pe_probe": {
    "path": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
    "exists": true
  }
}
```

#### `frida_trace` — ok=`True` why=`not_applicable:pe`

```json

```

### LLM citation grounding

```json
{
  "ok": true,
  "checked": 8,
  "hits": 8,
  "misses": [],
  "hit_examples": [
    "IsPE32 rule_matches Confirms the sample is a valid 32-bit Windows Portable Executable, a common file format for Windows ",
    "IsPacked rule_matches Indicates the sample is packed, a common obfuscation technique used by malware to hinder static an",
    "HasOverlay rule_matches Confirms the sample has an appended data overlay, often used by malware to hide malicious payloa",
    "UPX, UPXv20MarkusLaszloReiser, UPXV200V290MarkusOberhumerLaszloMolnarJohnReiser, UPX_290_LZMA rule_matches Multiple matc",
    "domain rule_matches Matches an embedded hardcoded domain, a common indicator of command-and-control (C2) server communic"
  ],
  "reason": ""
}
```

### LLM / outcome preview

```json
{
  "source": "deep_dive_agentic",
  "confidence": 50,
  "summary": "The analyzed sample is a UPX-packed 32-bit Windows console PE executable with an appended overlay. It contains embedded network indicators (hardcoded domain, URL) and references to the Winsock2 networking library, indicating network communication capabilities consistent with malware. YARA scanning m",
  "key_evidence": [
    {
      "source": "checklist_yara_scan",
      "query_or_table": "rule_matches",
      "row_or_rule": "IsPE32",
      "why": "Confirms the sample is a valid 32-bit Windows Portable Executable, a common file format for Windows malware."
    },
    {
      "source": "checklist_yara_scan",
      "query_or_table": "rule_matches",
      "row_or_rule": "IsPacked",
      "why": "Indicates the sample is packed, a common obfuscation technique used by malware to hinder static analysis."
    },
    {
      "source": "checklist_yara_scan",
      "query_or_table": "rule_matches",
      "row_or_rule": "HasOverlay",
      "why": "Confirms the sample has an appended data overlay, often used by malware to hide malicious payloads or configuration data."
    },
    {
      "source": "checklist_yara_scan",
      "query_or_table": "rule_matches",
      "row_or_rule": "UPX, UPXv20MarkusLaszloReiser, UPXV200V290MarkusOberhumerLaszloMolnarJohnReiser, UPX_290_LZMA",
      "why": "Multiple matching UPX-related rules confirm the sample is compressed with the UPX packer, a tool frequently used to obfuscate malicious code."
    },
    {
      "source": "checklist_yara_scan",
      "query_or_table": "rule_matches",
      "row_or_rule": "domain",
      "why": "Matches an embedded hardcoded domain, a common indicator of command-and-control (C2) server communication in malware."
    },
    {
      "source": "checklist_yara_scan",
      "query_or_table": "rule_matches",
      "row_or_rule": "url",
      "why": "Matches an embedded hardcoded URL, further indicating intended network communication for malicious purposes such as payload delivery or data exfiltration."
    },
    {
      "source": "checklist_yara_scan",
      "query_or_table": "rule_matches",
      "row_or_rule": "Str_Win32_Winsock2_Library",
      "why": "Confirms the sample imports the Winsock2 Windows networking library, a common dependency for malware that performs network operations."
    },
    {
      "source": "sample_metadata",
      "query_or_table": "sample_path",
      "row_or_rule": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
      "why": "The sample is sourced from the virussign.com corpus, a known public repository of malware samples."
    }
  ],
  "model": null,
  "llm_audit": null
}
```

### Agentic tool-call history (excerpts)

- **yara_scan** ok=`True` checklist=`True` — Required checklist tool (yara)

```json
{
  "rule_count": 21,
  "matches": [
    {
      "rule": "domain",
      "path": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
      "strings": [
        {
          "id": "$domain_regex",
          "offset": 0,
          "length": 2,
          "xor_key": null
        }
      ]
    },
    {
    
… [9722 more chars]
```

- **malcat_analyze** ok=`True` checklist=`True` — Required checklist tool (malcat)

```json
{
  "analysis_id": 1,
  "path": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
  "profile": "deep",
  "limits": {
    "strings_max": 300,
    "imports_max": 300,
    "functions_max": 30,
    "anomaly_locations_max": 50,
    "decompile_top_n": 3
  },
  "file_summary": {
    "analysis_id": 1,
    "
… [43294 more chars]
```

- **capa_analyze** ok=`True` checklist=`True` — Required checklist tool (capa)

```json
{
  "rule_count": 2,
  "top_rules": [
    {
      "name": "packed with generic packer",
      "attack": [
        {
          "parts": [
            "Defense Evasion",
            "Obfuscated Files or Information",
            "Software Packing"
          ],
          "tactic": "Defense Evasion",
          "technique": "Obfuscated Files or Information",
          "subtechnique": "Software Packing"
… [1255 more chars]
```

- **pe_import_signals** ok=`True` checklist=`True` — Required checklist tool (pe_imports)

```json
{
  "engine": "pe_imports",
  "sample_size": 85172,
  "duration_s": 0.04,
  "import_count": 7,
  "signal_count": 3,
  "signals": [
    {
      "label": "load_library",
      "api_match": "LoadLibrary",
      "attack": [
        "T1129"
      ]
    },
    {
      "label": "get_proc_address",
      "api_match": "GetProcAddress",
      "attack": [
        "T1129"
      ]
    },
    {
      "label": "
… [176 more chars]
```

- **floss_extract** ok=`True` checklist=`True` — Required checklist tool (floss)

```json
{
  "floss_ok": true,
  "string_count": 312,
  "strings_sampled": 300,
  "strings": [
    "2-%s.exe-gy*orn h",
    "http://wecan.hasthe.techno",
    "!This program cannot be run in DOS mode.",
    "Sj&,Ph$",
    "t[QQVP",
    "s!(h2$Q",
    "3QQj4j",
    "t\"}7h&'",
    "<]KJH1.",
    "t)mgfp",
    "v\tl?8G",
    "j@ke=v",
    "VSQRPh 0",
    "t'QQhh\tx+",
    "w@V5]1",
    "Wj:6&t",
    "Ph]mEu",
… [5161 more chars]
```

- **dotnet_analyze** ok=`True` checklist=`True` — Required checklist tool (dotnet)

```json
{
  "is_dotnet": false,
  "runtime_version": null,
  "assembly_name": null,
  "module_name": null,
  "language_hint": null,
  "external_assembly_refs": [],
  "suspicious_native_refs": [],
  "suspicious_methods": [],
  "interesting_pinvoke": [],
  "has_suppress_ildasm": false,
  "shellcode_embed_hint": false,
  "il_total_lines": 0,
  "il_excerpt": ""
}
```

- **r2_decompile** ok=`True` checklist=`True` — Required checklist tool (r2_decomp)

```json
{
  "r2_ok": true,
  "sample": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
  "disassembly": {
    "0x00428610": "\u250c 393: entry0 ();\n\u2502       \u254e   0x00428610      60             pushal\n\u2502       \u254e   0x00428611      be15404100     mov esi, 0x414015           ; '\\x15@A'\n\u
… [4436 more chars]
```

- **upx_unpack** ok=`True` checklist=`True` — Required checklist tool (upx)

```json
{
  "upx_ok": false,
  "is_packed": false,
  "sample": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
  "upx_probe_stdout": "                       Ultimate Packer for eXecutables\n                          Copyright (C) 1996 - 2026\nUPX 5.1.0       Markus Oberhumer, Laszlo Molnar & John Reiser  
… [35 more chars]
```

- **xor_string_search** ok=`True` checklist=`True` — Required checklist tool (xor)

```json
{
  "xorsearch_ok": true,
  "sample": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
  "candidates": [
    "Found XOR 00 position 00000000: 00000080 ........!..L.!This program cannot be r"
  ],
  "xorsearch_stdout": "Found XOR 00 position 00000000: 00000080 ........!..L.!This program cannot be r\
… [59 more chars]
```

- **speakeasy_emulate** ok=`True` checklist=`True` — Required checklist tool (speakeasy)

```json
{
  "speakeasy_ok": true,
  "sample": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
  "module_base": null,
  "entry_point": null,
  "key_events": [],
  "api_calls": [],
  "strings": []
}
```

- **frida_static_probe** ok=`True` checklist=`True` — Required checklist tool (frida_probe)

```json
{
  "frida_available": true,
  "probe_kind": "static",
  "executed": false,
  "runtime_events": null,
  "note": "This RevAI component is a static probe only: Frida availability/version plus PE import-derived hook CANDIDATES. No sample code was executed and no injection occurred through this component. Runtime traces are collected and attributed through separate paths such as WinRE. hook_candidates
… [312 more chars]
```

- **shellcode_extract** ok=`False` checklist=`True` — Required checklist tool (shellcode)
  - error: `no high-entropy executable/writable shellcode-size section found`

```json
{
  "shellcode_ok": false,
  "sample": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
  "sections_analyzed": [
    {
      "name": "UPX1",
      "size": 83968,
      "entropy": 7.7111,
      "executable": true,
      "writable": true
    },
    {
      "name": "UPX2",
      "size": 512,
      "en
… [156 more chars]
```

- **revai_tools_sec** ok=`True` checklist=`True` — Required checklist tool (revai_tools_sec)

```json
{
  "format": "pe",
  "findings": [
    {
      "name": "Address Space Layout Randomization",
      "present": false,
      "claimed": false,
      "note": "no DYNAMIC_BASE flag",
      "consequence": "Without ASLR the image loads at a fixed base \u2014 a predictable address for ret2libc-style exploitation and ROP gadget pivots."
    },
    {
      "name": "64-bit high-entropy ASLR",
      "presen
… [1768 more chars]
```

- **revai_tools_sinks** ok=`True` checklist=`True` — Required checklist tool (revai_tools_sinks)

```json
{
  "format": "pe",
  "entry_point": "0x28610",
  "sink_count": 0,
  "sinks": [],
  "engine": "revai_tools_sinks",
  "source": "revai_tools"
}
```

- **revai_tools_audit** ok=`True` checklist=`True` — Required checklist tool (revai_tools_audit)

```json
{
  "format": "pe",
  "findings": [],
  "engine": "revai_tools_audit",
  "source": "revai_tools"
}
```

- **winre_dynamic_pack** ok=`True` checklist=`False` — WinRE detonation pack observed before this dive

```json
{
  "pack_present": true,
  "chars": 88267
}
```

- **signal_extractors** ok=`True` checklist=`True` — Deterministic anti-analysis + dynamic-import-resolve signals

```json
{
  "anti_analysis_summary": {
    "categories": {},
    "total_signals": 0,
    "functions_with_signals": 0,
    "elapsed_s": 2.74,
    "note": "Deterministic; TLS callbacks are pre-entry-point candidates."
  },
  "dynamic_resolve_summary": {
    "resolver_funcs": 0,
    "resolve_sites": 0,
    "peb_module_walkers": 0,
    "ordinal_imports": 0,
    "min_resolve_calls": 2,
    "elapsed_s": 2.88,
 
… [101 more chars]
```

- **packer_scan** ok=`True` checklist=`True` — Deterministic packer checklist (packed-context for gate)

```json
{
  "label": "packed",
  "name": null,
  "score": 8
}
```

- **ghidra_query** ok=`True` checklist=`False` — Auto SQL seed for large-mode deep RE gate

```json
{
  "columns": [
    "name",
    "addr",
    "size"
  ],
  "rows": [],
  "row_count": 0,
  "total_row_count": 0,
  "truncated": false,
  "source": "ghidra_query",
  "session_id": "ghidra-pe-2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9",
  "audit_path": "/opt/samples/logs/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/ui/audit.jsonl"
}
```

- **load_skill** ok=`True` checklist=`False` — langgraph tool call

```json
{
  "skill": "verdict-calibration",
  "version": "1",
  "covers": [
    "calibration contract",
    "malicious verdict requirements",
    "neutral observations",
    "behavioral intent evidence"
  ],
  "does_not_cover": [
    "score thresholds",
    "family naming",
    "confidence intervals"
  ],
  "body": "# Verdict calibration\n\n**Source note.** The calibration contract is owned by this reposi
… [4056 more chars]
```

- **ghidra_query** ok=`True` checklist=`False` — langgraph tool call

```json
{
  "columns": [
    "addr",
    "name",
    "module"
  ],
  "rows": [
    {
      "addr": "1",
      "name": "CryptHashData",
      "module": "ADVAPI32"
    },
    {
      "addr": "2",
      "name": "LoadLibraryA",
      "module": "KERNEL32"
    },
    {
      "addr": "3",
      "name": "ExitProcess",
      "module": "KERNEL32"
    },
    {
      "addr": "4",
      "name": "GetProcAddress",
     
… [585 more chars]
```

- **capa_analyze** ok=`True` checklist=`False` — langgraph tool call

```json
{
  "rule_count": 2,
  "top_rules": [
    {
      "name": "packed with generic packer",
      "attack": [
        {
          "parts": [
            "Defense Evasion",
            "Obfuscated Files or Information",
            "Software Packing"
          ],
          "tactic": "Defense Evasion",
          "technique": "Obfuscated Files or Information",
          "subtechnique": "Software Packing"
… [1255 more chars]
```

- **ghidra_query** ok=`True` checklist=`False` — langgraph tool call

```json
{
  "columns": [
    "addr",
    "content",
    "length",
    "type",
    "encoding"
  ],
  "rows": [
    {
      "addr": "4362384",
      "content": "ADVAPI32.DLL",
      "length": "13",
      "type": "TerminatedCString",
      "encoding": "utf8"
    },
    {
      "addr": "4362397",
      "content": "KERNEL32.DLL",
      "length": "13",
      "type": "TerminatedCString",
      "encoding": "utf8"
… [1521 more chars]
```

- **ida_query** ok=`True` checklist=`False` — langgraph tool call

```json
{
  "columns": [
    "addr",
    "name",
    "module"
  ],
  "rows": [
    {
      "addr": "4362340",
      "name": "CryptHashData",
      "module": "ADVAPI32"
    },
    {
      "addr": "4362348",
      "name": "LoadLibraryA",
      "module": "KERNEL32"
    },
    {
      "addr": "4362352",
      "name": "ExitProcess",
      "module": "KERNEL32"
    },
    {
      "addr": "4362356",
      "name":
… [618 more chars]
```

- **ida_query** ok=`False` checklist=`False` — langgraph tool call
  - error: `idasql SQL error: no such column: func_addr`

```json
{
  "error": "idasql SQL error: no such column: func_addr"
}
```

- **ghidra_query** ok=`True` checklist=`False` — langgraph tool call

```json
{
  "columns": [
    "func_addr",
    "func_name",
    "size",
    "instruction_count",
    "block_count",
    "edge_count",
    "cyclomatic_complexity"
  ],
  "rows": [],
  "row_count": 0,
  "total_row_count": 0,
  "truncated": false,
  "source": "ghidra_query",
  "session_id": "ghidra-pe-2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9",
  "audit_path": "/opt/samples/logs/2a02b50
… [75 more chars]
```

- **ghidra_query** ok=`True` checklist=`False` — langgraph tool call

```json
{
  "columns": [
    "func_addr",
    "func_name"
  ],
  "rows": [],
  "row_count": 0,
  "total_row_count": 0,
  "truncated": false,
  "source": "ghidra_query",
  "session_id": "ghidra-pe-2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9",
  "audit_path": "/opt/samples/logs/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/ui/audit.jsonl"
}
```

- **ida_query** ok=`True` checklist=`False` — langgraph tool call

```json
{
  "columns": [
    "addr",
    "name",
    "prototype",
    "comment",
    "rpt_comment",
    "size",
    "end_addr",
    "flags",
    "return_type",
    "return_is_ptr",
    "return_is_int",
    "return_is_integral",
    "return_is_void",
    "arg_count",
    "calling_conv",
    "folder_path",
    "full_path"
  ],
  "rows": [
    {
      "addr": "4276468",
      "name": "nullsub_1",
      "prot
… [2516 more chars]
```

- **load_skill** ok=`True` checklist=`False` — langgraph tool call

```json
{
  "skill": "unpack-and-verify",
  "version": "1",
  "covers": [
    "packing detection",
    "unpacking stub",
    "OEP",
    "memory dump",
    "IAT rebuild",
    "re-analysis",
    "honesty rules"
  ],
  "does_not_cover": [
    "specific VMProtect or Themida internals",
    "kernel-mode unpacking",
    "anti-debug bypass"
  ],
  "body": "# Unpack, then verify\n\n**Source note.** `sources.jsonl
… [4958 more chars]
```

- **ida_query** ok=`False` checklist=`False` — langgraph tool call
  - error: `idasql SQL error: no such column: operands`

```json
{
  "error": "idasql SQL error: no such column: operands"
}
```

- **ghidra_decompile** ok=`False` checklist=`False` — langgraph tool call
  - error: `MCP ghidra_rpc closed: /usr/bin/python3: can't open file '/opt/scripts/ghidra_rpc_mcp.py': [Errno 2] No such file or directory
`

```json
{
  "error": "MCP ghidra_rpc closed: /usr/bin/python3: can't open file '/opt/scripts/ghidra_rpc_mcp.py': [Errno 2] No such file or directory\n"
}
```

- **ida_query** ok=`False` checklist=`False` — langgraph tool call
  - error: `only SELECT queries are allowed`

```json
{
  "error": "only SELECT queries are allowed"
}
```

- **r2_decompile** ok=`True` checklist=`False` — langgraph tool call

```json
{
  "r2_ok": true,
  "sample": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir",
  "disassembly": {
    "0x00428610": "\u250c 393: entry0 ();\n\u2502       \u254e   0x00428610      60             pushal\n\u2502       \u254e   0x00428611      be15404100     mov esi, 0x414015           ; '\\x15@A'\n\u
… [4436 more chars]
```

- **ida_query** ok=`True` checklist=`False` — langgraph tool call

```json
{
  "columns": [
    "addr",
    "mnemonic",
    "disasm",
    "size"
  ],
  "rows": [
    {
      "addr": "4359696",
      "mnemonic": "pusha",
      "disasm": "pusha",
      "size": "1"
    },
    {
      "addr": "4359697",
      "mnemonic": "mov",
      "disasm": "mov     esi, offset byte_414015",
      "size": "5"
    },
    {
      "addr": "4359702",
      "mnemonic": "lea",
      "disasm": "
… [3586 more chars]
```

- **ghidra_query** ok=`True` checklist=`False` — langgraph tool call

```json
{
  "columns": [
    "addr",
    "mnemonic",
    "disasm",
    "size"
  ],
  "rows": [],
  "row_count": 0,
  "total_row_count": 0,
  "truncated": false,
  "source": "ghidra_query",
  "session_id": "ghidra-pe-2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9",
  "audit_path": "/opt/samples/logs/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/ui/audit.jsonl"
}
```

- **r2_decompile** ok=`False` checklist=`False` — langgraph tool call (redundant, skipped)
  - error: `redundant tool call (identical to a previous call)`

```json
{}
```

- **floss_extract** ok=`True` checklist=`False` — langgraph tool call

```json
{
  "floss_ok": true,
  "string_count": 312,
  "strings_sampled": 300,
  "strings": [
    "2-%s.exe-gy*orn h",
    "http://wecan.hasthe.techno",
    "!This program cannot be run in DOS mode.",
    "Sj&,Ph$",
    "t[QQVP",
    "s!(h2$Q",
    "3QQj4j",
    "t\"}7h&'",
    "<]KJH1.",
    "t)mgfp",
    "v\tl?8G",
    "j@ke=v",
    "VSQRPh 0",
    "t'QQhh\tx+",
    "w@V5]1",
    "Wj:6&t",
    "Ph]mEu",
… [5161 more chars]
```

### Artifact paths (verify on disk)

- **tools_raw:** `/opt/samples/logs/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/ui/deep_dive/01-tools-raw.json` exists=`True` bytes=`79690` mtime=`2026-11-27T18:04:58.763807+00:00`
  - sha256: `a7011b2b41b703e68b5fb11cafdcde4159751af478f44c29eeef3b7cbe1c5a87`
- **sql_evidence:** `/opt/samples/logs/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/ui/deep_dive/00-sql-evidence.json` exists=`False` bytes=`0` mtime=`None`
- **prompt:** `/opt/samples/logs/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/ui/deep_dive/03-prompt.txt` exists=`False` bytes=`0` mtime=`None`
- **llm_raw:** `/opt/samples/logs/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/ui/deep_dive/04-llm-raw.json` exists=`False` bytes=`0` mtime=`None`
- **deep05:** `/opt/samples/logs/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/ui/deep_dive/05-deep-dive.json` exists=`True` bytes=`5212` mtime=`2026-11-27T18:06:32.898602+00:00`
  - sha256: `5d39d4f542b1e5b43f06c7b5edb7f5a9ba53f45719def9fbf18903d9e0944a89`

#### prompt_excerpt

```

```


#### llm_raw_excerpt

```
{}
```


#### deep05_excerpt

```
{
  "source": "deep_dive_agentic",
  "engine": "langgraph",
  "verdict": "Malicious",
  "confidence": 50,
  "summary": "The analyzed sample is a UPX-packed 32-bit Windows console PE executable with an appended overlay. It contains embedded network indicators (hardcoded domain, URL) and references to the Winsock2 networking library, indicating network communication capabilities consistent with malware. YARA scanning matched 21 rules, including multiple UPX packer signatures, PE structure rules, and network indicator rules.\nPersistence: Persistence capabilities were not observed in the analyzed sample; no evidence of registry run key modifications, scheduled task creation, Windows service installation, or other common Windows persistence mechanisms was identified during static analysis of t
… [4412 more chars]
```

- **agentic:** `/opt/samples/logs/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/ui/deep_dive/agentic_deep_dive.json` exists=`True` bytes=`419687` mtime=`2026-11-27T18:06:32.897656+00:00`
  - sha256: `e7b5febffdaffa5209bdd189b3d7eb49a0998effe4b978fe0007cd75688bf739`

---

## Stage: yara_gen

**ok:** `True`

### Checks

| Check | Result |
|-------|--------|
| rule_yar | `True` |
| non_empty | `True` |
| has_rule_block | `True` |
| rule_compiles | `True` |
| rule_check | `ok` |
| meta_yara_valid | `True` |

### Artifact paths (verify on disk)

- **rule_yar:** `/opt/samples/logs/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/ui/rule.yar` exists=`True` bytes=`1109` mtime=`2026-11-27T18:06:35.710465+00:00`
  - sha256: `3e385116d7723613369f526929f3e66e27f10617e43e04fc852ca1b20df25fe7`

#### excerpt

```
// yara_gen_v2.py — 2026-11-27T18:06:35.711937+00:00
import "pe"
rule CADRE_v2_upx_packed_downloader_dropper_generic_2a02b50282ab {
    meta:
        description = "RevAI v2 auto rule for UPX-packed downloader/dropper (generic)"
        sha256 = "2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9"
        family = "upx_packed_downloader_dropper_generic"
        revai = true
        revai_commit = "b287c50"
        revai_engine = "langgraph"
        severity = "high"
        confidence = "medium"
    strings:
        $s0 = "2-%s.exe-gy*orn h" ascii wide
        $s1 = "http://wecan.hasthe.techno" ascii wide
        $s2 = "VSQRPh 0" ascii wide
        $s3 = "\"PPhsVlV" ascii wide
        $s4 = "} QP(V1uhE" ascii wide
        $s5 = "d####`XdT" ascii wide
        $s6 = "w&RPh|,8" 
… [307 more chars]
```


---

## Stage: publish

**ok:** `False`

### Checks

| Check | Result |
|-------|--------|
| REPORT_MASTER_v2 | `True` |
| REPORT_MASTER_v3 | `True` |
| REPORT_v2 | `True` |
| REPORT_TECHNICAL_v2 | `True` |
| REPORT_TECHNICAL_v3 | `True` |
| v2_min_chars | `True` |
| v3_min_chars | `True` |
| v2_heads | `True` |
| v3_heads | `True` |
| v2_fresh_vs_deep | `True` |
| v3_fresh_vs_deep | `True` |
| not_llm_env_failure_v2 | `True` |
| not_llm_env_failure_v3 | `True` |
| v2_no_missing_sections | `True` |
| verdict_lock_ok | `True` |
| quality_pack_ok | `False` |
| master_source_llm | `True` |
| tech2_source_llm | `True` |
| tech3_source_ok | `True` |
| tech3_fresh_vs_deep | `True` |
| tech3_no_missing_sections | `True` |
| tech3_no_stubs | `True` |
| tech2_no_stubs | `True` |
| no_tech2_fallback | `True` |
| master_schema_ok | `True` |
| master_v3_schema_ok | `True` |
| tech2_schema_ok | `False` |
| tech3_schema_ok | `True` |
| quality_issues | `['claim_entailment:failed', 'entailment:unresolved-row:(source: deep_dive/05-deep-dive.json, query_or_table: deep_dive/05-deep-dive.json, row_or_rule: $.deep_source)', 'entailment:unresolved-row:(source: intake-validation, query_or_table: intake-validation.json, row_or_rule: $.path)', 'entailment:unresolved-row:(source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.arch)', 'entailment:unresolved-row:| File path | /opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.', 'entailment:unresolved-row:| Architecture | X86 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.', 'entailment:unresolved-row:| Deep-dive source | deep_dive_agentic | (source: deep_dive/05-deep-dive.json, query_or_table: deep_dive/05-deep-dive.js', 'entailment:unresolved-row:(source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.top_apis.GetProcAddress)', 'entailment:unresolved-row:(source: procmon, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.procmon_summary.persistence[0].count)', 'entailment:unresolved-row:(source: procmon, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.procmon_summary.persistence[1].count)', 'entailment:unresolved-row:(source: procmon, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.procmon_summary.persistence[2].count)', 'entailment:unresolved-row:(source: procmon, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.procmon_summary.persistence[3].count)', 'entailment:unresolved-row:(source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.dynamic_stage.post_analysis.memory_harves', 'entailment:unresolved-row:(source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.top_apis.GetProcAddress)', 'entailment:unresolved-row:(source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.top_apis.VirtualProtect)', 'entailment:unresolved-row:(source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.top_apis.ReadFile)', 'entailment:circular:(source: llm_judge, query_or_table: verdict.json, row_or_rule: $.verdict)', 'entailment:circular:(source: llm_judge, query_or_table: verdict.json, row_or_rule: $.score)', 'entailment:circular:(source: llm_judge, query_or_table: verdict.json, row_or_rule: $.family_guess)', 'entailment:unresolved-row:(source: intake_validation, query_or_table: intake-validation.json, row_or_rule: $.sample_sha256)', 'entailment:unresolved-row:| SHA-256 | 2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9 | (source: intake_validation, query_or_tabl']` |
| engine_citation_ok | `True` |

### Artifact paths (verify on disk)

- **REPORT_MASTER_v2:** `/opt/samples/logs/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/ui/REPORT-MASTER-v2.md` exists=`True` bytes=`125224` mtime=`2026-11-27T19:08:02.057882+00:00`
  - sha256: `b58a66066dc7922fc9da78220951fb00ec5d2efcaf3ab352e0a3619935fe8ec7`
- **REPORT_MASTER_v3:** `/opt/samples/logs/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/ui/REPORT-MASTER-v3.md` exists=`True` bytes=`71784` mtime=`2026-11-27T20:56:16.578804+00:00`
  - sha256: `c928edbe6ea7cf02d223db2b52731e7fca08e3875a536d7a2db8764426eb5703`
- **REPORT_v2:** `/opt/samples/logs/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/ui/REPORT-v2.md` exists=`True` bytes=`125224` mtime=`2026-11-27T19:08:02.056943+00:00`
  - sha256: `b58a66066dc7922fc9da78220951fb00ec5d2efcaf3ab352e0a3619935fe8ec7`
- **REPORT_TECHNICAL_v2:** `/opt/samples/logs/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/ui/REPORT-TECHNICAL-v2.md` exists=`True` bytes=`230194` mtime=`2026-11-27T20:33:14.125051+00:00`
  - sha256: `4b5456c76c2107743ad230ce018aeff3eb1365b611941c71b2ae272dda4e8d94`
- **REPORT_TECHNICAL_v3:** `/opt/samples/logs/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/ui/REPORT-TECHNICAL-v3.md` exists=`True` bytes=`199757` mtime=`2026-11-27T21:48:41.207938+00:00`
  - sha256: `5dde437dce91ad05a1c9631cf5f198c888623b982ba236ae28d94464c6b70d4a`
- **report_v2_json:** `/opt/samples/logs/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/ui/report-v2.json` exists=`True` bytes=`140523` mtime=`2026-11-27T20:33:14.439381+00:00`
  - sha256: `802024088a87674a2fdcf254b473052e69babdc6bec282227dad813054824783`

#### v2_excerpt

```
<!-- execution: sha256=2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9; run_id=e5c19bf5cf684025a3ab3771ad693360; mode=ui; evidence_manifest_sha256=7ea01dcc550c774d4c0600dc4798372e1d7c23b1778db18461e953b02e1cf171 -->

> **RevAI provenance** — commit `b287c50` · engine `langgraph` · agent-loop flags: budget=True redundant=True hallucination=True taxonomy=True · run_id `e5c19bf5cf684025a3ab3771ad693360` · generated 2026-11-27 19:08:02 UTC

# Executive Summary
| Verdict | malicious |

- The analyzed sample is virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir with SHA256 2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9. (source: upx, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.upx.sample)

- The sample SHA256 is 2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9. (source: winre, query_or_table: dynamic-analysis-status.json, row_o
… [124157 more chars]
```


#### v3_excerpt

```
> **RevAI provenance** — commit `b287c50` · engine `langgraph` · agent-loop flags: budget=True redundant=True hallucination=True taxonomy=True · run_id `e5c19bf5cf684025a3ab3771ad693360` · generated 2026-11-27 20:56:16 UTC

<!-- execution: sha256=2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9; run_id=e5c19bf5cf684025a3ab3771ad693360; mode=ui; evidence_manifest_sha256=7ea01dcc550c774d4c0600dc4798372e1d7c23b1778db18461e953b02e1cf171 -->
# RE Report — 2a02b50282ab
_Generated 2026-11-27T20:56:16.006096+00:00_  
_Pipeline: section-based Map-Reduce, 14 pass-1 LLM section calls + 14 pass-2 LLM section calls with cross-section context + 3 local sections_

<!-- section: Executive Summary | pass=2 | evidence=671c | cross_refs=True | llm_ok=True | runtime=130.26s -->

## Executive Summary

- The pipeline-selected report verdict is malicious. (source: verdict.json, query_or_table: 
… [70822 more chars]
```


---

## Stage: hollow_success

**ok:** `True`

### Checks

| Check | Result |
|-------|--------|
| no_hollow_artifacts | `True` |

---

## Stage: execution_identity

**ok:** `True`

### Checks

| Check | Result |
|-------|--------|
| report-v2.json | `True` |
| report-technical-v2.json | `True` |
| section-results-v3.json | `True` |
| report-technical-v3.json | `True` |
| winre-run.json | `True` |

---

## Stage: winre_dynamic

**ok:** `False`

### Checks

| Check | Result |
|-------|--------|
| winre-run.json | `False` |

---

## Manual verification checklist (public showcase)

1. Open every **Artifact path** and confirm bytes/mtime/sha256 match this report.
2. For each tool: confirm raw excerpt matches on-disk JSON (`01-tools-raw.json`).
3. For each LLM stage: `key_evidence` strings appear in tool/SQL JSON (citation grounding).
4. Confirm REPORT-MASTER-v2 **and** REPORT-MASTER-v3 are fresh vs deep_dive mtime.
5. If capa salvaged: malcat `capa_summary` exists and LLM cited it.
6. Showcase pack under `/opt/samples/logs/_showcase_audits/<sha>/` is complete.
