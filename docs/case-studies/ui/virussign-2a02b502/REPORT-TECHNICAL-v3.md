> **RevAI provenance** — commit `b287c50` · engine `langgraph` · agent-loop flags: budget=True redundant=True hallucination=True taxonomy=True · run_id `e5c19bf5cf684025a3ab3771ad693360` · generated 2026-11-27 21:48:40 UTC

<!-- execution: sha256=2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9; run_id=e5c19bf5cf684025a3ab3771ad693360; mode=ui; evidence_manifest_sha256=7ea01dcc550c774d4c0600dc4798372e1d7c23b1778db18461e953b02e1cf171 -->
# Technical Malware Analysis Report
| Verdict | malicious |

## 1. Executive Summary

- The authoritative run-scoped dynamic-analysis status is: RevAI Speakeasy emulation stage produced no oracle result; RevAI Frida probe: static-only, not sample execution; WinRE detonation: sample launch confirmed; WinRE Frida runtime: runtime events captured (239); packet capture: 2 capture file(s) present; Frida hook coverage partial: 16/18 requested hooks installed; 2 unavailable; process coverage complete=True. (source: revai, query_or_table: dynamic-analysis-status.json, row_or_rule: $.sentence)

- The sample SHA-256 is 2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9. (source: malcat, query_or_table: malcat-triage.json, row_or_rule: $.malcat.file_summary.sha256)

- The file name is virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir. (source: malcat, query_or_table: malcat-triage.json, row_or_rule: $.malcat.file_summary.file_name)

- The sample path contains 'virussign.com', indicating sourcing from the virussign.com corpus. (source: intake_validation, query_or_table: intake-validation.json, row_or_rule: $.sample_path)

- The file type is PE. (source: malcat, query_or_table: malcat-triage.json, row_or_rule: $.malcat.file_summary.type)

- The architecture is X86. (source: malcat, query_or_table: malcat-triage.json, row_or_rule: $.malcat.file_summary.architecture)

- The file size is 85172 bytes. (source: malcat, query_or_table: malcat-triage.json, row_or_rule: $.malcat.file_summary.file_size)

- The entropy is 7.69. (source: malcat, query_or_table: malcat-triage.json, row_or_rule: $.malcat.file_summary.entropy)

- The entry point address is 83984 (0x14810). (source: malcat, query_or_table: malcat-triage.json, row_or_rule: $.malcat.file_summary.entrypoint_ea)

- CAPA identifies 'packed with UPX' among the top rules, confirming UPX packing. (source: capa, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.capa.top_rules[0])

- YARA rule 'IsPE32' matched, confirming a valid 32-bit Windows Portable Executable. (source: yara, query_or_table: rule.yara.json, row_or_rule: $.matches[0].rule)

- YARA rule 'IsPacked' matched, indicating the sample is packed. (source: yara, query_or_table: rule.yara.json, row_or_rule: $.matches[1].rule)

- YARA rule 'HasOverlay' matched, confirming an appended data overlay. (source: yara, query_or_table: rule.yara.json, row_or_rule: $.matches[2].rule)

- YARA rule 'UPX' matched, corroborating UPX compression. (source: yara, query_or_table: rule.yara.json, row_or_rule: $.matches[3].rule)

- FLOSS extracted the hardcoded URL 'http://wecan.hasthe.techno' from the sample. (source: floss, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.floss.strings)

- The sample imports WS2_32.bind, indicating Winsock2 networking capability. (source: pe_imports, query_or_table: quick_scan/pe-imports.json, row_or_rule: $.imports[0])

- YARA rule 'Str_Win32_Winsock2_Library' matched, confirming Winsock2 library references. (source: yara, query_or_table: rule.yara.json, row_or_rule: $.matches[6].rule)

- PE import signals include VirtualProtect (T1055), indicating memory protection manipulation capability. (source: pe_imports, query_or_table: quick_scan/pe-imports.json, row_or_rule: $.signals[0])

- PE import signals include LoadLibraryA/GetProcAddress (T1129), indicating dynamic import resolution. (source: pe_imports, query_or_table: quick_scan/pe-imports.json, row_or_rule: $.signals[1])

- Malcat heuristic flags 'PossibleDownloaderApiDynamicImport', suggesting downloader behavior based on dynamic imports and network API patterns. (source: malcat, query_or_table: malcat-triage.json, row_or_rule: $.malcat.anomalies[0])

- WinRE detonation confirmed sample launch with state 'confirmed'. (source: revai, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.winre.launch_state)

- The sample executed as PID 3592. (source: revai, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.winre.sample_pid)

- WinRE Frida runtime captured 239 events during the observed execution window. (source: revai, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.events)

- Frida achieved partial hook coverage with 16 of 18 requested hooks installed. (source: revai, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.installed_count)

- Two requested hooks were unavailable: WinHttpOpen and InternetOpenW. (source: revai, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.unavailable_count)

- The fired APIs during runtime were CreateFileW, GetProcAddress, ReadFile, and VirtualProtect. (source: revai, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.apis_fired)

- Twelve installed hooks did not fire, including connect, recv, send, CreateProcessW, CreateRemoteThread, DeleteFileW, LoadLibraryW, RegOpenKeyExW, RegSetValueExW, VirtualAlloc, WriteFile, and WriteProcessMemory. (source: revai, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.not_fired)

- Packet capture artifacts are present. (source: revai, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.packet_capture.present)

- Two packet capture files were collected. (source: revai, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.packet_capture.files)

- The verdict is 'malicious'. (source: verdict, query_or_table: verdict.json, row_or_rule: $.verdict)

- The verdict score is 65. (source: verdict, query_or_table: verdict.json, row_or_rule: $.score)

- The family guess is 'UPX-packed downloader/dropper (generic)'. (source: verdict, query_or_table: verdict.json, row_or_rule: $.family_guess)

- The agreement field is 'llm_v1_disagree'. (source: verdict, query_or_table: verdict.json, row_or_rule: $.agreement)

- **[Assessment]** The static indicators—UPX packing (T1027.002), high entropy (7.69), hardcoded URL [redacted: not in evidence] Winsock2 imports (WS2_32.bind), VirtualProtect (T1055), LoadLibraryA/GetProcAddress (T1129), and the Malcat PossibleDownloaderApiDynamicImport anomaly—are structural or capability indicators. Per the verdict calibration contract, packing, obfuscation, and imported APIs are neutral; they establish capability but not confirmed malicious intent or execution. The YARA network indicator rules and hardcoded URL support a downloader/dropper hypothesis, but hypothesis is not observed behavior.

- **[Assessment]** Dynamic analysis confirmed execution under WinRE (PID 3592) and captured 239 Frida events, but the observed API firings are limited to CreateFileW, GetProcAddress, ReadFile, and VirtualProtect. No network communication hooks fired (connect, recv, send all not_fired), and no persistence, injection, or process-creation hooks fired. The two unavailable hooks (WinHttpOpen, InternetOpenW) create a coverage gap for HTTP-based C2, but the absence of lower-level network hooks suggests no network traffic was observed in the 10.9-second window. The packet capture files are present but their contents were not analyzed in the provided artifacts. Consequently, definitive behavioral-intent evidence—confirmed C2 beaconing, payload execution, persistence, or injection—is absent from the recorded runtime.

- **[Assessment]** The pipeline locks the report verdict to 'malicious' (score 65). However, the raw triage assessment classified the sample as 'Suspicious pending dynamic analysis' with llm_v1_disagree, and the deep-dive confidence is low. The behavioral evidence base does not satisfy the verdict calibration contract, which requires at least one confirmed malicious behavior (network C2, persistence, injection, credential access, destruction, or collection). The locked verdict is preserved per pipeline control, but the evidence supports at most a suspicious classification with high uncertainty due to packing and partial dynamic coverage.

- **[Recommendation]** Unpack the UPX layer and analyze the appended overlay to reveal the embedded payload or configuration. Analyze the two packet capture files for evidence of network communication. Extend the dynamic analysis window and ensure comprehensive hook coverage (including alternative HTTP API hooks) to observe potential delayed C2 beaconing, payload staging, or file system impact.

## 2. Sample Metadata

- The file SHA256 is 2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9. (source: malcat, query_or_table: malcat-triage.json, row_or_rule: $.malcat.file_summary.sha256)

- The file size is 85172 bytes. (source: malcat, query_or_table: malcat-triage.json, row_or_rule: $.malcat.file_summary.file_size)

- The file type is PE. (source: malcat, query_or_table: malcat-triage.json, row_or_rule: $.malcat.file_summary.type)

- The architecture is X86. (source: malcat, query_or_table: malcat-triage.json, row_or_rule: $.malcat.file_summary.architecture)

- The entry point is 83984 (0x83984). (source: malcat, query_or_table: malcat-triage.json, row_or_rule: $.malcat.file_summary.entrypoint_ea)

- The entropy is 7.69. (source: malcat, query_or_table: malcat-triage.json, row_or_rule: $.malcat.file_summary.entropy)

- The file name is virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir. (source: malcat, query_or_table: malcat-triage.json, row_or_rule: $.malcat.file_summary.file_name)

- The import count is 7. (source: pe-imports, query_or_table: quick_scan/pe-imports.json, row_or_rule: $.import_count)

| EA | Name | Type | Refs | Evidence |
| --- | --- | --- | --- | --- |
| 86628 | advapi32.CryptHashData | IMPORT | 1 | (source: malcat, query_or_table: malcat-triage.json, row_or_rule: $.malcat.imports[0]) |
| 86636 | kernel32.LoadLibraryA | IMPORT | 1 | (source: malcat, query_or_table: malcat-triage.json, row_or_rule: $.malcat.imports[1]) |
| 86640 | kernel32.ExitProcess | IMPORT | 0 | (source: malcat, query_or_table: malcat-triage.json, row_or_rule: $.malcat.imports[2]) |
| 86644 | kernel32.GetProcAddress | IMPORT | 0 | (source: malcat, query_or_table: malcat-triage.json, row_or_rule: $.malcat.imports[3]) |
| 86648 | kernel32.VirtualProtect | IMPORT | 0 | (source: malcat, query_or_table: malcat-triage.json, row_or_rule: $.malcat.imports[4]) |
| 86656 | msvcrt._iob | IMPORT | 1 | (source: malcat, query_or_table: malcat-triage.json, row_or_rule: $.malcat.imports[5]) |
| 86664 | ws2_32.bind | IMPORT | 1 | (source: malcat, query_or_table: malcat-triage.json, row_or_rule: $.malcat.imports[6]) |

**[Note]** The tables above are presented separately for clarity; the row sets are disjoint.

| label | api_match | ATT&CK | Evidence |
| --- | --- | --- | --- |
| load_library | LoadLibrary | T1129 | (source: pe-imports, query_or_table: quick_scan/pe-imports.json, row_or_rule: $.signals[0]) |
| get_proc_address | GetProcAddress | T1129 | (source: pe-imports, query_or_table: quick_scan/pe-imports.json, row_or_rule: $.signals[1]) |
| change_memory_protection | VirtualProtect | T1055 | (source: pe-imports, query_or_table: quick_scan/pe-imports.json, row_or_rule: $.signals[2]) |

- WinRE detonation ran for this sample. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.winre.detonation_ran)

- The WinRE sample PID was 3592. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.winre.sample_pid)

- The WinRE launch state is confirmed. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.winre.launch_state)

- RevAI Speakeasy emulation produced no oracle result. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.emulation.state)

- RevAI Frida probe was static-only and did not execute the sample. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_static_probe.state)

- WinRE Frida runtime captured 239 events. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.events)

- Frida hook coverage installed 16 of 18 requested hooks. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.installed_count)

- 18 Frida hooks were requested. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.requested_count)

- 2 Frida hooks were unavailable. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.unavailable_count)

- The unavailable hooks were WinHttpOpen and InternetOpenW. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.unavailable)

- 12 requested Frida hooks did not fire during the recorded window. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.not_fired_count)

- The fired APIs were CreateFileW, GetProcAddress, ReadFile, and VirtualProtect. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.apis_fired)

- Process coverage was complete. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.process_coverage_complete)

- Packet capture is present. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.packet_capture.present)

- There are 2 packet capture files. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.packet_capture.files)

- **[Assessment]** The entropy of 7.69 and low import count of 7 are consistent with packing or obfuscation. However, packing and obfuscation are neutral with respect to malicious intent and do not establish behavioral intent.

- **[Assessment]** Compile timestamp, link timestamp, and digital signature status were not observed in the provided artifacts.

- **[Assessment]** Narrative context references UPX packing, but no attested tool artifact in this section directly confirms a packer signature, unpacked import table, or original entry point.

- **[Note]** Dynamic analysis was conducted via two paths: WinRE detonation (sample execution confirmed, runtime events captured) and RevAI static probes (no sample execution). The WinRE path is the source of all runtime behavioral evidence in this run.

## 3. File Layout & Structural Analysis

- The sample file type is PE. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.type)

- The target architecture is X86. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.architecture)

- The file size is 85172 bytes. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.file_size)

- The whole-file Shannon entropy is 7.69 bits. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.entropy)

- The PE entry point effective address is 83984. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.entrypoint_ea)

| Name | Effective Address | Physical Size | Virtual Size | Rights | Entropy | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| header | 0 | 512 | 0 | - | 60 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.layout[0]) |
| UPX1 | 512 | 83968 | 86016 | RWX | 200 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.layout[1]) |
| UPX2 | 86528 | 512 | 4096 | RW | 0 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.layout[2]) |
| overlay | 90624 | 180 | 0 | - | 0 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.layout[3]) |
| UPX0 | 90804 | 0 | 77824 | RWX | 0 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.layout[4]) |

**[Note]** The tables above are presented separately for clarity; the row sets are disjoint.

| Name | Effective Address | Evidence |
| --- | --- | --- |
| MZ | 0 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.structures[0]) |
| PE | 128 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.structures[1]) |
| OptionalHeader | 152 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.structures[2]) |
| Sections | 376 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.structures[3]) |
| UPX.PackHeader | 501 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.structures[4]) |
| ExportDirectory | 66048 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.structures[5]) |
| ImportTable | 86528 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.structures[6]) |
| advapi32.FT | 86628 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.structures[7]) |
| kernel32.FT | 86636 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.structures[8]) |
| msvcrt.FT | 86656 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.structures[9]) |
| ws2_32.FT | 86664 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.structures[10]) |
| ImportNames | 86672 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.structures[11]) |

- The import table contains 7 entries. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.import_count)

| Library | API | Effective Address | References | Evidence |
| --- | --- | --- | --- | --- |
| advapi32 | CryptHashData | 86628 | 1 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.imports[0]) |
| kernel32 | LoadLibraryA | 86636 | 1 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.imports[1]) |
| kernel32 | ExitProcess | 86640 | 0 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.imports[2]) |
| kernel32 | GetProcAddress | 86644 | 0 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.imports[3]) |
| kernel32 | VirtualProtect | 86648 | 0 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.imports[4]) |
| msvcrt | _iob | 86656 | 1 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.imports[5]) |
| ws2_32 | bind | 86664 | 1 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.imports[6]) |

- YARA matched 21 rules against the sample. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.yara.rule_count)

| Rule | First String Offset | String ID | Evidence |
| --- | --- | --- | --- |
| domain | 0 | $domain_regex | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.yara.matches[0]) |
| contains_base64 | 75226 | $a | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.yara.matches[1]) |
| url | 75362 | $url_regex | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.yara.matches[2]) |
| UPX | 376 | $a | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.yara.matches[3]) |
| UPXv20MarkusLaszloReiser | 84294 | $a0 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.yara.matches[4]) |
| UPXV200V290MarkusOberhumerLaszloMolnarJohnReiser | 84341 | $a0 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.yara.matches[5]) |
| UPX20030XMarkusOberhumerLaszloMolnarJohnReiser | 84194 | $a0 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.yara.matches[6]) |
| UPX290LZMAMarkusOberhumerLaszloMolnarJohnReiser | 83984 | $a1 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.yara.matches[7]) |
| IsPE32 |  |  | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.yara.matches[8]) |
| IsConsole |  |  | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.yara.matches[9]) |
| IsPacked |  |  | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.yara.matches[10]) |
| HasOverlay |  |  | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.yara.matches[11]) |
| PackerUPX_CompresorGratuito_wwwupxsourceforgenet | 83984 | $a | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.yara.matches[12]) |
| UPX_wwwupxsourceforgenet_additional | 83984 | $a | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.yara.matches[13]) |
| yodas_Protector_v1033_dllocx_Ashkbiz_Danehkar_h | 1374 | $a | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.yara.matches[14]) |
| UPX_290_LZMA | 83984 | $a | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.yara.matches[15]) |
| UPX_290_LZMA_Markus_Oberhumer_Laszlo_Molnar_John_Reiser | 83984 | $b | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.yara.matches[16]) |
| UPX_290_LZMA_additional | 83984 | $a | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.yara.matches[17]) |
| UPX_wwwupxsourceforgenet | 83984 | $a | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.yara.matches[18]) |
| suspicious_packer_section |  |  | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.yara.matches[19]) |
| Str_Win32_Winsock2_Library | 84661 | $ws2_lib | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.yara.matches[20]) |

**[Note]** The tables above are presented separately for clarity; the row sets are disjoint.

| Anomaly Name | Category | Level | Hits | Description | Evidence |
| --- | --- | --- | --- | --- | --- |
| BigBufferNoXrefMediumToHighEntropy | entropy | 3 | 2 | a medium-to-high-entropy 10KB+ buffer, which is not part of a known structure and has no cross-reference inside: most likely a big crypto data block. File must have at least one function for this anomaly to run | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[0]) |
| CrossSectionJump | code | 4 | 1 | Control flow jumps across section, could be a packed file, a patched file or a file infector | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[1]) |
| EmptyExportTable | exports | 4 | 1 | Export Table is empty (no valid export but ExportDirectory found) | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[2]) |
| ExecutableSectionNoCode | sections | 4 | 2 | executable section has the flag code not set | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[3]) |
| ExportTimeDateStampInTheFuture | time | 4 | 1 | Export TimeDateStamp is in the future | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[4]) |
| ExportTimeDifferentThanTimeDateStamp | time | 2 | 1 | Difference between PE TimeDateStamp and export TimeDateStamp is bigger than 10 minutes (and both are sets) | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[5]) |
| HugeGapBetweenFunctions | code | 2 | 3 | There is a huge gap between two functions with medium-to-high entropy, often means that data is stored there | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[6]) |
| InvalidBaseOfCode | sections | 4 | 1 | at least one code section starts before BaseOfCode, or BaseOfCode is not the start of a code section | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[7]) |
| InvalidBaseOfData | sections | 4 | 1 | at least one data section starts before BaseOfData, or BaseOfData is not the start of a data section | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[8]) |
| InvalidSizeOfCode | sections | 3 | 1 | SizeofCode is not the sum of all code sections (raw or virtual) | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[9]) |
| InvalidSizeOfInitializedData | sections | 2 | 1 | SizeOfInitializedData is not the sum of all ininitalized data sections (raw or virtual) | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[10]) |
| NoChecksum | integrity | 1 | 1 | PE Header checksum is not set | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[11]) |
| Packed | packers | 2 | 6 | File is packed using a legit or less-legit obfuscator | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[12]) |
| PossibleDownloaderApiDynamicImport | imports | 4 | 1 | A downloader-related api (recv, InternetConnect, etc.) is present as string in the binary, but is not imported | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[13]) |
| PurelyVirtualExecutableSection | sections | 3 | 1 | a section is virtual-only and executable (packer?) | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[14]) |
| SectionNameUnknown | sections | 3 | 1 | section name is not one of the typical PE section name | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[15]) |
| SectionWX | sections | 3 | 2 | section is executable and writeable | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[16]) |
| UnreferencedImports | imports | 3 | 7 | More than half of the imports are not referenced, it could mean that the APIs are just decoys, or that the file is packed | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[17]) |
| XorInLoop | code | 3 | 1 | XOR instruction in a loop | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[18]) |

- Malcat anomaly locations: NoChecksum at effective address 216 and XorInLoop at effective address 84067. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomaly_locations.NoChecksum[0].ea)

- Malcat anomaly locations: NoChecksum at effective address 216 and XorInLoop at effective address 84067. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomaly_locations.XorInLoop[0].ea)

- Capa identified the sample as packed with a generic packer, mapping to MITRE ATT&CK technique T1027.002 (Obfuscated Files or Information: Software Packing). (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.capa.top_rules[0])

- Capa identified the sample as packed with UPX, also mapping to T1027.002. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.capa.top_rules[1])

- Decompilation of the entry point at effective address 83984 returned an error: 'Error while decompiling : not a valid ea'. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.decompilation_rows[0])

```asm
0x00428610      60             pushal
0x00428611      be15404100     mov esi, 0x414015
0x00428616      8dbeebcffeff   lea edi, [esi - 0x13015]
0x0042861c      57             push edi
0x0042861d      83cdff         or ebp, 0xffffffff
0x00428620      eb10           jmp 0x428632
```

- Radare2 shows an entry point at 0x428610 (4359696), while Malcat records the PE header entry point at 83984. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.r2_decomp.functions_attempted[0])

- The UPX probe detected UPX 5.1.0 signature markers in the probe stdout. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.upx.upx_probe_stdout)

- The UPX probe upx_ok flag is false and is_packed is false. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.upx.upx_ok)

- The packer heuristic labeled the sample as packed with a score of 8. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.packer.label)

- The packer heuristic recorded an entry point of 4359696 (0x428610) in section UPX1. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.packer.entry_point)

- The packer heuristic recorded ep_section as UPX1. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.packer.ep_section)

- The packer heuristic recorded import_count as 4. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.packer.import_count)

- XOR search found a candidate at position 0 with XOR key 00, covering the MZ header area. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.xor.xorsearch_candidates[0])

| Characteristic | Present | Note | Evidence |
| --- | --- | --- | --- |
| Address Space Layout Randomization | false | no DYNAMIC_BASE flag | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.revai_tools_sec.findings[0]) |
| 64-bit high-entropy ASLR | false | 64-bit high-entropy ASLR flag not set | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.revai_tools_sec.findings[1]) |
| Data Execution Prevention | false | Data Execution Prevention flag not set | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.revai_tools_sec.findings[2]) |
| Control Flow Guard | false | no GUARD_CF flag | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.revai_tools_sec.findings[3]) |
| Structured Exception Handling | true | no NO_SEH flag | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.revai_tools_sec.findings[4]) |
| Signed-image enforcement | false | Signed-image enforcement flag not set | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.revai_tools_sec.findings[5]) |
| Stack cookie (/GS) | false | no __security_cookie reference found | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.revai_tools_sec.findings[6]) |

- **[Assessment]** The section names UPX0, UPX1, and UPX2, combined with the UPX.PackHeader structure at effective address 501, the Packed anomaly (6 hits), and the high entropy (7.711 bits raw) of the UPX1 section, indicate the sample is compressed with UPX. The UPX0 section is a purely virtual executable region with no raw data, which is the standard UPX destination for the unpacked image. The RWX permissions on UPX1 and UPX0 are consistent with a UPX stub that decompresses code into an executable memory region at runtime.

- **[Assessment]** The overlay of 180 bytes at effective address 90624 follows the UPX-packed sections and may contain an embedded payload, configuration, or dropper component. The HasOverlay YARA rule match and the overlay section in the layout table both confirm appended data beyond the PE sections.

- **[Assessment]** The empty export table at 66048 and the future export timestamp are common anti-static-analysis techniques. The InvalidBaseOfCode, InvalidBaseOfData, and InvalidSizeOfCode anomalies indicate the PE headers do not accurately describe the on-disk layout, which is typical for packed binaries where the original headers are altered or reconstructed at runtime.

- **[Assessment]** The import table includes LoadLibraryA and GetProcAddress, which are commonly used for dynamic API resolution in packed samples. The UnreferencedImports anomaly (7 hits) indicates that more than half of the imports have no cross-references, consistent with the sample being in a packed state where imports are resolved dynamically rather than linked statically.

- **[Assessment]** The radare2 disassembly shows an entry point at 0x428610 (4359696), while Malcat records the PE header entry point at 83984. This discrepancy suggests that 0x428610 may be the UPX stub's runtime entry point after unpacking, whereas 83984 is the entry point within the packed image. The decompilation failure at 83984 further supports that this address resides in compressed or obfuscated data rather than original code.

- **[Assessment]** The absence of ASLR and DEP flags, combined with RWX section permissions, indicates the binary is built without modern exploit mitigations. This is typical for packers that need to write and execute code in the same memory region during the unpacking stub phase.

- **[Recommendation]** Unpack the UPX layer using a UPX-aware unpacker or dynamic memory dumping to recover the original PE structure and reveal the actual payload. Analyze the 180-byte overlay separately to determine whether it contains a secondary payload, configuration, or dropper component.

## 4. Static Code Analysis

- The sample is a 32-bit Windows PE executable with file size 85172 bytes, whole-file Shannon entropy 7.69 bits, and PE entry point at effective address 0x83984. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary)

- The PE layout contains an appended overlay of 180 bytes at effective address 0x16200 (90624). (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.layout[3])

| Name | Effective Address | Physical Size | Virtual Size | Rights | Entropy | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| header | 0x0 | 512 | 0 |  | 60 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.layout[0]) |
| UPX1 | 0x200 | 83968 | 86016 | RWX | 200 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.layout[1]) |
| UPX2 | 0x15200 | 512 | 4096 | RW | 0 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.layout[2]) |
| overlay | 0x16200 | 180 | 0 |  | 0 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.layout[3]) |
| UPX0 | 0x162b4 | 0 | 77824 | RWX | 0 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.layout[4]) |

- The packer engine classifies the sample as packed with score 8, identifies UPX0 (virtual-only, RWX, 77824 bytes) and UPX1 (RWX, 86016 bytes virtual) sections, and records UPX1 entropy 7.711. (source: packer, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.packer)

- The packer engine records the entry point at 4359696 (0x428610). (source: packer, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.packer.entry_point)

- The PE header entry point is recorded as 83984 (0x14878). (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.entrypoint_ea)

- The import table contains seven entries: advapi32.CryptHashData, kernel32.LoadLibraryA, kernel32.ExitProcess, kernel32.GetProcAddress, kernel32.VirtualProtect, msvcrt._iob, and ws2_32.bind. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.imports)

| EA | Name | Type | Refs | Evidence |
| --- | --- | --- | --- | --- |
| 86628 | advapi32.CryptHashData | IMPORT | 1 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.imports[0]) |
| 86636 | kernel32.LoadLibraryA | IMPORT | 1 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.imports[1]) |
| 86640 | kernel32.ExitProcess | IMPORT | 0 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.imports[2]) |
| 86644 | kernel32.GetProcAddress | IMPORT | 0 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.imports[3]) |
| 86648 | kernel32.VirtualProtect | IMPORT | 0 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.imports[4]) |
| 86656 | msvcrt._iob | IMPORT | 1 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.imports[5]) |
| 86664 | ws2_32.bind | IMPORT | 1 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.imports[6]) |

**[Note]** The tables above are presented separately for clarity; the row sets are disjoint.

| Label | API Match | ATT&CK | Evidence |
| --- | --- | --- | --- |
| load_library | LoadLibrary | T1129 | (source: pe_imports, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.pe_imports.signals[0]) |
| get_proc_address | GetProcAddress | T1129 | (source: pe_imports, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.pe_imports.signals[1]) |
| change_memory_protection | VirtualProtect | T1055 | (source: pe_imports, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.pe_imports.signals[2]) |

- Static string extraction yields the URL http://wecan.hasthe.techno at offset 75362. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[4])

- Static string extraction yields the string wa rifaien yanje v1.0 at offset 75252. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[37])

- Static string extraction yields WS2_32.DLL at offset 86709. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[2])

- Static string extraction yields GetProcAddress at offset 86752. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[29])

- Static string extraction yields LoadLibraryA at offset 86768. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[39])

- Static string extraction yields CryptHashData at offset 86722. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[43])

- Static string extraction yields VirtualProtect at offset 86782. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[45])

- Static string extraction yields ADVAPI32.DLL at offset 86672. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[1])

- Static string extraction yields msvcrt.dll at offset 86698. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[3])

- Static string extraction yields KERNEL32.DLL at offset 86685. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[0])

- The YARA rule url matched at offset 75362 with length 26, corroborating the hardcoded URL string. (source: yara, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.yara.matches[2])

- The YARA rule domain matched at offset 0 with length 2. (source: yara, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.yara.matches[0])

- The YARA rule contains_base64 matched at offset 75226 with length 12. (source: yara, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.yara.matches[1])

- The YARA rule Str_Win32_Winsock2_Library matched at offset 84661 with length 10. (source: yara, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.yara.matches[20])

- The YARA rule HasOverlay matched, confirming appended data after the PE sections. (source: yara, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.yara.matches[11])

- The YARA rule IsPacked matched. (source: yara, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.yara.matches[10])

| Rule | Category | Type | Reliability | Description | Evidence |
| --- | --- | --- | --- | --- | --- |
| UPX | packer | INFO | 40 | Detect UPX based on section artifacts and EP | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.yara_hits[0]) |
| upx_080_or_higher_01 | packer | INFO | 50 |  | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.yara_hits[1]) |
| upx_089_3xx | packer | INFO | 50 |  | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.yara_hits[2]) |
| upx_0896_102_105_122_03 | packer | INFO | 50 |  | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.yara_hits[3]) |
| upx_12x | packer | INFO | 50 |  | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.yara_hits[4]) |
| upx_290_lzma_02 | packer | INFO | 50 |  | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.yara_hits[5]) |
| upx_391_nrv2b_01 | packer | INFO | 50 |  | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.yara_hits[6]) |

**[Note]** The tables above are presented separately for clarity; the row sets are disjoint.

| Rule | ATT&CK | MBC | Evidence |
| --- | --- | --- | --- |
| packed with generic packer | T1027.002:Obfuscated Files or Information:Software Packing | F0001.002:Anti-Static Analysis:Software Packing:Standard Compression | (source: capa, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.capa.top_rules[0]) |
| packed with UPX | T1027.002:Obfuscated Files or Information:Software Packing | F0001.008:Anti-Static Analysis:Software Packing:UPX | (source: capa, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.capa.top_rules[1]) |

- Seven functions were enumerated and decompiled. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.decompilation_rows[0]) The entry point at 0x83984 returned 'not a valid ea', sub_421314 at 0x54548 returned 'not a valid va', and sub_421b8f at 0x56719 produced bad instruction data with overlapping instructions. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.decompilation_rows[0])

- Decompilation of sub_421b8f at 0x56719 encountered bad instruction data with overlapping instructions at 0x00421bc0 and 0x00421bc1. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.decompilation_rows[1])

- Decompilation of sub_414019 at 0x537 performs an indirect jump through (*0x425300)(). (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.decompilation_rows[3])

- Decompilation of sub_41f63f at 0x47167 performs an indirect jump through (**unaff_EBX)(). (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.decompilation_rows[5])

```asm
0x00428610: entry0 ()
0x00428610: 60 pushal
0x00428611: be15404100 mov esi, 0x414015
0x00428616: 8dbeebcffeff lea edi, [esi - 0x13015]
0x0042861c: 57 push edi
0x0042861d: 83cdff or ebp, 0xffffffff
0x00428620: eb10 jmp 0x428632
0x00428628: 8a06 mov al, byte [esi]
0x0042862a: 46 inc esi
0x0042862b: 8807 mov byte [edi], al
0x0042862d: 47 inc edi
0x0042862e: 01db add ebx, ebx
0x00428630: 7507 jne 0x428639
0x00428632: 8b1e mov ebx, dword [esi]
0x00428634: 83eefc sub esi, 0xfffffffc
0x00428637: 11db adc ebx, ebx
0x00428639: 72ed jb 0x428628
0x0042863b: b801000000 mov eax, 1
0x00428640: 01db add ebx, ebx
0x00428642: 7507 jne 0x42864b
```

- The radare2 disassembly of entry0 at 0x428610 shows a bitwise decompression loop with pushal, mov esi, lea edi, and a carry-rotating decode routine using add ebx, ebx and adc ebx, ebx, consistent with a UPX stub. (source: r2_decomp, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.r2_decomp.disassembly)

| Name | Level | Category | Hits | Description | Evidence |
| --- | --- | --- | --- | --- | --- |
| BigBufferNoXrefMediumToHighEntropy | 3 | entropy | 2 | a medium-to-high-entropy 10KB+ buffer, which is not part of a known structure and has no cross-reference inside: most likely a big crypto data block. File must have at least one function for this anomaly to run | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[0]) |
| CrossSectionJump | 4 | code | 1 | Control flow jumps across section, could be a packed file, a patched file or a file infector | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[1]) |
| EmptyExportTable | 4 | exports | 1 | Export Table is empty (no valid export but ExportDirectory found) | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[2]) |
| ExecutableSectionNoCode | 4 | sections | 2 | executable section has the flag code not set | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[3]) |
| ExportTimeDateStampInTheFuture | 4 | time | 1 | Export TimeDateStamp is in the future | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[4]) |
| ExportTimeDifferentThanTimeDateStamp | 2 | time | 1 | Difference between PE TimeDateStamp and export TimeDateStamp is bigger than 10 minutes (and both are sets) | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[5]) |
| HugeGapBetweenFunctions | 2 | code | 3 | There is a huge gap between two functions with medium-to-high entropy, often means that data is stored there | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[6]) |
| InvalidBaseOfCode | 4 | sections | 1 | at least one code section starts before BaseOfCode, or BaseOfCode is not the start of a code section | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[7]) |
| InvalidBaseOfData | 4 | sections | 1 | at least one data section starts before BaseOfData, or BaseOfData is not the start of a data section | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[8]) |
| InvalidSizeOfCode | 3 | sections | 1 | SizeofCode is not the sum of all code sections (raw or virtual) | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[9]) |
| InvalidSizeOfInitializedData | 2 | sections | 1 | SizeOfInitializedData is not the sum of all ininitalized data sections (raw or virtual) | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[10]) |
| NoChecksum | 1 | integrity | 1 | PE Header checksum is not set | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[11]) |
| Packed | 2 | packers | 6 | File is packed using a legit or less-legit obfuscator | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[12]) |
| PossibleDownloaderApiDynamicImport | 4 | imports | 1 | A downloader-related api (recv, InternetConnect, etc.) is present as string in the binary, but is not imported | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[13]) |
| PurelyVirtualExecutableSection | 3 | sections | 1 | a section is virtual-only and executable (packer?) | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[14]) |
| SectionNameUnknown | 3 | sections | 1 | section name is not one of the typical PE section name | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[15]) |
| SectionWX | 3 | sections | 2 | section is executable and writeable | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[16]) |
| UnreferencedImports | 3 | imports | 7 | More than half of the imports are not referenced, it could mean that the APIs are just decoys, or that the file is packed | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[17]) |
| XorInLoop | 3 | code | 1 | XOR instruction in a loop | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[18]) |

- The NoChecksum anomaly is located at PE header offset 216. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomaly_locations.NoChecksum[0].ea)

- The XorInLoop anomaly is located at effective address 84067. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomaly_locations.XorInLoop[0].ea)

- The PE export TimeDateStamp is recorded as 2074-07-12 09:54:22, which is in the future. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.metadata.Exports::Exports date)

- The XOR search utility found a candidate at file position 00000000 with context '!This program cannot be r', indicating the XOR 00 key at the MZ header. (source: xor, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.xor.candidates[0])

- FLOSS extracted 312 static strings, with 0 decoded strings, 0 stack strings, 0 tight strings, and 0 language strings. (source: floss, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.floss)

| Feature | Present | Note | Consequence | Evidence |
| --- | --- | --- | --- | --- |
| Address Space Layout Randomization | false | no DYNAMIC_BASE flag | Without ASLR the image loads at a fixed base — a predictable address for ret2libc-style exploitation and ROP gadget pivots. | (source: revai_tools_sec, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.revai_tools_sec.findings[0]) |
| 64-bit high-entropy ASLR | false | 64-bit high-entropy ASLR flag not set | Without 64-bit entropy the entropy of the address space is reduced relative to the full 64-bit layout. | (source: revai_tools_sec, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.revai_tools_sec.findings[1]) |
| Data Execution Prevention | false | Data Execution Prevention flag not set | Without NX-compat, writable memory can be executable — classic shellcode-on-stack/heap works directly. | (source: revai_tools_sec, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.revai_tools_sec.findings[2]) |
| Control Flow Guard | false | no GUARD_CF flag | Without CFG, indirect calls are unvalidated — vtable and function-pointer overwrites become direct code-flow hijack. | (source: revai_tools_sec, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.revai_tools_sec.findings[3]) |
| Structured Exception Handling | true | no NO_SEH flag — SEH handlers may exist | The NO_SEH flag claims no SEH handlers exist; if a handler is still present the claim is false — an exception can overwrite the handler chain for control-flow hijack. | (source: revai_tools_sec, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.revai_tools_sec.findings[4]) |
| Signed-image enforcement | false | Signed-image enforcement flag not set | Without forced integrity, a tampered image is not rejected by the loader's integrity checks. | (source: revai_tools_sec, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.revai_tools_sec.findings[5]) |
| Stack cookie (/GS) | false | no __security_cookie reference found | Without a stack cookie, linear buffer overflows can overwrite the return address directly on the stack. | (source: revai_tools_sec, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.revai_tools_sec.findings[6]) |

- **[Assessment]** The sample is heavily obfuscated with UPX packing, evidenced by the high-entropy UPX1 section (7.711), RWX permissions on UPX0 and UPX1, a virtual-only executable section, 19 malcat anomalies (including Packed with 6 hits, CrossSectionJump, EmptyExportTable, and InvalidBaseOfCode/Data at level 4), and failed decompilation at the entry point. The radare2 disassembly confirms a UPX-style bitwise decompression stub at 0x428610. This packing prevents reliable static recovery of the original control flow and data structures without unpacking.

- **[Assessment]** Despite packing, static indicators suggest downloader or dropper functionality: the hardcoded URL [redacted: not in evidence] the WS2_32.DLL import and ws2_32.bind, curl-related strings (curl_easy_perform, CURLOPT_SSL_VERIF, CONNECT_ONLY), and HTTP header fragments (# Netscape HTTP ^, ferer:). The LoadLibraryA/GetProcAddress pattern with 7 unreferenced imports indicates dynamic API resolution, a common technique to resolve networking or crypto functions at runtime. VirtualProtect import and memory protection strings imply the stub modifies page permissions during unpacking. CryptHashData and CreateHash suggest hashing may be used for payload validation. The string wa rifaien yanje v1.0 may indicate a version or campaign identifier.

- **[Assessment]** From static evidence alone, the sample exhibits capabilities mapped to T1027.002 (UPX packing for obfuscation), T1129 (LoadLibrary/GetProcAddress for indirect execution), and T1055 (VirtualProtect for memory protection changes). Confirmed C2 beaconing, payload execution, persistence, or file system impact are not observable in static analysis due to packing; these remain hypotheses requiring dynamic or unpacked analysis.

- **[Recommendation]** Unpack the UPX layer using memory dumping or UPX -d to recover the original executable and enable full static analysis of the unobfuscated payload.

- **[Recommendation]** If UPX unpacking fails, instrument the sample with a debugger or Frida to capture the unpacked memory image during the VirtualProtect transitions observed in the runtime trace.

- **[Note]** Static analysis is bounded by the UPX packer. The decompilation failures and anomaly profile reflect packing artifacts rather than original code logic. Dynamic analysis evidence (WinRE detonation, Frida runtime events) exists for this run but is covered in the dynamic analysis section.

## 5. Behavioral & Dynamic Analysis

- Run-scoped status -- RevAI Speakeasy: emulation stage produced no oracle result; RevAI Frida probe: static-only, not sample execution; WinRE detonation: sample launch confirmed; WinRE Frida runtime: runtime events captured (239); packet capture: 2 capture file(s) present; Frida hook coverage partial: 16/18 requested hooks installed; 2 unavailable; process coverage complete=True. (source: winre, query_or_table: dynamic-analysis-status.json, row_or_rule: $.sentence)

- WinRE detonation launched the sample with PID 3592. (source: winre, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.job_meta.sample_pid)

- The effective detonation window was 10.9 seconds. (source: winre, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.window.effective_s)

- The requested detonation window was 150 seconds. (source: winre, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.window.requested_s)

- The detonation stopped due to idle. (source: winre, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.window.stop_reason)

- The Frida trace contains 239 runtime event records. (source: winre, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_trace.record_count)

- Packet capture produced 2 files. (source: winre, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.packet_capture.files)

- Frida installed 16 of 18 requested hooks. (source: winre, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.installed_count)

- 2 requested Frida hooks were unavailable. (source: winre, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.unavailable_count)

- Process coverage for the sample PID is complete. (source: winre, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.process_coverage_complete)

- 116 API calls are attributed to the sample process. (source: winre, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_trace.attributed_call_count)

- The sample-attributed process ID is 3592. (source: winre, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_trace.attributed_pids[0])

| API | Call Count | Evidence |
| --- | --- | --- |
| GetProcAddress | 106 | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.top_apis[0]) |
| VirtualProtect | 4 | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.top_apis[1]) |
| ReadFile | 4 | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.top_apis[2]) |
| CreateFileW | 2 | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.top_apis[3]) |

**[Note]** The tables above are presented separately for clarity; the row sets are disjoint.

| API | Evidence |
| --- | --- |
| CreateFileW | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.apis_fired[0]) |
| GetProcAddress | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.apis_fired[1]) |
| ReadFile | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.apis_fired[2]) |
| VirtualProtect | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.apis_fired[3]) |

**[Note]** The tables above are presented separately for clarity; the row sets are disjoint.

| API | Evidence |
| --- | --- |
| CreateProcessW | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.not_fired[0]) |
| CreateRemoteThread | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.not_fired[1]) |
| DeleteFileW | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.not_fired[2]) |
| LoadLibraryW | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.not_fired[3]) |
| RegOpenKeyExW | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.not_fired[4]) |
| RegSetValueExW | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.not_fired[5]) |
| VirtualAlloc | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.not_fired[6]) |
| WriteFile | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.not_fired[7]) |
| WriteProcessMemory | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.not_fired[8]) |
| connect | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.not_fired[9]) |
| recv | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.not_fired[10]) |
| send | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.not_fired[11]) |

**[Note]** The tables above are presented separately for clarity; the row sets are disjoint.

| API | Path | Access | Reads | Writes | Evidence |
| --- | --- | --- | --- | --- | --- |
| CreateFileW | C:\samples\winre\2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9\e5c19bf5cf684025a3ab3771ad693360\sample.vir | 0x80000000 | true | false | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.file_events[0]) |
| CreateFileW | C:\samples\winre\2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9\e5c19bf5cf684025a3ab3771ad693360\sample.vir | 0x80000000 | true | false | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.file_events[1]) |

- The Frida hook for WinHttpOpen was unavailable. (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.unavailable[0].api)

- The Frida hook for InternetOpenW was unavailable. (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.unavailable[1].api)

- No network endpoints were captured in the Frida trace. (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.network_endpoint_count)

- No C2 beacons were identified in the PCAP analysis. (source: winre, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.network_intel.beacon_analysis.beacon_count)

- The capture set includes packets_20261127_100200.pcap. (source: winre, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.pcaps[0])

- The capture set includes vmnet2.pcap. (source: winre, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.pcaps[1])

- The off-box external capture recorded 52 packets. (source: winre, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.external_capture.packets_captured)

- DNS query clients.config.office.net was observed in capture packets_20261127_100200.pcap. (source: winre, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.network_intel.captures[0].dns_queries[12])

- DNS query fs.microsoft.com was observed in capture packets_20261127_100200.pcap. (source: winre, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.network_intel.captures[0].dns_queries[13])

- TLS SNI clients.config.office.net was observed in capture packets_20261127_100200.pcap. (source: winre, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.network_intel.captures[0].tls_sni[0])

- TLS SNI fs.microsoft.com was observed in capture packets_20261127_100200.pcap. (source: winre, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.network_intel.captures[0].tls_sni[1])

- No HTTP requests were observed in capture packets_20261127_100200.pcap. (source: winre, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.network_intel.captures[0].filter_results.http.values)

- The correlation engine confirmed 0 relationships. (source: winre, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.dynamic_stage.findings.correlation.counts.confirmed)

- The correlation engine recorded 21 unverifiable relationships. (source: winre, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.dynamic_stage.findings.correlation.counts.unverifiable)

- Procmon scanned 160,467 rows during the collection window. (source: procmon, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.procmon_summary.rows_scanned)

| Category | Count | Evidence |
| --- | --- | --- |
| drop_file | 1315 | (source: procmon, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.procmon_summary.persistence.drop_file.count) |
| wmi | 46 | (source: procmon, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.procmon_summary.persistence.wmi.count) |
| dll_sideload | 138 | (source: procmon, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.procmon_summary.persistence.dll_sideload.count) |
| service | 4 | (source: procmon, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.procmon_summary.persistence.service.count) |

- System-wide process spawns counted 26. (source: procmon, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.procmon_summary.process_spawns)

- No sample-attributed created or written files were recorded. (source: procmon, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.procmon_summary.procmon_created_written_files_total)

- Memory harvest was not successful. (source: winre, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.post_analysis.post_mortem.memory_harvest.ok)

- The memory harvest failure reason was pid-exited. (source: winre, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.post_analysis.post_mortem.memory_harvest.reason)

- The anti-emulation divergence score is 1.0. (source: winre, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.dynamic_stage.findings.anti_emulation.divergence)

| Observed API | Evidence |
| --- | --- |
| createfile | (source: winre, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.dynamic_stage.findings.anti_emulation.only_observed[0]) |
| getprocaddress | (source: winre, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.dynamic_stage.findings.anti_emulation.only_observed[1]) |
| readfile | (source: winre, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.dynamic_stage.findings.anti_emulation.only_observed[2]) |
| virtualprotect | (source: winre, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.dynamic_stage.findings.anti_emulation.only_observed[3]) |

- **[Assessment]** The 10.9-second effective window, terminated by idle detection, restricts observation of delayed or periodic behaviors such as C2 beacons or scheduled payload retrieval. The full 150-second requested budget was not utilized.

- **[Assessment]** Frida hook coverage is partial. The two unavailable hooks, WinHttpOpen and InternetOpenW, create a blind spot for WinHTTP-based network activity. The 12 not-fired APIs indicate that within the observed window, the sample did not perform process creation, remote thread injection, file deletion, registry modification, or direct socket send/recv operations.

- **[Assessment]** All network indicators (DNS queries, TLS SNI) originate from VM-wide packet captures and lack process or flow attribution. The Frida trace recorded zero network endpoints, so no socket-level activity can be confidently assigned to the sample process.

- **[Assessment]** The sample's file interaction was limited to two read-only opens of its own sample.vir path. No writes, deletions, or creations were observed at the sample level in the Frida trace.

- **[Assessment]** The dominance of GetProcAddress (106 calls) indicates extensive dynamic import resolution. The VirtualProtect calls on the image base region are consistent with modifying memory page protections, likely to facilitate unpacking or code injection preparation, though the exact write target and subsequent execution flow were not observed within the window.

- **[Assessment]** The Procmon persistence and process-spawn counts are system-wide totals for the entire VM during the collection window. They provide environmental context but cannot be attributed to the sample without process-level correlation, which is absent.

- **[Assessment]** The memory harvest failed because the sample process exited before the post-run dump could be taken. This prevents off-VM analysis of unpacked code or injected payloads.

- **[Assessment]** The correlation engine produced zero confirmed links between static hypotheses and dynamic observations, with 21 unverifiable relationships. This reflects the short observation window and the lack of attributable network or process activity.

- **[Recommendation]** Restore the Flare VM clean snapshot before any further analysis, as required by WinRE policy after detonation.

- **[Recommendation]** Review the collected pe-sieve artifacts and any memory artifacts via YARA/strings/Ghidra to identify unpacked payload indicators.

- **[Recommendation]** Perform a manual PCAP deep-dive using tshark or Wireshark to attempt stream reconstruction and determine whether the observed DNS/TLS traffic relates to the sample.

- **[Recommendation]** If deeper static analysis of the packer or OEP is required, conduct HITL reverse engineering with x64dbg to capture the unpacking process, as the automatic unpack did not succeed.

- **[Note]** This section describes only the activity captured within the 10.9-second effective detonation window. Absence of evidence for persistence, injection, or C2 within this window does not constitute evidence of absence for those behaviors.

## 6. Network Indicators & C2

- **[Note]** Dynamic analysis coverage for this run includes WinRE detonation (sample launch confirmed), Frida runtime tracing (239 events captured, partial hook coverage), and packet capture (2 files present per run-scoped status). Component-specific details are noted in assessment where they affect the network conclusion.

- The sample contains the static URL string "http://wecan.hasthe.techno". (source: revai_tools_iocs, query_or_table: iocs.json, row_or_rule: $.urls[0])

- The sample contains the static domain string "wecan.hasthe.techno". (source: revai_tools_iocs, query_or_table: iocs.json, row_or_rule: $.domains[0])

- A second static URL variant with an extended path fragment is present: "http[:]//wecan[.]hasthe[.]techno����logy/upload". (source: revai_tools_iocs, query_or_table: iocs.json, row_or_rule: $.urls[1])

- The PE import table includes ws2_32.bind at virtual address 86664, indicating a dependency on the Windows Sockets 2 library. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.imports[6])

- The PE import table includes kernel32.GetProcAddress at virtual address 86644, enabling dynamic resolution of function pointers at runtime. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.imports[3])

- The PE import table includes kernel32.VirtualProtect at virtual address 86648, enabling modification of memory page protections. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.imports[4])

- The WinRE dynamic analysis run produced a packet capture artifact named "packets_20261127_100200.pcap". (source: winre, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.network.pcaps[0])

- **[Assessment]** The embedded URL and domain are static network indicators. Their presence as strings within the binary suggests the sample is designed to contact "wecan.hasthe.techno", but static string evidence does not confirm the address was used during the observed execution. The sample is UPX-packed, which obscures control flow and prevents reliable mapping of embedded strings to specific runtime code paths without unpacking.

- **[Assessment]** The ws2_32.bind import confirms the sample links against the Windows Sockets library, consistent with network communication capability. GetProcAddress and VirtualProtect are commonly used in packed malware for dynamic API resolution and memory permission changes, but these are generic capabilities that do not by themselves prove network traffic was sent or received during detonation.

- **[Assessment]** The WinRE detonation produced 239 Frida runtime events with partial hook coverage (16 of 18 requested hooks installed; WinHttpOpen and InternetOpenW were unavailable). The effective observation window was 10.9 seconds. Within this window, the installed network hooks (connect, send, recv) were not triggered, and no network endpoints were recorded in the sample-attributed trace. PCAP enrichment found no HTTP requests to the hardcoded URL and no beacons attributed to the sample process. VM-wide DNS and TLS observations (for example, clients.config.office.net and fs.microsoft.com) are present in the capture, but process/flow attribution to the sample is unresolved. Consequently, no confirmed C2 contact, beaconing, or payload retrieval is evidenced for this run.

- **[Note]** Coverage limitation: The short detonation window (10.9s), partial Frida hook coverage (2 unavailable), and fast sample exit (memory dumps not produced) reduce confidence in negative dynamic findings. Absence of observed network traffic does not establish that the sample never contacts the hardcoded domain; it establishes only that no such contact was recorded in this run's evidence.

- **[Recommendation]** If re-analysis is performed, use a longer detonation window with full network instrumentation and a restored snapshot to observe potential C2 traffic to wecan.hasthe.techno. Conduct offline PCAP deep-dive for any DNS queries or TLS handshakes that may correlate with the static domain.

## 7. Capabilities Assessment

- The capa engine matched the rule 'packed with generic packer' against the sample. (source: capa, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.capa.top_rules[0].name)

- This rule maps to MITRE ATT&CK technique T1027.002 (Obfuscated Files or Information: Software Packing). (source: capa, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.capa.top_rules[0].attack)

- The MBC classification for this rule is F0001.002 (Software Packing: Standard Compression). (source: capa, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.capa.top_rules[0].mbc)

- The capa engine also matched the rule 'packed with UPX' against the sample. (source: capa, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.capa.top_rules[1].name)

- The MBC classification for the UPX rule is F0001.008 (Software Packing: UPX). (source: capa, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.capa.top_rules[1].mbc)

- Malcat reported a file entropy of 7.69 bits for the sample. (source: malcat, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.malcat.file_summary.entropy)

- Static string extraction recovered the hardcoded URL 'http://wecan.hasthe.techno' from the sample. (source: floss, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.floss.strings[1])

- YARA rule 'Str_Win32_Winsock2_Library' matched the sample. (source: yara, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.yara.matches[20].rule)

- The Winsock2 library string reference occurs at file offset 84661. (source: yara, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.yara.matches[20].strings[0].offset)

- The PE import high-signal map records the 'load_library' signal. (source: pe_imports, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.pe_imports.signals[0].label)

- This signal maps to ATT&CK identifier T1129. (source: pe_imports, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.pe_imports.signals[0].attack)

- The PE import high-signal map records the 'get_proc_address' signal. (source: pe_imports, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.pe_imports.signals[1].label)

- This signal maps to ATT&CK identifier T1129. (source: pe_imports, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.pe_imports.signals[1].attack)

- The PE import high-signal map records the 'change_memory_protection' signal. (source: pe_imports, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.pe_imports.signals[2].label)

- This signal maps to ATT&CK identifier T1055. (source: pe_imports, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.pe_imports.signals[2].attack)

- Malcat flagged the 'Packed' anomaly, indicating the file is packed using a legit or less-legit obfuscator. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[12].name)

- The Packed anomaly registered 6 hits. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[12].num_hits)

- Malcat flagged the 'PossibleDownloaderApiDynamicImport' anomaly. (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[13].name)

- WinRE Frida runtime captured 239 events during the detonation. (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.meta.frida_events)

- 116 calls were attributed to the sample process (PID 3592) within the recorded window. (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.calls_observed)

- Process coverage was complete for PID 3592. (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.process_coverage_complete)

- WinRE detonation confirmed sample launch. (source: winre, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.winre.launch_state)

- The effective dynamic analysis window was 10.9 seconds before idle-stop gating terminated the run. (source: winre, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.winre.window.effective_s)

| Rule | Tactic | Technique ID | MBC Method | Evidence |
| --- | --- | --- | --- | --- |
| packed with generic packer | Defense Evasion | T1027.002 | Standard Compression | (source: capa, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.capa.top_rules[0]) |
| packed with UPX | Defense Evasion | T1027.002 | UPX | (source: capa, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.capa.top_rules[1]) |

**[Note]** The tables above are presented separately for clarity; the row sets are disjoint.

| Anomaly | Category | Level | Hits | Description | Evidence |
| --- | --- | --- | --- | --- | --- |
| BigBufferNoXrefMediumToHighEntropy | entropy | 3 | 2 | a medium-to-high-entropy 10KB+ buffer, which is not part of a known structure and has no cross-reference inside: most likely a big crypto data block. File must have at least one function for this anomaly to run | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[0]) |
| CrossSectionJump | code | 4 | 1 | Control flow jumps across section, could be a packed file, a patched file or a file infector | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[1]) |
| EmptyExportTable | exports | 4 | 1 | Export Table is empty (no valid export but ExportDirectory found) | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[2]) |
| ExecutableSectionNoCode | sections | 4 | 2 | executable section has the flag code not set | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[3]) |
| ExportTimeDateStampInTheFuture | time | 4 | 1 | Export TimeDateStamp is in the future | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[4]) |
| ExportTimeDifferentThanTimeDateStamp | time | 2 | 1 | Difference between PE TimeDateStamp and export TimeDateStamp is bigger than 10 minutes (and both are sets) | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[5]) |
| HugeGapBetweenFunctions | code | 2 | 3 | There is a huge gap between two functions with medium-to-high entropy, often means that data is stored there | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[6]) |
| InvalidBaseOfCode | sections | 4 | 1 | at least one code section starts before BaseOfCode, or BaseOfCode is not the start of a code section | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[7]) |
| InvalidBaseOfData | sections | 4 | 1 | at least one data section starts before BaseOfData, or BaseOfData is not the start of a data section | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[8]) |
| InvalidSizeOfCode | sections | 3 | 1 | SizeofCode is not the sum of all code sections (raw or virtual) | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[9]) |
| InvalidSizeOfInitializedData | sections | 2 | 1 | SizeOfInitializedData is not the sum of all ininitalized data sections (raw or virtual) | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[10]) |
| NoChecksum | integrity | 1 | 1 | PE Header checksum is not set | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[11]) |
| Packed | packers | 2 | 6 | File is packed using a legit or less-legit obfuscator | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[12]) |
| PossibleDownloaderApiDynamicImport | imports | 4 | 1 | A downloader-related api (recv, InternetConnect, etc.) is present as string in the binary, but is not imported | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[13]) |
| PurelyVirtualExecutableSection | sections | 3 | 1 | a section is virtual-only and executable (packer?) | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[14]) |
| SectionNameUnknown | sections | 3 | 1 | section name is not one of the typical PE section name | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[15]) |
| SectionWX | sections | 3 | 2 | section is executable and writeable | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[16]) |
| UnreferencedImports | imports | 3 | 7 | More than half of the imports are not referenced, it could mean that the APIs are just decoys, or that the file is packed | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[17]) |
| XorInLoop | code | 3 | 1 | XOR instruction in a loop | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.anomalies[18]) |

**[Note]** The tables above are presented separately for clarity; the row sets are disjoint.

| Signal | API | ATT&CK | Evidence |
| --- | --- | --- | --- |
| load_library | LoadLibrary | T1129 | (source: pe_imports, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.pe_imports.signals[0]) |
| get_proc_address | GetProcAddress | T1129 | (source: pe_imports, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.pe_imports.signals[1]) |
| change_memory_protection | VirtualProtect | T1055 | (source: pe_imports, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.pe_imports.signals[2]) |

**[Note]** The tables above are presented separately for clarity; the row sets are disjoint.

| API | Observed Domain | Evidence |
| --- | --- | --- |
| CreateFileW | File I/O | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.apis_fired[0]) |
| GetProcAddress | Dynamic Import Resolution | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.apis_fired[1]) |
| ReadFile | File I/O | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.apis_fired[2]) |
| VirtualProtect | Memory Protection Manipulation | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.apis_fired[3]) |

**[Note]** The tables above are presented separately for clarity; the row sets are disjoint.

| API | Capability Domain | Evidence |
| --- | --- | --- |
| CreateProcessW | Process Execution | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.not_fired[0]) |
| CreateRemoteThread | Process Injection | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.not_fired[1]) |
| DeleteFileW | File Deletion | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.not_fired[2]) |
| LoadLibraryW | DLL Loading | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.not_fired[3]) |
| RegOpenKeyExW | Registry Access | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.not_fired[4]) |
| RegSetValueExW | Registry Modification | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.not_fired[5]) |
| VirtualAlloc | Memory Allocation | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.not_fired[6]) |
| WriteFile | File Write | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.not_fired[7]) |
| WriteProcessMemory | Process Memory Write | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.not_fired[8]) |
| connect | Network | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.not_fired[9]) |
| recv | Network | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.not_fired[10]) |
| send | Network | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.not_fired[11]) |

**[Note]** The tables above are presented separately for clarity; the row sets are disjoint.

| API | Status | Evidence |
| --- | --- | --- |
| WinHttpOpen | Unavailable | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.unavailable[0]) |
| InternetOpenW | Unavailable | (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_summary.hook_coverage.unavailable[1]) |

**[Note]** The tables above are presented separately for clarity; the row sets are disjoint.

| Mitigation | Present | Evidence |
| --- | --- | --- |
| Address Space Layout Randomization | false | (source: revai_tools_sec, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.revai_tools_sec.findings[0]) |
| Data Execution Prevention | false | (source: revai_tools_sec, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.revai_tools_sec.findings[2]) |
| Control Flow Guard | false | (source: revai_tools_sec, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.revai_tools_sec.findings[3]) |
| Stack cookie (/GS) | false | (source: revai_tools_sec, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.revai_tools_sec.findings[6]) |

- **[Assessment]** The sample is a UPX-packed 32-bit Windows PE with high entropy (7.69) and numerous structural anomalies, indicating strong obfuscation designed to impede static reverse engineering. The presence of RWX sections (UPX1) and a purely virtual executable section (UPX0) further supports a packed loader or stub architecture.

- **[Assessment]** Static network indicators—specifically the hardcoded URL [redacted: not in evidence] the Winsock2 library string reference at offset 84661, and the PossibleDownloaderApiDynamicImport anomaly—suggest the sample is architecturally capable of network communication, likely as a downloader or C2 client. These are structural capabilities, not confirmed runtime behavior.

- **[Assessment]** Runtime Frida tracing confirms the sample executed dynamic import resolution via GetProcAddress, performed read-only file I/O on its own binary image (CreateFileW and ReadFile), and manipulated memory protections (VirtualProtect). No network, process injection, registry, or persistence APIs were observed firing during the captured runtime.

- **[Assessment]** The absence of observed network, injection, registry, or persistence behavior means that dropper, injector, and persistence capabilities are not behaviorally evidenced in this run, despite structural indicators suggesting such potential. The effective dynamic window was only 10.9 seconds, and two HTTP-related hooks (WinHttpOpen, InternetOpenW) were unavailable, which may have prevented observation of higher-level network activity.

- **[Assessment]** The sample also lacks modern Windows mitigations: ASLR, DEP, CFG, and stack cookies are all absent. This is consistent with custom or crude malware tooling, but mitigation absence alone is neutral with respect to intent.

- **[Recommendation]** Extend dynamic analysis with a longer timeout and a restored clean snapshot to capture network or persistence behaviors that did not manifest within the short idle window. Use human-driven unpacking (x64dbg/IDA) to inspect the real payload, since the entry point lies within the packed UPX1 section and static analysis is obstructed.

- **[Recommendation]** If rerunning dynamically, ensure memory dumps are collected while the sample process is still alive, and verify WinHTTP hook availability to capture higher-level network activity that may bypass raw Winsock hooks.

- **[Note]** The report verdict is locked to malicious by pipeline control; however, the observed runtime evidence in this run does not demonstrate C2 beaconing, payload execution, persistence, or injection. The structural indicators and packing are consistent with a downloader/dropper, but definitive behavioral confirmation was not captured within the 10.9s effective window and partial hook coverage.

## 8. Indicators of Compromise

**[Note]** Every indicator below was produced by the analysis engines named in the attribution line and rendered from `iocs.json`; non-printable padding is removed for readability and stored defanging is kept. Nothing in this section is inferred, reconstructed, or supplied from general knowledge of what malware of this kind usually does.

**File hashes**
- sha256: `2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9` (source: iocs, query_or_table: iocs.json, row_or_rule: $.hashes[0].sha256)
- sha1: `a38a9f3baa40d3171783357312913ead3e9158d0` (source: iocs, query_or_table: iocs.json, row_or_rule: $.hashes[0].sha1)
- md5: `01f676d3f95a70f66a78c02fa4534c2d` (source: iocs, query_or_table: iocs.json, row_or_rule: $.hashes[0].md5)

**Domains**
- `wecan.hasthe.techno` (source: iocs, query_or_table: iocs.json, row_or_rule: $.domains[0])

**URLs**
- `[redacted: not in evidence] (source: iocs, query_or_table: iocs.json, row_or_rule: $.urls[0])
- `http[:]//wecan[.]hasthe[.]techno����logy/upload` (source: iocs, query_or_table: iocs.json, row_or_rule: $.urls[1])

**File names / paths**
- `s.exe` (source: iocs, query_or_table: iocs.json, row_or_rule: $.files[0])
- `ADVAPI32.DLL` (source: iocs, query_or_table: iocs.json, row_or_rule: $.files[1])
- `KERNEL32.DLL` (source: iocs, query_or_table: iocs.json, row_or_rule: $.files[2])
- `msvcrt.dll` (source: iocs, query_or_table: iocs.json, row_or_rule: $.files[3])
- `WS2_32.DLL` (source: iocs, query_or_table: iocs.json, row_or_rule: $.files[4])

**[Note]** What was searched and came back empty:

- **[Note]** No ip addresses were extracted.
- **[Note]** No registry keys were extracted.
- **[Note]** No mutexes were extracted.
- **[Note]** No email addresses were extracted.
- **[Note]** No cryptocurrency addresses (btc) were extracted.
- **[Note]** No cryptocurrency addresses (eth) were extracted.

**[Note]** Absence above is a statement about what the tools recovered, not a claim that the behaviour is absent: a packed or obfuscated sample frequently hides these from static extraction, and dynamic analysis would be the next step.

**[Note]** Attribution: extracted deterministically from `floss/xor cache`, `ghidra/ida strings`, `verdict.iocs`, `verdict.key_evidence`. The renderer emitted 9 indicator value(s); the complete set with provenance remains in `iocs.json`. Values are shown in the defanged form the extractor produced.

**[Note]** Review before sharing: Deterministic regex extraction; analyst review before sharing (incident-response practice: victim-specific data in ransom notes is sensitive). Incident-response indicator sets routinely contain victim-specific data from ransom notes and similar artefacts.

## 9. Detection Engineering

- The file format is PE. (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.type)

- The target architecture is X86. (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.architecture)

- The file size is 85172 bytes. (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.file_size)

- An overlay section is present in the file layout. (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.layout[3].name)

- The whole-file Shannon entropy is 7.69. (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.entropy)

- The packer heuristic label is 'packed'. (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.packer.label)

- The hardcoded URL 'http://wecan.hasthe.techno' is present. (source: rule.yara.json, query_or_table: rule.yara.json, row_or_rule: $.strings[1])

- The string 'WS2_32.DLL' is present. (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.strings[2].summary)

- The import table includes 'kernel32.VirtualProtect'. (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.imports[4].name)

- The import table includes 'advapi32.CryptHashData'. (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.imports[0].name)

- The import table includes 'kernel32.LoadLibraryA'. (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.imports[1].name)

- The import table includes 'kernel32.ExitProcess'. (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.imports[3].name)

- The import table includes 'ws2_32.bind'. (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.imports[6].name)

- capa identified the rule 'packed with generic packer'. (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.capa.top_rules[0].name)

- capa identified the rule 'packed with UPX'. (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.capa.top_rules[1].name)

- YARA scanning matched 21 rules. (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.yara.rule_count)

- A matched YARA rule is 'domain'. (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.yara.matches[0].rule)

- A matched YARA rule is 'url'. (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.yara.matches[2].rule)

- A matched YARA rule is 'UPX'. (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.yara.matches[3].rule)

- A matched YARA rule is 'Str_Win32_Winsock2_Library'. (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.yara.matches[20].rule)

- WinRE detonation confirmed sample launch. (source: dynamic-analysis-status.json, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.winre.detonation_ran)

- The WinRE Frida runtime captured 239 events. (source: dynamic-analysis-status.json, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.events)

- Observed API calls include CreateFileW, GetProcAddress, ReadFile, and VirtualProtect. (source: dynamic-analysis-status.json, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.apis_fired)

- WinHttpOpen and InternetOpenW were unavailable for hooking. (source: dynamic-analysis-status.json, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.unavailable)

- 52 packets were captured in the external pcap. (source: dynamic-analysis-status.json, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.packet_capture.external_capture.packets_captured)

- RevAI Speakeasy emulation produced no oracle result. (source: dynamic-analysis-status.json, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.emulation.state)

- The PE import count is 7. (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.pe_imports.import_count)

- The import signal count is 3. (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.pe_imports.signal_count)

- Malcat records the entry point effective address as 83984. (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.file_summary.entrypoint_ea)

- The revai_tools_audit findings array is empty. (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.revai_tools_audit.findings)

| Rule | Category | Type | Reliability | Description | Evidence |
| --- | --- | --- | --- | --- | --- |
| UPX | packer | INFO | 40 | Detect UPX based on section artifacts and EP | (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.yara_hits[0]) |
| upx_080_or_higher_01 | packer | INFO | 50 |  | (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.yara_hits[1]) |
| upx_089_3xx | packer | INFO | 50 |  | (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.yara_hits[2]) |
| upx_0896_102_105_122_03 | packer | INFO | 50 |  | (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.yara_hits[3]) |
| upx_12x | packer | INFO | 50 |  | (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.yara_hits[4]) |
| upx_290_lzma_02 | packer | INFO | 50 |  | (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.yara_hits[5]) |
| upx_391_nrv2b_01 | packer | INFO | 50 |  | (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.yara_hits[6]) |

**[Note]** The tables above are presented separately for clarity; the row sets are disjoint.

| Rule | ATT&CK | MBC | Evidence |
| --- | --- | --- | --- |
| packed with generic packer | T1027.002 | F0001.002 | (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.capa.top_rules[0]) |
| packed with UPX | T1027.002 | F0001.008 | (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.capa.top_rules[1]) |

**[Note]** The tables above are presented separately for clarity; the row sets are disjoint.

| Rule | String ID | Offset | Length | Evidence |
| --- | --- | --- | --- | --- |
| domain | $domain_regex | 0 | 2 | (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.yara.matches[0]) |
| contains_base64 | $a | 75226 | 12 | (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.yara.matches[1]) |
| url | $url_regex | 75362 | 26 | (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.yara.matches[2]) |

**[Note]** The tables above are presented separately for clarity; the row sets are disjoint.

| API | Evidence |
| --- | --- |
| CreateFileW | (source: dynamic-analysis-status.json, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.apis_fired[0]) |
| GetProcAddress | (source: dynamic-analysis-status.json, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.apis_fired[1]) |
| ReadFile | (source: dynamic-analysis-status.json, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.apis_fired[2]) |
| VirtualProtect | (source: dynamic-analysis-status.json, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.apis_fired[3]) |

## 10. MITRE ATT&CK Mapping

- capa rule 'packed with generic packer' maps the sample to Defense Evasion / Obfuscated Files or Information / Software Packing (T1027.002). (source: capa, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.capa.top_rules[0].attack[0])

- capa rule 'packed with UPX' also maps to T1027.002. (source: capa, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.capa.top_rules[1].attack[0])

- Malcat reports a file entropy of 7.69 bits, consistent with packed content. (source: malcat, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.malcat.file_summary.entropy)

- Malcat layout shows section UPX1 at effective address 512 with RWX rights and high entropy. (source: malcat, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.malcat.layout[1])

- Malcat anomaly 'Packed' (level 2) flags the file as packed using a legit or less-legit obfuscator. (source: malcat, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.malcat.anomalies[12].name)

- The packer analyzer labels the sample as 'packed' with a score of 8. (source: revai_tools, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.packer.label)

- During dynamic execution, the sample opened its own file (C:\samples\winre\2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9\e5c19bf5cf684025a3ab3771ad693360\sample.vir) via CreateFileW. (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_trace.invocations[224].record.decoded.arg0)

- The sample issued ReadFile calls against the opened handle. (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_trace.invocations[228].record.api)

- The sample called VirtualProtect on memory region 0x400000. (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_trace.invocations[216].record.api)

- The effective dynamic analysis window was 10.9 seconds before idle stop. (source: winre, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.winre.window.effective_s)

- CreateFileW was observed firing. (source: frida, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.apis_fired[0])

- GetProcAddress was observed firing. (source: frida, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.apis_fired[1])

- ReadFile was observed firing. (source: frida, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.apis_fired[2])

- VirtualProtect was observed firing. (source: frida, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.apis_fired[3])

- No HTTP requests were captured in the pcap. (source: network_intel, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.network_intel.captures[0].filter_results.http.values)

- Network hooks connect, send, and recv were installed but not fired. (source: frida, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.not_fired)

- FLOSS extracted the hardcoded URL 'http://wecan.hasthe.techno' from the sample. (source: floss, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.floss.strings[1])

- YARA rule 'Str_Win32_Winsock2_Library' matched, indicating a Winsock2 library reference. (source: yara, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.yara.matches[20].rule)

- Frida hook coverage was partial, with 16 of 18 requested hooks installed. (source: frida, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.installed_count)

- Two requested hooks were unavailable: WinHttpOpen and InternetOpenW. (source: frida, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.unavailable[0])

- Process coverage was complete for the sample PID. (source: frida, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.process_coverage_complete)

- Procmon persistence counts are window-wide event totals and are not sample-attributable. (source: procmon, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.procmon_summary.persistence[0].scope)

| Tactic | Technique | Subtechnique | ID | Evidence |
| --- | --- | --- | --- | --- |
| Defense Evasion | Obfuscated Files or Information | Software Packing | T1027.002 | (source: capa, query_or_table: quick_scan/00-tools-raw.json, row_or_rule: $.capa.top_rules[0]) |

- **[Assessment]** Only T1027.002 is supported by observed behavior. The sample is confirmed UPX-packed through multiple static tools and its dynamic trace shows unpacking-stub behavior (self-file read, API resolution, memory protection changes). Static indicators— the hardcoded URL, Winsock2 library references, and dynamic import resolution—suggest the sample may function as a downloader or dropper. However, within the 10.9-second effective dynamic window, no network communication to the static URL was observed, no payload file was written, no registry persistence was recorded, and no process injection occurred. Frida coverage was partial (16 of 18 requested hooks installed; WinHttpOpen and InternetOpenW were unavailable), and no child processes were spawned. The locked report verdict is malicious, but the behavioral evidence in this run supports only packing-related obfuscation; downloader/dropper behaviors remain structural hypotheses pending interactive unpacking or a longer dynamic capture.

- **[Recommendation]** Re-run dynamic analysis with an extended timeout and disable idle-stop gating to observe post-unpack behavior. Perform interactive unpacking with x64dbg and API Monitor to capture the payload's full behavioral profile. If the unpacked payload exhibits network communication, file writes, or injection, re-evaluate ATT&CK mapping for T1071, T1055, T1105, and related techniques.

- **[Note]** Static strings, YARA matches, and import entries establish capability but not execution. Per the report methodology, only observed behavior that meets a technique's definition is mapped to ATT&CK. Network indicators and injection-capable imports are noted as context but do not constitute confirmed techniques without dynamic evidence.

## 11. What We Don't Know

- The run-scoped dynamic-analysis status records: RevAI Speakeasy emulation stage produced no oracle result; RevAI Frida probe was static-only and did not execute the sample; WinRE detonation confirmed sample launch; WinRE Frida runtime captured 239 events; packet capture found 2 capture file(s) present; Frida hook coverage was partial with 16 of 18 requested hooks installed and 2 unavailable; process coverage complete=True. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.sentence)

- RevAI Speakeasy emulation produced no oracle result. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.emulation.state)

- The RevAI Frida probe performed static candidate analysis only and did not execute the sample. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_static_probe.state)

- WinRE detonation confirmed the sample launch with sample_pid 3592. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.winre.sample_pid)

- WinRE Frida runtime captured 239 events. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.events)

- Packet capture recorded 2 capture files. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.packet_capture.files)

- Frida hook coverage was partial with 16 installed hooks out of 18 requested. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.installed_count)

- Two requested Frida hooks were unavailable: WinHttpOpen and InternetOpenW. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.unavailable)

- Process coverage was complete=True with 1 process observed and 0 children. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.process_coverage_complete)

- Of the 16 installed hooks, 12 did not fire during the runtime. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.not_fired_count)

- The WinRE adaptive stop gate did not fire. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.winre.gate.fired)

- The WinRE runtime effective duration was 10.9 seconds. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.winre.window.effective_s)

- The WinRE stop reason was idle. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.winre.window.stop_reason)

- The Frida call limit was not reached. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.call_limit_reached)

- The Frida maximum calls limit was 5000. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.max_calls)

- The Frida trace recorded 116 observed calls. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.calls_observed)

- The sample-attributed PIDs observed in the Frida trace are ['3592']. (source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: $.frida_trace.attributed_pids)

- The only APIs whose hooks fired were CreateFileW, GetProcAddress, ReadFile, and VirtualProtect. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.apis_fired)

- Installed hooks that did not fire include CreateProcessW, CreateRemoteThread, DeleteFileW, LoadLibraryW, RegOpenKeyExW, RegSetValueExW, VirtualAlloc, WriteFile, WriteProcessMemory, connect, recv, and send. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.not_fired)

| Metric | Value | Evidence |
| --- | --- | --- |
| Enumerated | 7 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.decompile_coverage.enumerated) |
| Decompiled | 7 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.decompile_coverage.decompiled) |
| Failed | 0 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.decompile_coverage.failed) |
| Skipped (budget) | 0 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.decompile_coverage.skipped_budget) |
| Skipped (cap) | 0 | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.decompile_coverage.skipped_cap) |

- **[Note]** An installed hook that did not fire does not establish that the behavior is absent; unavailable hooks and incomplete process/module coverage limit negative conclusions.

- **[Note]** Coverage limits: the artifacts deep_dive/00-sql-evidence.json, deep_dive/03-oracle.json, and function_recovery.json were not produced for this run.

- **[Assessment]** The RevAI Speakeasy emulation stage produced no oracle result, and the RevAI Frida probe was static-only, so no behavioral verdict or runtime evidence was generated from those two components. All dynamic observations in this run originate from the WinRE Frida runtime.

- **[Assessment]** The two unavailable WinHTTP hooks (WinHttpOpen, InternetOpenW) create a blind spot for HTTP-based C2 communication. If the sample uses WinHTTP rather than Winsock, network activity would not be observable in the Frida trace. The presence of two packet capture files offers an alternative path to confirm network behavior, but their analysis is not present in the provided evidence.

- **[Assessment]** The 12 installed hooks that did not fire--including those for network (connect, send, recv), process creation (CreateProcessW, CreateRemoteThread), file modification (WriteFile, DeleteFileW), and registry modification (RegOpenKeyExW, RegSetValueExW)--represent behavioral blind spots within the 10.9-second observation window. Their non-firing does not prove the sample lacks these capabilities; the sample may have avoided those code paths, used alternative APIs, or remained dormant. The fact that the call limit was not reached (116 of 5000) confirms the runtime ended due to inactivity rather than instrumentation cutoff.

- **[Assessment]** The WinRE adaptive stop gate did not fire, and the run terminated due to idle after 10.9 seconds. This indicates the sample became inactive within the observation window, not that it completed its mission. Conditional or delayed behaviors were not observed.

- **[Assessment]** The only observed dynamic APIs were GetProcAddress, VirtualProtect, CreateFileW, and ReadFile. GetProcAddress and VirtualProtect are consistent with unpacking or memory manipulation. CreateFileW and ReadFile opened and read the sample's own .vir file. These observations do not confirm network communication, payload execution, persistence, or credential access.

- **[Assessment]** Static decompilation covered 7 functions without failure, but without a recovered unpacked artifact (function_recovery.json not produced), the underlying payload remains hidden. The GetProcAddress activity observed at runtime is consistent with manual import resolution, but the unpacked code was not available for static review.

- **[Assessment]** The missing deep_dive/03-oracle.json and deep_dive/00-sql-evidence.json artifacts leave gaps in emulation-based behavioral confirmation and SQL-based evidence correlation.

- **[Recommendation]** Analyze the 2 packet capture files to confirm or rule out network communication and to identify any traffic generated by the sample during the observed window.

- **[Recommendation]** Re-run the sample with an extended idle timeout beyond 10.9 seconds and ensure complete hook coverage, including WinHTTP instrumentation, to observe network and process-creation behaviors that were missed.

- **[Recommendation]** Unpack the sample and produce a function_recovery.json artifact to enable static analysis of the underlying code.

- **[Recommendation]** Produce the missing deep_dive/03-oracle.json and deep_dive/00-sql-evidence.json artifacts to complete emulation and SQL evidence coverage.

## 12. Appendix A: Tool Evidence Trail

- The analysis run ID is e5c19bf5cf684025a3ab3771ad693360. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.run_id)

- The analyzed sample SHA256 is 2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.sha256)

- The analysis mode is ui. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.mode)

- RevAI Speakeasy emulation stage produced no oracle result. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.emulation.state)

- RevAI Frida probe was static candidate analysis only and did not execute the sample. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_static_probe.state)

- WinRE detonation sample launch was confirmed. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.winre.launch_state)

- At least one dynamic analysis mechanism was performed for this run. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.any_dynamic_performed)

- WinRE Frida runtime captured 239 events. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.events)

- Frida runtime covered 1 process. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.process_count)

- Frida process coverage was complete. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.process_coverage_complete)

- Frida module observers were complete. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.module_observers_complete)

- Frida runtime observed 0 child processes. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.children_seen)

- Frida runtime instrumented 0 child processes. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.children_instrumented_count)

- Frida hook installation failure count was 0. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.failure_count)

- Frida call limit was not reached during runtime. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.call_limit_reached)

- Frida maximum call limit was 5000. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.max_calls)

- Frida runtime observed 116 total API calls. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.calls_observed)

- Frida hook coverage installed 16 of 18 requested hooks. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.installed_count)

- Frida hook coverage requested 18 hooks. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.requested_count)

- Frida hook coverage had 2 unavailable hooks. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.unavailable_count)

- Frida hook WinHttpOpen was unavailable. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.unavailable[0])

- Frida hook InternetOpenW was unavailable. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.unavailable[1])

- Frida observed CreateFileW API call during runtime. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.apis_fired[0])

- Frida observed GetProcAddress API call during runtime. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.apis_fired[1])

- Frida observed ReadFile API call during runtime. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.apis_fired[2])

- Frida observed VirtualProtect API call during runtime. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.apis_fired[3])

- The WinRE-detected sample process ID was 3592. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.winre.sample_pid)

- The WinRE gate did not fire during the runtime window. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.winre.gate.fired)

- The WinRE gate specification was network,file. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.winre.gate.spec)

- The effective WinRE runtime window was 10.9 seconds. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.winre.window.effective_s)

- The WinRE runtime window stopped due to idle timeout. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.winre.window.stop_reason)

- Packet capture produced 2 capture files. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.packet_capture.files)

- External packet capture recorded 52 packets. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.packet_capture.external_capture.packets_captured)

- The packet capture PCAP SHA256 is 16eb271f3c8fb51327d52ebb8e6ea468fbfef871f0c6237df2bd5c8db4264345. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.packet_capture.external_capture.pcap_sha256)

- The guest IP address observed in packet capture was <lab-host>. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.packet_capture.external_capture.guest_ip)

- Malcat anomaly PossibleDownloaderApiDynamicImport was flagged. (source: malcat, query_or_table: malcat-triage.json, row_or_rule: `PossibleDownloaderApiDynamicImport`)

- Capa rule packed with UPX matched. (source: capa, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: `packed with UPX`)

- Floss extracted the string [redacted: not in evidence] (source: floss, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: `http://wecan.hasthe.techno`)

- IDA import analysis recorded WS2_32.bind. (source: ida, query_or_table: quick_scan/pe-imports.json, row_or_rule: `WS2_32.bind`)

- PE imports signal VirtualProtect (T1055) was identified. (source: pe_imports, query_or_table: quick_scan/pe-imports.json, row_or_rule: `VirtualProtect (T1055)`)

- PE imports signal LoadLibraryA/GetProcAddress (T1129) was identified. (source: pe_imports, query_or_table: quick_scan/pe-imports.json, row_or_rule: `LoadLibraryA/GetProcAddress (T1129)`)

| EA | String | Evidence |
| --- | --- | --- |
| 86685 | `KERNEL32.DLL` | (source: malcat, query_or_table: malcat-triage.json, row_or_rule: ea=86685) |
| 75362 | `[redacted: not in evidence] | (source: malcat, query_or_table: malcat-triage.json, row_or_rule: ea=75362) |
| 86752 | `GetProcAddress` | (source: malcat, query_or_table: malcat-triage.json, row_or_rule: ea=86752) |
| 86768 | `LoadLibraryA` | (source: malcat, query_or_table: malcat-triage.json, row_or_rule: ea=86768) |
| 86722 | `CryptHashData` | (source: malcat, query_or_table: malcat-triage.json, row_or_rule: ea=86722) |
| 86782 | `VirtualProtect` | (source: malcat, query_or_table: malcat-triage.json, row_or_rule: ea=86782) |
| 77075 | `# Netscape HTTP ^` | (source: malcat, query_or_table: malcat-triage.json, row_or_rule: ea=77075) |

**[Note]** The tables above are presented separately for clarity; the row sets are disjoint.

| Engine | Rule/Row | Relevance | Evidence |
| --- | --- | --- | --- |
| capa | `packed with UPX` | Confirms UPX packing (T1027.002), explaining high entropy and analysis discrepancies; neutral obfuscation signal that enables further analysis. | (source: capa, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: `packed with UPX`) |
| floss | `[redacted: not in evidence] | Hardcoded URL suggests C2 server or payload download endpoint, indicating potential network communication intent. | (source: floss, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: `http://wecan.hasthe.techno`) |
| ida | `WS2_32.bind` | Winsock bind API indicates network socket capability, consistent with C2 communication or backdoor listener functionality. | (source: ida, query_or_table: quick_scan/pe-imports.json, row_or_rule: `WS2_32.bind`) |
| pe_imports | `VirtualProtect (T1055)` | Memory protection change API enables execution of unpacked or injected code, a common technique in packers and process injection. | (source: pe_imports, query_or_table: quick_scan/pe-imports.json, row_or_rule: `VirtualProtect (T1055)`) |
| pe_imports | `LoadLibraryA/GetProcAddress (T1129)` | Dynamic import resolution commonly used to obscure functionality and resolve additional APIs at runtime. | (source: pe_imports, query_or_table: quick_scan/pe-imports.json, row_or_rule: `LoadLibraryA/GetProcAddress (T1129)`) |
| malcat | `PossibleDownloaderApiDynamicImport` | Malcat heuristic flags potential downloader behavior based on combination of dynamic imports and network-capable API patterns. | (source: malcat, query_or_table: malcat-triage.json, row_or_rule: `PossibleDownloaderApiDynamicImport`) |

- **[Assessment]** The authoritative dynamic-analysis-status.json shows that WinRE detonation confirmed sample launch (PID 3592) and Frida runtime captured 239 events within a 10.9 second effective window that stopped due to idle timeout. However, the RevAI Speakeasy emulation stage produced no oracle result, the RevAI Frida probe was static-only, and the WinRE gate (network,file) did not fire. These limitations restrict behavioral observation to the partial Frida hook set within the idle-stopped window.

- **[Assessment]** Frida hook coverage was partial: 16 of 18 requested hooks were installed, with WinHttpOpen and InternetOpenW unavailable. During the runtime, 4 APIs fired (CreateFileW, GetProcAddress, ReadFile, VirtualProtect) with 116 total calls observed, indicating file I/O and memory protection manipulation. The absence of WinHttpOpen and InternetOpenW means WinINet and WinHTTP API calls were not captured, and the gate not firing indicates the sample did not reach the network or file activity thresholds required to trigger the dynamic analysis gate within the observation window.

- **[Assessment]** Static analysis indicators are consistent with a UPX-packed downloader/dropper: capa confirms UPX packing (T1027.002); floss extracted a hardcoded URL (http://wecan.hasthe.techno); IDA recorded WS2_32.bind for network socket capability; pe-imports identified VirtualProtect (T1055) for memory manipulation and LoadLibraryA/GetProcAddress (T1129) for dynamic import resolution; and malcat flagged PossibleDownloaderApiDynamicImport based on the combination of these patterns. These structural and capability indicators suggest downloader intent but do not by themselves confirm C2 beaconing, payload execution, or persistence; definitive behavioral evidence remains limited by the partial dynamic coverage and idle-stopped runtime window.

- **[Note]** The Verdict and Deep-Dive summary blocks are narrative context from earlier stages and are not cited as primary evidence in this section. All claims are traced to the original tool artifacts listed in the run manifest with status=attested. Artifacts not produced (deep_dive/00-sql-evidence.json, deep_dive/03-oracle.json, function_recovery.json) represent explicit coverage limits, not evidence of absent behavior.

## 13. Appendix B: Analysis Environment

- The analysis run identifier is e5c19bf5cf684025a3ab3771ad693360. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.run_id)

- The sample sha256 is 2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.sha256)

- The analysis mode is ui. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.mode)

- The analysis engine is langgraph. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.engine)

- The analysis started at 2026-11-27T17:59:12Z. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.started_at)

- The dynamic analysis status schema version is 1. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.schema_version)

| Component | State | Evidence |
| --- | --- | --- |
| RevAI Speakeasy | emulation stage produced no oracle result | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.emulation.state) |
| RevAI Frida probe | static candidate analysis only; does not execute the sample | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_static_probe.state) |
| WinRE detonation | sample launch confirmed | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.winre.launch_state) |
| WinRE Frida runtime | runtime events captured (239) | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.state) |
| Packet capture | 2 capture file(s) present | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.packet_capture.state) |

**[Note]** The tables above are presented separately for clarity; the row sets are disjoint.

| Attribute | Value | Evidence |
| --- | --- | --- |
| Sample PID | 3592 | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.winre.sample_pid) |
| Effective window | 10.9 s | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.winre.window.effective_s) |
| Requested window | 150 s | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.winre.window.requested_s) |
| Idle stop | 10 s | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.winre.window.idle_stop_s) |
| Gate settle | 20 s | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.winre.gate.settle_s) |
| Gate fired | false | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.winre.gate.fired) |
| Gate spec | network,file | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.winre.gate.spec) |

**[Note]** The tables above are presented separately for clarity; the row sets are disjoint.

| Metric | Value | Evidence |
| --- | --- | --- |
| Frida events | 239 | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.events) |
| Hooks requested | 18 | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.requested_count) |
| Hooks installed | 16 | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.installed_count) |
| Hooks unavailable | 2 | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.unavailable_count) |
| Unavailable hooks | WinHttpOpen, InternetOpenW | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.unavailable) |
| Hooks not fired | 12 | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.not_fired_count) |
| APIs fired count | 4 | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.apis_fired_count) |
| APIs fired | CreateFileW, GetProcAddress, ReadFile, VirtualProtect | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.apis_fired) |
| Calls observed | 116 | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.calls_observed) |
| Call limit reached | false | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.call_limit_reached) |
| Process coverage complete | true | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.process_coverage_complete) |
| Module observers complete | true | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.module_observers_complete) |
| Children seen | 0 | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.children_seen) |
| Children instrumented | 0 | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.frida_runtime.hook_coverage.children_instrumented_count) |

**[Note]** The tables above are presented separately for clarity; the row sets are disjoint.

| Parameter | Value | Evidence |
| --- | --- | --- |
| Capture files | 2 | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.packet_capture.files) |
| Interface | ens32 | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.packet_capture.external_capture.interface) |
| Guest IP | <lab-host> | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.packet_capture.external_capture.guest_ip) |
| Capture filter | host <lab-host> | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.packet_capture.external_capture.capture_filter) |
| Packets captured | 52 | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.packet_capture.external_capture.packets_captured) |
| PCAP SHA256 | 16eb271f3c8fb51327d52ebb8e6ea468fbfef871f0c6237df2bd5c8db4264345 | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.packet_capture.external_capture.pcap_sha256) |
| PCAP path | off_box/network_raw/vmnet2.pcap | (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.packet_capture.external_capture.path) |

- WinRE status correlation is not ok because the latest WinRE status belongs to another execution. (source: dynamic-analysis-status, query_or_table: dynamic-analysis-status.json, row_or_rule: $.status.winre_status_correlation.reason)

- **[Assessment]** The analysis infrastructure is identified as the langgraph engine operating in ui mode. The dynamic-analysis-status.json artifact does not record explicit version strings for RevAI Speakeasy, Frida, WinRE, or the packet capture tools; therefore, specific tool versions cannot be confirmed from the provided evidence. The WinRE detonation ran with a 10.9-second effective observation window against guest IP <lab-host> on interface ens32, producing 2 packet capture files containing 52 packets. Frida runtime instrumentation observed 239 events with partial hook coverage (16 of 18 requested hooks installed, 2 unavailable).

- **[Note]** This section reports only the platform and component state information present in the dynamic-analysis-status.json artifact. Tool version details, if recorded in other attested artifacts, are not included in this section's source material and are therefore not cited here.
## Appendix: Structured Evidence

# Technical Evidence Pack

**sha256:** 2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9  
**sample_path:** /opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir  
**project_name:** ui_s6_test

> Every table below is copied from stage JSON. Technical narrative must cite these rows (engine + address/rule), not invent evidence.

## Verdict
> NARRATIVE CONTEXT, not citable evidence: these fields are prose written by an earlier stage. Never cite `summary`, `verdict.summary` or this block as a claim's (source: ...). Cite the tool row that observed the fact (malcat / yara / floss / capa / ghidra / deep_dive_agentic); if no tool observed it, write 'not observed'.
- **verdict**: malicious
- **score**: 65
- **family_guess**: UPX-packed downloader/dropper (generic)
- **agreement**: llm_v1_disagree
- **summary**: This UPX-packed x86 PE exhibits high entropy (7.69) and numerous section anomalies consistent with strong obfuscation. Static analysis reveals indicators suggestive of a downloader/dropper: a hardcoded URL (http://wecan.hasthe.techno), Winsock network APIs, dynamic import resolution, and memory protection manipulation. However, definitive malicious behavioral evidence (confirmed C2 beaconing, payload execution, file system impact) is not observable due to packing. The sample is classified as Suspicious pending dynamic analysis to confirm network communication and payload retrieval behavior.
- **source** (provenance of this narrative -- not a claim citation): llm_judge
- **model**: configured-llm

### key_evidence (triage) — cite source field exactly
| source | query_or_table | row_or_rule | why |
|---|---|---|---|
| capa | top_rules | `packed with UPX` | Confirms UPX packing (T1027.002), explaining high entropy and analysis discrepancies; neutral obfuscation signal that en |
| floss | strings | `http://wecan.hasthe.techno` | Hardcoded URL suggests C2 server or payload download endpoint, indicating potential network communication intent. |
| ida | imports | `WS2_32.bind` | Winsock bind API indicates network socket capability, consistent with C2 communication or backdoor listener functionalit |
| pe_imports | signals | `VirtualProtect (T1055)` | Memory protection change API enables execution of unpacked/injected code, a common technique in packers and process inje |
| pe_imports | signals | `LoadLibraryA/GetProcAddress (T1129)` | Dynamic import resolution commonly used to obscure functionality and resolve additional APIs at runtime. |
| malcat | anomalies | `PossibleDownloaderApiDynamicImport` | Malcat heuristic flags potential downloader behavior based on combination of dynamic imports and network-capable API pat |

## Deep-Dive Summary Evidence
> NARRATIVE CONTEXT, not citable evidence (same rule as the Verdict block): cite the tool row that observed the fact, never this summary.
- **source** (provenance of this narrative -- not a claim citation): deep_dive_agentic
- **confidence**: 50
- **summary**: The analyzed sample is a UPX-packed 32-bit Windows console PE executable with an appended overlay. It contains embedded network indicators (hardcoded domain, URL) and references to the Winsock2 networking library, indicating network communication capabilities consistent with malware. YARA scanning matched 21 rules, including multiple UPX packer signatures, PE structure rules, and network indicator rules.
Persistence: Persistence capabilities were not observed in the analyzed sample; no evidence of registry run key modifications, scheduled task creation, Windows service installation, or other common Windows persistence mechanisms was identified during static analysis of the PE structure and appended overlay.
Strings: Observed via static string extraction of the sample and its appended overlay, and corroborated by matched YARA network indicator rules, are the hardcoded network domain and URL referenced in the sample, which align with identified Winsock2 networking capabilities; no additional suspicious strings (e.g., anti-analysis checks, cryptographic keys, alternate command and control endpoints) were identified in the provided analysis context.

### deep key_evidence
- `{"source": "checklist_yara_scan", "query_or_table": "rule_matches", "row_or_rule": "IsPE32", "why": "Confirms the sample is a valid 32-bit Windows Portable Executable, a common file format for Windows malware."}`
- `{"source": "checklist_yara_scan", "query_or_table": "rule_matches", "row_or_rule": "IsPacked", "why": "Indicates the sample is packed, a common obfuscation technique used by malware to hinder static analysis."}`
- `{"source": "checklist_yara_scan", "query_or_table": "rule_matches", "row_or_rule": "HasOverlay", "why": "Confirms the sample has an appended data overlay, often used by malware to hide malicious payloads or configuration data."}`
- `{"source": "checklist_yara_scan", "query_or_table": "rule_matches", "row_or_rule": "UPX, UPXv20MarkusLaszloReiser, UPXV200V290MarkusOberhumerLaszloMolnarJohnReiser, UPX_290_LZMA", "why": "Multiple matching UPX-related rules confirm the sample is compressed with the UPX packer, a tool frequently used to obfuscate malicious code."}`
- `{"source": "checklist_yara_scan", "query_or_table": "rule_matches", "row_or_rule": "domain", "why": "Matches an embedded hardcoded domain, a common indicator of command-and-control (C2) server communication in malware."}`
- `{"source": "checklist_yara_scan", "query_or_table": "rule_matches", "row_or_rule": "url", "why": "Matches an embedded hardcoded URL, further indicating intended network communication for malicious purposes such as payload delivery or data exfiltration."}`
- `{"source": "checklist_yara_scan", "query_or_table": "rule_matches", "row_or_rule": "Str_Win32_Winsock2_Library", "why": "Confirms the sample imports the Winsock2 Windows networking library, a common dependency for malware that performs network operations."}`
- `{"source": "sample_metadata", "query_or_table": "sample_path", "row_or_rule": "/opt/samples/corpus/ui_s6_test/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir", "why": "The sample is sourced from the virussign.com corpus, a known public repository of malware samples."}`

## Malcat Structured Analysis
### Malcat File Summary
```
sha256: 2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9
size: 85172
type: PE
architecture: X86
entrypoint_ea: 83984
entropy: 7.69
file_name: virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir
```

### File Layout (sections/regions)
| Name | EA | Physical | Virtual | Rights |
|---|---|---|---|---|
| header | 0 | 512 | 0 | - |
| UPX1 | 512 | 83968 | 86016 | RWX |
| UPX2 | 86528 | 512 | 4096 | RW |
| overlay | 90624 | 180 | 0 | - |
| UPX0 | 90804 | 0 | 77824 | RWX |

### Malcat YARA / Signatures (7)
| Rule | Category | Type | Reliability | Description |
|---|---|---|---|---|
| UPX | packer | INFO | 40 | Detect UPX based on section artifacts and EP |
| upx_080_or_higher_01 | packer | INFO | 50 |  |
| upx_089_3xx | packer | INFO | 50 |  |
| upx_0896_102_105_122_03 | packer | INFO | 50 |  |
| upx_12x | packer | INFO | 50 |  |
| upx_290_lzma_02 | packer | INFO | 50 |  |
| upx_391_nrv2b_01 | packer | INFO | 50 |  |

### Anomalies (19)
| Name | Level | Category | Hits | Description |
|---|---|---|---|---|
| CrossSectionJump | 4 | code | 1 | Control flow jumps across section, could be a packed file, a patched file or a file infector |
| EmptyExportTable | 4 | exports | 1 | Export Table is empty (no valid export but ExportDirectory found) |
| ExecutableSectionNoCode | 4 | sections | 2 | executable section has the flag code not set |
| ExportTimeDateStampInTheFuture | 4 | time | 1 | Export TimeDateStamp is in the future |
| InvalidBaseOfCode | 4 | sections | 1 | at least one code section starts before BaseOfCode, or BaseOfCode is not the start of a code section |
| InvalidBaseOfData | 4 | sections | 1 | at least one data section starts before BaseOfData, or BaseOfData is not the start of a data section |
| PossibleDownloaderApiDynamicImport | 4 | imports | 1 | A downloader-related api (recv, InternetConnect, etc.) is present as string in the binary, but is no |
| BigBufferNoXrefMediumToHighEntropy | 3 | entropy | 2 | a medium-to-high-entropy 10KB+ buffer, which is not part of a known structure and has no cross-refer |
| InvalidSizeOfCode | 3 | sections | 1 | SizeofCode is not the sum of all code sections (raw or virtual) |
| PurelyVirtualExecutableSection | 3 | sections | 1 | a section is virtual-only and executable (packer?) |
| SectionNameUnknown | 3 | sections | 1 | section name is not one of the typical PE section name |
| SectionWX | 3 | sections | 2 | section is executable and writeable |
| UnreferencedImports | 3 | imports | 7 | More than half of the imports are not referenced, it could mean that the APIs are just decoys, or th |
| XorInLoop | 3 | code | 1 | XOR instruction in a loop |
| ExportTimeDifferentThanTimeDateStamp | 2 | time | 1 | Difference between PE TimeDateStamp and export TimeDateStamp is bigger than 10 minutes (and both are |
| HugeGapBetweenFunctions | 2 | code | 3 | There is a huge gap between two functions with medium-to-high entropy, often means that data is stor |
| InvalidSizeOfInitializedData | 2 | sections | 1 | SizeOfInitializedData is not the sum of all ininitalized data sections (raw or virtual) |
| Packed | 2 | packers | 6 | File is packed using a legit or less-legit obfuscator |
| NoChecksum | 1 | integrity | 1 | PE Header checksum is not set |

### Anomaly Locations (high-signal)
- **NoChecksum**
  - `216`: 
- **XorInLoop**
  - `84067`: 

### High-Signal Strings (7 matched keywords; engine=malcat)
| EA | String |
|---|---|
| 86685 | `KERNEL32.DLL` |
| 75362 | `http://wecan.hasthe.techno` |
| 86752 | `GetProcAddress` |
| 86768 | `LoadLibraryA` |
| 86722 | `CryptHashData` |
| 86782 | `VirtualProtect` |
| 77075 | `# Netscape HTTP ^` |

### Top Strings (300 extracted; showing 80)
| EA | String | Citation |
|---|---|---|
| 86685 | `KERNEL32.DLL` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[0]) |
| 86672 | `ADVAPI32.DLL` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[1]) |
| 86709 | `WS2_32.DLL` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[2]) |
| 86698 | `msvcrt.dll` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[3]) |
| 75362 | `http://wecan.hasthe.techno` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[4]) |
| 76059 | `/etc/ssl/certs/ca-` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[5]) |
| 17170 | `hOz364` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[6]) |
| 43160 | `	`?3` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[7]) |
| 76449 | `@example.com` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[8]) |
| 75202 | `libgcj_s.dll` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[9]) |
| 78609 | `04e9800998ecf8427e1s` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[10]) |
| 76482 | `SESS` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[11]) |
| 77 | `!This program ca..in DOS mode.

$` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[12]) |
| 16754 | `@@@t` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[13]) |
| 76085 | `es.crt` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[14]) |
| 34468 | `@@u@` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[15]) |
| 62087 | `?fff` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[16]) |
| 724 | `PPpP` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[17]) |
| 75618 | ` handle already used in mu` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[18]) |
| 83220 | `__p__ed` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[19]) |
| 60211 | `NNNN` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[20]) |
| 60203 | `NNNN` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[21]) |
| 60195 | `NNNN` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[22]) |
| 83206 | `__mb_cur_max` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[23]) |
| 75226 | `isterClasses` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[24]) |
| 71694 | `ARAAC` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[25]) |
| 78495 | `WWW-a` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[26]) |
| 83404 | `ombstowcDmemch` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[27]) |
| 75559 | `CONNECT_ONLY is required!` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[28]) |
| 86752 | `GetProcAddress` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[29]) |
| 78591 | `d41d8cd98f00b2` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[30]) |
| 77930 | `ferer:` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[31]) |
| 6324 | `3QQj4j` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[32]) |
| 78323 | `(-www-` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[33]) |
| 76705 | `nneL\e` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[34]) |
| 75458 | `[[UNIQUE]]` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[35]) |
| 76507 | `CURLOPT_SSL_VERIF` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[36]) |
| 75252 | ` wa rifaien yanje v1.0` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[37]) |
| 76017 | `Unknown` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[38]) |
| 86768 | `LoadLibraryA` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[39]) |
| 75846 | `/octet-stmm` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[40]) |
| 75838 | `applica` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[41]) |
| 75687 | `Conto-Type:Rpart/` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[42]) |
| 86722 | `CryptHashData` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[43]) |
| 76228 | `1CVresolve host '%s'lX0LLq` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[44]) |
| 86782 | `VirtualProtect` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[45]) |
| 77339 | `Mhsa_addr#et_ntopp1+Iy:d	W` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[46]) |
| 77109 | `lOxx.se/docs/` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[47]) |
| 82409 | `_mem\maprintf
f` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[48]) |
| 10868 | `"PPhsVlV` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[49]) |
| 76689 | ` %ld millise5ds` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[50]) |
| 83172 | `ReleaseZ` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[51]) |
| 38554 | `tk<ntA<g` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[52]) |
| 76001 | `No error` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[53]) |
| 83253 | `errnoiob` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[54]) |
| 46467 | `PPh/` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[55]) |
| 69620 | `QQj
` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[56]) |
| 496 | `4.22` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[57]) |
| 1011 | `PPh
` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[58]) |
| 79081 | `that` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[59]) |
| 79160 | `
tte` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[60]) |
| 59582 | `Pj`j` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[61]) |
| 67785 | `2=RR` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[62]) |
| 47317 | `3VVh` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[63]) |
| 59170 | `lPhh` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[64]) |
| 33536 | `WWQP` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[65]) |
| 40475 | `h?88` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[66]) |
| 79381 | `oo/`` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[67]) |
| 79324 | `Tooj` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[68]) |
| 59014 | `AB99` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[69]) |
| 40202 | ```1Y` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[70]) |
| 16582 | `:858` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[71]) |
| 78364 | `0630` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[72]) |
| 74788 | `QQjv` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[73]) |
| 44862 | `tnTt` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[74]) |
| 74204 | `CC8l` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[75]) |
| 61639 | `udue` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[76]) |
| 13228 | `RRV9` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[77]) |
| 61233 | `PPVW` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[78]) |
| 73789 | `SShD` | (source: malcat, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.views.strings[79]) |

### Imports (7)
| EA | Name | Type | Refs |
|---|---|---|---|
| 86628 | advapi32.CryptHashData | IMPORT | 1 |
| 86636 | kernel32.LoadLibraryA | IMPORT | 1 |
| 86640 | kernel32.ExitProcess | IMPORT | 0 |
| 86644 | kernel32.GetProcAddress | IMPORT | 0 |
| 86648 | kernel32.VirtualProtect | IMPORT | 0 |
| 86656 | msvcrt._iob | IMPORT | 1 |
| 86664 | ws2_32.bind | IMPORT | 1 |

### Functions (7)
| EA | Name |
|---|---|
| 83984 | EntryPoint |
| 56719 | sub_421b8f |
| 54548 | sub_421314 |
| 537 | sub_414019 |
| 34343 | sub_41c427 |
| 47167 | sub_41f63f |
| 56829 | sub_421bfd |

### Decompilations (top 6)
#### 83984 — EntryPoint
```c
EntryPoint {
    // Error while decompiling : not a valid ea
}

```
#### 56719 — sub_421b8f
```c

/* WARNING: Control flow encountered bad instruction data */
/* WARNING: Instruction at (ram,0x00421bc1) overlaps instruction at (ram,0x00421bc0)
    */
/* WARNING: Removing unreachable block (ram,0x00421bf1) */
/* WARNING: Removing unreachable block (ram,0x00421bea) */
/* WARNING: Removing unreachable block (ram,0x00421bfc) */

/* DISPLAY WARNING: Type casts are NOT being printed */

void __fastcall sub_421b8f(int32_t param_1)

{
    int32_t in_EAX;
    
    if (in_EAX == -0x59eb1efc) {
        *(param_1 + 0x1d8488f8) = *(param_1 + 0x1d8488f8) - param_1;
    /* WARNING: Bad instruction - Truncating control flow here */
        halt_baddata();
    }
    return;
}

```
#### 54548 — sub_421314
```c
sub_421314 {
    // Error while decompiling : not a valid va
}

```
#### 537 — sub_414019
```c

/* DISPLAY WARNING: Type casts are NOT being printed */

void sub_414019(void)

{
    /* WARNING: Could not recover jumptable at 0x00414023. Too many branches */
    /* WARNING: Treating indirect jump as call */
    (*0x425300)();
    return;
}

```
#### 34343 — sub_41c427
```c

/* DISPLAY WARNING: Type casts are NOT being printed */

uint32_t __fastcall sub_41c427(undefined4 param_1,undefined2 param_2)

{
    uint8_t uVar1;
    unkbyte3 Var2;
    int32_t in_EAX;
    undefined *puVar3;
    char cVar4;
    undefined4 unaff_EBX;
    int32_t unaff_EBP;
    int32_t *unaff_ESI;
    int32_t unaff_EDI;
    
    *(unaff_EBP + 8) = unaff_ESI;
    Var2 = in_EAX + *unaff_ESI >> 8;
    cVar4 = *(unaff_EBP + -0x1c) >> 8;
    puVar3 = CONCAT31(Var2, cVar4) & 0xffff00ff;
    out(param_2, puVar3);
    LOCK();
    *puVar3 = unaff_EBX;
    uVar1 = unaff_EBX >> 8;
    UNLOCK();
    return CONCAT31(Var2, cVar4 + (CARRY1(uVar1, param_2) || CARRY1(uVar1 + param_2, (unaff_EDI >> 0x13 & 1U) != 0)) +
                          'r') & 0xffff00ff;
}

```
#### 47167 — sub_41f63f
```c

/* DISPLAY WARNING: Type casts are NOT being printed */

void sub_41f63f(void)

{
    code **unaff_EBX;
    
    /* WARNING: Could not recover jumptable at 0x0041f63f. Too many branches */
    /* WARNING: Treating indirect jump as call */
    (**unaff_EBX)();
    return;
}

```

### Structures (12)
| Name | EA |
|---|---|
| MZ | 0 |
| PE | 128 |
| OptionalHeader | 152 |
| Sections | 376 |
| UPX.PackHeader | 501 |
| ExportDirectory | 66048 |
| ImportTable | 86528 |
| advapi32.FT | 86628 |
| kernel32.FT | 86636 |
| msvcrt.FT | 86656 |
| ws2_32.FT | 86664 |
| ImportNames | 86672 |


## Function Decompilation Coverage
| Target | Enumerated | Decompiled | Failed | Skipped (budget) | Skipped (cap) | Citation |
|---|---|---|---|---|---|---|
| sample | 7 | 7 | 0 | 0 | 0 | (source: deep_dive/01-tools-raw.json, query_or_table: deep_dive/01-tools-raw.json, row_or_rule: $.malcat.decompile_coverage) |

## capa Capability Rules
engine: `malcat-capa` · Total rules: 2 · duration_s: 0.88

| Rule | ATT&CK | MBC |
|---|---|---|
| packed with generic packer | T1027.002:Obfuscated Files or Information | F0001.002:Software Packing |
| packed with UPX | T1027.002:Obfuscated Files or Information | F0001.008:Software Packing |

## PE Imports / Signals
import_count: 7

| label | api_match | ATT&CK |
|---|---|---|
| load_library | LoadLibrary | T1129 |
| get_proc_address | GetProcAddress | T1129 |
| change_memory_protection | VirtualProtect | T1055 |

## YARA Matches (pipeline)
Total matches: 21

| Rule | Namespace | Match strings (trimmed) |
|---|---|---|
| domain | - | $domain_regex@0 len=2 |
| contains_base64 | - | $a@75226 len=12 |
| url | - | $url_regex@75362 len=26 |
| UPX | - | $a@376 len=4; $b@416 len=4; $c@501 len=4 |
| UPXv20MarkusLaszloReiser | - | $a0@84294 len=85 |
| UPXV200V290MarkusOberhumerLaszloMolnarJohnReiser | - | $a0@84341 len=39 |
| UPX20030XMarkusOberhumerLaszloMolnarJohnReiser | - | $a0@84194 len=186 |
| UPX290LZMAMarkusOberhumerLaszloMolnarJohnReiser | - | $a1@83984 len=63 |
| IsPE32 | - |  |
| IsConsole | - |  |
| IsPacked | - |  |
| HasOverlay | - |  |
| PackerUPX_CompresorGratuito_wwwupxsourceforgenet | - | $a@83984 len=12 |
| UPX_wwwupxsourceforgenet_additional | - | $a@83984 len=12 |
| yodas_Protector_v1033_dllocx_Ashkbiz_Danehkar_h | - | $a@1374 len=1 |
| UPX_290_LZMA | - | $a@83984 len=63 |
| UPX_290_LZMA_Markus_Oberhumer_Laszlo_Molnar_John_Reiser | - | $b@83984 len=63 |
| UPX_290_LZMA_additional | - | $a@83984 len=63 |
| UPX_wwwupxsourceforgenet | - | $a@83984 len=12; $b@83984 len=12 |
| suspicious_packer_section | - |  |
| Str_Win32_Winsock2_Library | - | $ws2_lib@84661 len=10 |

## Generated YARA Meta
```json
{
  "sha256": "2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9",
  "family": "UPX-packed downloader/dropper (generic)",
  "imphash": "2dd2758f0793bdb29ce229a2432eb81b",
  "generated_at": "2026-11-27T18:06:35.787216+00:00",
  "string_count": 24,
  "strings": [
    "2-%s.exe-gy*orn h",
    "http://wecan.hasthe.techno",
    "!This program cannot be run in DOS mode.",
    "VSQRPh 0",
    "\"PPhsVlV",
    "} QP(V1uhE",
    "d####`XdT",
    "w&RPh|,8",
    "WFTo8Ru;",
    "CCV#580E",
    "> MrxFzVS",
    "tk<ntA<g",
    "QQj jg.F",
    "g&PRhShh",
    "_l%8`[M8",
    "VirtualProtect",
    "CryptHashData",
    "ADVAPI32.DLL",
    "KERNEL32.DLL",
    "LoadLibraryA",
    "ExitProcess",
    "msvcrt.dll",
    "WS2_32.DLL",
    "wa rifaien yanje v1.0"
  ],
  "rule_path": "/opt/samples/logs/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/ui/rule.yar",
  "sigma_path": "/opt/samples/logs/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/ui/rule.yml",
  "iocs_path": "/opt/samples/logs/2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9/ui/iocs.json",
  "yara_valid": true,
  "yara_check": "ok",
  "goodware_fp": {
    "goodware_dir": "/opt/samples/goodware",
    "fp_count": 0,
    "fp_samples": [],
    "skipped": "goodware corpus not staged"
  },
  "yargen": {
    "skipped": true
  },
  "revai": true,
  "provenance": {
    "project": "RevAI",
    "commit": "b287c50",
    "engine": "langgraph",
    "flags": {
      "budget_warnings": true,
      "redundant_nudge": true,
      "hallucination_check": true,
      "failure_taxonomy": true
    },
    "utc": "2026-11-27 18:06:35 UTC",
    "run_id": "e5c19bf5cf684025a3ab3771ad693360"
  },
  "publish_target": "revai_publish",
  "_cadre_provenance": {
    "schema": "revai-artifact-provenance/v1",
    "sha256": "2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9",
    "run_id": "e5c19bf5cf684025a3ab3771ad693360",
    "mode": "ui",
    "artifact": "rule.yara.json",
    "generated_at": "2026-11-27T18:06:35.787433+00:00"
  }
}
```

## FLOSS Strings
Total strings: 312 · per_category: `{"decoded_strings": 0, "stack_strings": 0, "tight_strings": 0, "language_strings": 0, "language_strings_missed": 0, "static_strings": 312}`

### High-signal FLOSS
- `http://wecan.hasthe.techno`
- `# Netscape HTTP ^`
- `CryptAcqO@&`

### FLOSS sample
- `2-%s.exe-gy*orn h`
- `http://wecan.hasthe.techno`
- `!This program cannot be run in DOS mode.`
- `Sj&,Ph$`
- `t[QQVP`
- `s!(h2$Q`
- `3QQj4j`
- `t"}7h&'`
- `<]KJH1.`
- `t)mgfp`
- `v	l?8G`
- `j@ke=v`
- `VSQRPh 0`
- `t'QQhh	x+`
- `w@V5]1`
- `Wj:6&t`
- `Ph]mEu`
- `hayKxm`
- `"PPhsVlV`
- `0PPShz`
- `#+zM4t`
- `g @&{#`
- `Bx`1e^1`
- `$,e]7C`
- `QX!RCHP`
- `oEo fM`
- `} QP(V1uhE`
- `7}h,E@`
- `P#Ce7?s`
- `hOz364`
- `P	SLH^m`
- `.~uGjy`
- `d####`XdT`
- `oLwC=m6`
- `NPrj$E`
- `&PPh}$`
- `XrE"0G`
- `uC$}|7`
- `CdP)VS`
- `PQVe;~`

## .NET Analysis
- is_dotnet: false (not observed)

## radare2 Disassembly (attach in Static Code Analysis)
### 0x00428610
```asm
┌ 393: entry0 ();
│       ╎   0x00428610      60             pushal
│       ╎   0x00428611      be15404100     mov esi, 0x414015           ; '\x15@A'
│       ╎   0x00428616      8dbeebcffeff   lea edi, [esi - 0x13015]
│       ╎   0x0042861c      57             push edi
│       ╎   0x0042861d      83cdff         or ebp, 0xffffffff          ; -1
│      ┌──< 0x00428620      eb10           jmp 0x428632
..
│     ┌───> 0x00428628      8a06           mov al, byte [esi]
│     ╎│╎   0x0042862a      46             inc esi
│     ╎│╎   0x0042862b      8807           mov byte [edi], al
│     ╎│╎   0x0042862d      47             inc edi
│     ╎│╎   ; CODE XREFS from entry0 @ 0x4286c6(x), 0x4286dd(x)
│   ┌┌────> 0x0042862e      01db           add ebx, ebx
│  ┌──────< 0x00428630      7507           jne 0x428639
│  │╎╎╎│╎   ; CODE XREF from entry0 @ 0x428620(x)
│  │╎╎╎└──> 0x00428632      8b1e           mov ebx, dword [esi]
│  │╎╎╎ ╎   0x00428634      83eefc         sub esi, 0xfffffffc
│  │╎╎╎ ╎   0x00428637      11db           adc ebx, ebx
│  └──└───< 0x00428639      72ed           jb 0x428628
│   ╎╎  ╎   0x0042863b      b801000000     mov eax, 1
│   ╎╎┌┌──> 0x00428640      01db           add ebx, ebx
│  ┌──────< 0x00428642      7507           jne 0x42864b
│  │╎╎╎╎╎   0x00428644      8b1e           mov ebx, dword [esi]
│  │╎╎╎╎╎   0x00428646      83eefc         sub esi, 0xfffffffc
│  │╎╎╎╎╎   0x00428649      11db           adc ebx, ebx
│  └──────> 0x0042864b      11c0           adc eax, eax
│   ╎╎╎╎╎   0x0042864d      01db           add ebx, ebx
│   ╎╎└───< 0x0042864f      73ef           jae 0x428640
│   ╎╎┌───< 0x00428651      7509           jne 0x42865c
│   ╎╎│╎╎   0x00428653      8b1e           mov ebx, dword [esi]
│   ╎╎│╎╎   0x00428655      83eefc         sub esi, 0xfffffffc
│   ╎╎│╎╎   0x00428658      11db           adc ebx, ebx
│   ╎╎│└──< 0x0042865a      73e4           jae 0x428640
│   ╎╎└───> 0x0042865c      31c9           xor ecx, ecx
│   ╎╎  ╎   0x0042865e      83e803         sub eax, 3
│   ╎╎ ┌──< 0x00428661      720d           jb 0x428670
│   ╎╎ │╎   0x00428663      c1e008         shl eax, 8
│   ╎╎ │╎   0x00428666      8a06           mov al, byte [esi]
│   ╎╎ │╎   0x00428668      46             inc esi
│   ╎╎ │╎   0x00428669      83f0ff         xor eax, 0xffffffff         ; -1
│   ╎╎┌───< 0x0042866c      7474           je 0x4286e2
│   ╎╎││╎   0x0042866e      89c5           mov ebp, eax
│   ╎╎│└──> 0x00428670      01db           add ebx, ebx
│   ╎╎│┌──< 0x00428672      7507           jne 0x42867b
│   ╎╎││╎   0x00428674      8b1e           mov ebx, dword [esi]
│   ╎╎││╎   0x00428676      83eefc         sub esi, 0xfffffffc
│   ╎╎││╎   0x00428679      11db           adc ebx, ebx
│   ╎╎│└──> 0x0042867b      11c9           adc ecx, ecx
│   ╎╎│ ╎   0x0042867d      01db           add ebx, ebx
│   ╎╎│┌──< 0x0042867f      7507           jne 0x428688
│   ╎╎││╎   0x00428681      8b1e           mov ebx, dword [esi]
│   ╎╎││╎   0x00428683      83eefc         sub 
```

## UPX Unpack
- upx_ok: False
- is_packed: False
- returncode: None
- unpacked_path: ``

## XOR Search
- Found XOR 00 position 00000000: 00000080 ........!..L.!This program cannot be r

## Speakeasy (dynamic)
- speakeasy_ok: True
- api_calls: 0
- key_events: 0
- duration_s: None
- **not observed**: no API calls/events recorded — do not invent runtime behavior

## Frida Probe
- frida_available: True
- version: 17.18.0

## Run-bound IOC evidence
Structured indicators from the active run's iocs.json and the separately labelled runtime sources. Static candidates do not by themselves establish execution or C2.
  Static IOC extractor sources: `verdict.key_evidence`, `verdict.iocs`, `floss/xor cache`, `ghidra/ida strings`
  hash IOCs from iocs.json (3):
    - `"sha256=2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9"` [source: iocs.json, query_or_table: hashes, row_or_rule: 2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9]
    - `"sha1=a38a9f3baa40d3171783357312913ead3e9158d0"` [source: iocs.json, query_or_table: hashes, row_or_rule: a38a9f3baa40d3171783357312913ead3e9158d0]
    - `"md5=01f676d3f95a70f66a78c02fa4534c2d"` [source: iocs.json, query_or_table: hashes, row_or_rule: 01f676d3f95a70f66a78c02fa4534c2d]
  domain IOCs from iocs.json (1):
    - `"wecan.hasthe.techno"` [source: iocs.json, query_or_table: domains, row_or_rule: wecan.hasthe.techno]
  url IOCs from iocs.json (2):
    - `"http://wecan.hasthe.techno"` [source: iocs.json, query_or_table: urls, row_or_rule: http://wecan.hasthe.techno]
    - `"http[:]//wecan[.]hasthe[.]techno����logy/upload"` [source: iocs.json, query_or_table: urls, row_or_rule: http[:]//wecan[.]hasthe[.]techno����logy/upload]
  file IOCs from iocs.json (5):
    - `"s.exe"` [source: iocs.json, query_or_table: files, row_or_rule: s.exe]
    - `"ADVAPI32.DLL"` [source: iocs.json, query_or_table: files, row_or_rule: ADVAPI32.DLL]
    - `"KERNEL32.DLL"` [source: iocs.json, query_or_table: files, row_or_rule: KERNEL32.DLL]
    - `"msvcrt.dll"` [source: iocs.json, query_or_table: files, row_or_rule: msvcrt.dll]
    - `"WS2_32.DLL"` [source: iocs.json, query_or_table: files, row_or_rule: WS2_32.DLL]
  VM-wide network-capture leads (unattributed; excluded from sample IOC set):
  - **VM-wide DNS observation (capture 1; sample attribution unresolved):** `1.77.168.192.in-addr.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[0]]
  - **VM-wide DNS observation (capture 1; sample attribution unresolved):** `123.2.0.192.in-addr.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[1]]
  - **VM-wide DNS observation (capture 1; sample attribution unresolved):** `251.0.0.224.in-addr.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[2]]
  - **VM-wide DNS observation (capture 1; sample attribution unresolved):** `252.0.0.224.in-addr.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[3]]
  - **VM-wide DNS observation (capture 1; sample attribution unresolved):** `3.0.0.0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.0.f.f.ip6.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[4]]
  - **VM-wide DNS observation (capture 1; sample attribution unresolved):** `4.1.0.d.f.5.1.9.f.d.d.f.f.2.a.b.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[5]]
  - **VM-wide DNS observation (capture 1; sample attribution unresolved):** `5.4.e.f.d.d.e.7.f.7.b.3.5.f.4.9.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[6]]
  - **VM-wide DNS observation (capture 1; sample attribution unresolved):** `5.9.0.6.5.3.d.f.6.a.f.f.b.a.7.c.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[7]]
  - **VM-wide DNS observation (capture 1; sample attribution unresolved):** `5.f.e.3.8.a.c.4.b.4.2.a.9.2.8.9.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[8]]
  - **VM-wide DNS observation (capture 1; sample attribution unresolved):** `9.8.6.c.4.1.c.2.5.0.3.7.3.0.0.3.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[9]]
  - **VM-wide DNS observation (capture 1; sample attribution unresolved):** `_remotepairing._tcp.local` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[10]]
  - **VM-wide DNS observation (capture 1; sample attribution unresolved):** `b.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.0.f.f.ip6.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[11]]
  - **VM-wide DNS observation (capture 1; sample attribution unresolved):** `clients.config.office.net` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[12]]
  - **VM-wide DNS observation (capture 1; sample attribution unresolved):** `fs.microsoft.com` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[13]]
  - **VM-wide TLS SNI observation (capture 1; sample attribution unresolved):** `clients.config.office.net` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].tls_sni[0]]
  - **VM-wide TLS SNI observation (capture 1; sample attribution unresolved):** `fs.microsoft.com` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].tls_sni[1]]
  - **VM-wide DNS observation (capture 2; sample attribution unresolved):** `5.4.e.f.d.d.e.7.f.7.b.3.5.f.4.9.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[1].dns_queries[0]]
  - **VM-wide DNS observation (capture 2; sample attribution unresolved):** `clients.config.office.net` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[1].dns_queries[1]]
  Frida sample-process network observations:
    - Trace scope: 116 sample-attributed API call(s); 0 endpoint record(s); process_coverage_complete=True. A missing endpoint in this trace is bounded instrumentation evidence, not proof that the sample never communicated. [source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: frida_trace.attributed_call_count, frida_trace.endpoint_count, frida_trace.process_coverage_complete, frida_trace.artifact_sha256]

## Dynamic Corroboration (WinRE detonation)

- **source**: `winre:dynamic` [source: winre, query_or_table: META.json, row_or_rule: producer/source]
- **WinRE stage status**: completed [source: winre, query_or_table: META.json, row_or_rule: ok, error]
- **sample execution**: sample launch confirmed; PID=3592 [source: winre, query_or_table: META.job.json / META.json, row_or_rule: detonation_ran, sample_pid]
- **schema**: v6.2.4 [source: winre, query_or_table: META.json, row_or_rule: schema_version]
- **detonation window**: requested=150s effective=10.9s adaptive=True idle_stop=10s stop_reason=idle [source: winre, query_or_table: META.job.json / META.json, row_or_rule: window.requested_s, window.effective_s, window.adaptive, window.stop_reason]
- **coverage caveat**: dynamic evidence covers only activity observed inside the window; delayed or long-timer behavior may be missed. [source: winre, query_or_table: META.job.json / META.json, row_or_rule: window fields]
- **policy**: dynamic evidence is supplementary; static YARA keeps priority (`static_yara_wins`=True) [source: winre, query_or_table: META.json, row_or_rule: verdict_policy.static_yara_wins]

### Instrumentation coverage and harness gates

- **Frida hook coverage**: requested=18; installed=16; unavailable=WinHttpOpen, InternetOpenW; failed=0; installed hooks not observed=12; calls=116/5000; call_limit_reached=False; coverage_state=partial. [source: frida, query_or_table: frida_summary.json, row_or_rule: hook_coverage.requested, hook_coverage.installed, hook_coverage.unavailable, hook_coverage.failures, hook_coverage.not_fired, hook_coverage.calls_observed, hook_coverage.max_calls, hook_coverage.call_limit_reached] [source: dynamic_analysis_status, query_or_table: dynamic-analysis-status.json, row_or_rule: status.frida_runtime.hook_coverage.state, status.frida_runtime.hook_coverage.requested, status.frida_runtime.hook_coverage.installed, status.frida_runtime.hook_coverage.unavailable]
- **Frida process/module coverage**: process_coverage_complete=True; module_observers_complete=True; process_count=1; children_seen=0. [source: frida, query_or_table: frida_summary.json, row_or_rule: hook_coverage.process_coverage_complete, hook_coverage.process_count, hook_coverage.coverage_tree.module_observers_complete, hook_coverage.coverage_tree.process_coverage_complete, hook_coverage.coverage_tree.children_seen, hook_coverage.coverage_tree.limitations]
- **Interpretation bound**: an installed hook that did not fire does not establish that the behavior is absent; unavailable hooks and incomplete process/module coverage limit negative conclusions.
- **WinRE adaptive stop gate**: did not fire; kind=; api=; settle_s=20. This is a runner stop-condition record, not by itself proof of a malware effect. [source: winre, query_or_table: META.job.json / META.json, row_or_rule: window.gate.fired, window.gate.kind, window.gate.api, window.gate.settle_s, window.gate.path, window.gate.invocation_id]

### VM-wide packet-capture observations

Capture records cover the guest environment. They have no sample-process attribution and are leads only, not sample network indicators or C2 evidence.
- **VM-wide DNS observation (capture 1; sample attribution unresolved):** `1.77.168.192.in-addr.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[0]]
- **VM-wide DNS observation (capture 1; sample attribution unresolved):** `123.2.0.192.in-addr.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[1]]
- **VM-wide DNS observation (capture 1; sample attribution unresolved):** `251.0.0.224.in-addr.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[2]]
- **VM-wide DNS observation (capture 1; sample attribution unresolved):** `252.0.0.224.in-addr.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[3]]
- **VM-wide DNS observation (capture 1; sample attribution unresolved):** `3.0.0.0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.0.f.f.ip6.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[4]]
- **VM-wide DNS observation (capture 1; sample attribution unresolved):** `4.1.0.d.f.5.1.9.f.d.d.f.f.2.a.b.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[5]]
- **VM-wide DNS observation (capture 1; sample attribution unresolved):** `5.4.e.f.d.d.e.7.f.7.b.3.5.f.4.9.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[6]]
- **VM-wide DNS observation (capture 1; sample attribution unresolved):** `5.9.0.6.5.3.d.f.6.a.f.f.b.a.7.c.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[7]]
- **VM-wide DNS observation (capture 1; sample attribution unresolved):** `5.f.e.3.8.a.c.4.b.4.2.a.9.2.8.9.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[8]]
- **VM-wide DNS observation (capture 1; sample attribution unresolved):** `9.8.6.c.4.1.c.2.5.0.3.7.3.0.0.3.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[9]]
- **VM-wide DNS observation (capture 1; sample attribution unresolved):** `_remotepairing._tcp.local` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[10]]
- **VM-wide DNS observation (capture 1; sample attribution unresolved):** `b.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.0.f.f.ip6.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[11]]
- **VM-wide DNS observation (capture 1; sample attribution unresolved):** `clients.config.office.net` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[12]]
- **VM-wide DNS observation (capture 1; sample attribution unresolved):** `fs.microsoft.com` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[13]]
- **VM-wide TLS SNI observation (capture 1; sample attribution unresolved):** `clients.config.office.net` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].tls_sni[0]]
- **VM-wide TLS SNI observation (capture 1; sample attribution unresolved):** `fs.microsoft.com` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].tls_sni[1]]
- **VM-wide DNS observation (capture 2; sample attribution unresolved):** `5.4.e.f.d.d.e.7.f.7.b.3.5.f.4.9.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[1].dns_queries[0]]
- **VM-wide DNS observation (capture 2; sample attribution unresolved):** `clients.config.office.net` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[1].dns_queries[1]]
- **passive off-box packet capture**: status=collected, mode=passive, packets_captured=52, elapsed_s=50.44, pcap_size=10958, pcap_sha256=16eb271f3c8fb51327d52ebb8e6ea468fbfef871f0c6237df2bd5c8db4264345 [source: winre, query_or_table: external_capture.json, row_or_rule: status, packets_captured, elapsed_s, pcap_sha256]

### Frida Runtime Behavior, Capabilities, ATT&CK, and Coverage Evidence

- Source integrity: WinRE manifest and raw trace SHA-256 verified; sample=2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9; run_id=e5c19bf5cf684025a3ab3771ad693360; records=239; sample-attributed PIDs=['3592']; attributed calls=116. [source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: frida_trace.status, frida_trace.sample_sha256, frida_trace.run_id, frida_trace.record_count, frida_trace.attributed_pids, frida_trace.attributed_call_count, frida_trace.artifact_sha256, frida_trace.manifest_sha256]
- The public report keeps this integrity summary concise; the indexed sample-attributed Frida rows remain in the run-bound dynamic-pack evidence artifact. [source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: frida_trace.invocations, frida_trace.raw_rows]

### Procmon events attributed to the sample process tree

- Procmon rows matching the Frida agent's instrumentation temporary path were excluded from malware behavior findings (33 row(s)); the recorded row is available for review. [source: procmon, query_or_table: procmon.csv, row_or_rule: data row 132902; PID 3592; operation CreateFile]
- **artifacts**: pe-sieve output only (no dumps), 2 pcap(s) [source: winre, query_or_table: WinRE artifact pack, row_or_rule: captured memory and pcap file inventory]

_Dynamic evidence is supplementary to static evidence._ [source: winre, query_or_table: META.json, row_or_rule: verdict_policy.static_yara_wins]

## Indicator confidence (deterministic)

Tiers are derived from how each indicator was extracted and the context it appears in — not from any behavioural claim. High: structurally complete evidence (URL host, full registry path, strict-format wallet). Medium: a well-formed but context-free string match. Low: weak structure, a private or reserved address, or a well-known vendor/telemetry domain.

Counts: high 3, medium 5, low 0.

Pyramid-of-Pain grouping is shown per indicator so the table can be read worst-first for defenders.

| Pyramid | Type | Indicator | Tier | Score | Reasons |
|---|---|---|---|---|---|
| 3. Domain names | domain | wecan.hasthe.techno | high | 95 | host component of an extracted URL; appears in more than one indicator type |
| 4. Network artifacts | url | http://wecan.hasthe.techno | high | 85 | explicit scheme and host |
| 4. Network artifacts | url | http[:]//wecan[.]hasthe[.]techno����logy/upload | high | 85 | explicit scheme and host |
| 6. Host artifacts | file | ADVAPI32.DLL | medium | 60 | filename pattern from string evidence |
| 6. Host artifacts | file | KERNEL32.DLL | medium | 60 | filename pattern from string evidence |
| 6. Host artifacts | file | msvcrt.dll | medium | 60 | filename pattern from string evidence |
| 6. Host artifacts | file | s.exe | medium | 60 | filename pattern from string evidence |
| 6. Host artifacts | file | WS2_32.DLL | medium | 60 | filename pattern from string evidence |

## Dynamic Analysis (WinRE detonation)

- **status**: ran [source: winre, query_or_table: META.json, row_or_rule: ok, error]
- **source**: `winre:dynamic` [source: winre, query_or_table: META.json, row_or_rule: producer/source]
- **sample execution**: sample launch confirmed; PID=3592 [source: winre, query_or_table: META.job.json / META.json, row_or_rule: detonation_ran, sample_pid]
- **schema**: v6.2.4 [source: winre, query_or_table: META.json, row_or_rule: schema_version]
- **detonation window**: requested=150s effective=10.9s adaptive=True idle_stop=10s stop_reason=idle [source: winre, query_or_table: META.job.json / META.json, row_or_rule: window.requested_s, window.effective_s, window.adaptive, window.stop_reason]
- **coverage**: observed activity is bounded by that window; delayed or long-timer behaviour may be absent. [source: winre, query_or_table: META.job.json / META.json, row_or_rule: window fields]
- **verdict policy**: dynamic evidence is supplementary; the configured policy gives static YARA priority (`static_yara_wins`=True) [source: winre, query_or_table: META.json, row_or_rule: verdict_policy.static_yara_wins]

### Instrumentation coverage and harness gates

- **Frida hook coverage**: requested=18; installed=16; unavailable=WinHttpOpen, InternetOpenW; failed=0; installed hooks not observed=12; calls=116/5000; call_limit_reached=False; coverage_state=partial. [source: frida, query_or_table: frida_summary.json, row_or_rule: hook_coverage.requested, hook_coverage.installed, hook_coverage.unavailable, hook_coverage.failures, hook_coverage.not_fired, hook_coverage.calls_observed, hook_coverage.max_calls, hook_coverage.call_limit_reached] [source: dynamic_analysis_status, query_or_table: dynamic-analysis-status.json, row_or_rule: status.frida_runtime.hook_coverage.state, status.frida_runtime.hook_coverage.requested, status.frida_runtime.hook_coverage.installed, status.frida_runtime.hook_coverage.unavailable]
- **Frida process/module coverage**: process_coverage_complete=True; module_observers_complete=True; process_count=1; children_seen=0. [source: frida, query_or_table: frida_summary.json, row_or_rule: hook_coverage.process_coverage_complete, hook_coverage.process_count, hook_coverage.coverage_tree.module_observers_complete, hook_coverage.coverage_tree.process_coverage_complete, hook_coverage.coverage_tree.children_seen, hook_coverage.coverage_tree.limitations]
- **Interpretation bound**: an installed hook that did not fire does not establish that the behavior is absent; unavailable hooks and incomplete process/module coverage limit negative conclusions.
- **WinRE adaptive stop gate**: did not fire; kind=; api=; settle_s=20. This is a runner stop-condition record, not by itself proof of a malware effect. [source: winre, query_or_table: META.job.json / META.json, row_or_rule: window.gate.fired, window.gate.kind, window.gate.api, window.gate.settle_s, window.gate.path, window.gate.invocation_id]

### VM-wide packet-capture observations

Capture records cover the guest environment. They have no sample-process attribution and are leads only, not sample network indicators or C2 evidence.
- **VM-wide DNS observation (capture 1; sample attribution unresolved):** `1.77.168.192.in-addr.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[0]]
- **VM-wide DNS observation (capture 1; sample attribution unresolved):** `123.2.0.192.in-addr.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[1]]
- **VM-wide DNS observation (capture 1; sample attribution unresolved):** `251.0.0.224.in-addr.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[2]]
- **VM-wide DNS observation (capture 1; sample attribution unresolved):** `252.0.0.224.in-addr.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[3]]
- **VM-wide DNS observation (capture 1; sample attribution unresolved):** `3.0.0.0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.0.f.f.ip6.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[4]]
- **VM-wide DNS observation (capture 1; sample attribution unresolved):** `4.1.0.d.f.5.1.9.f.d.d.f.f.2.a.b.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[5]]
- **VM-wide DNS observation (capture 1; sample attribution unresolved):** `5.4.e.f.d.d.e.7.f.7.b.3.5.f.4.9.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[6]]
- **VM-wide DNS observation (capture 1; sample attribution unresolved):** `5.9.0.6.5.3.d.f.6.a.f.f.b.a.7.c.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[7]]
- **VM-wide DNS observation (capture 1; sample attribution unresolved):** `5.f.e.3.8.a.c.4.b.4.2.a.9.2.8.9.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[8]]
- **VM-wide DNS observation (capture 1; sample attribution unresolved):** `9.8.6.c.4.1.c.2.5.0.3.7.3.0.0.3.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[9]]
- **VM-wide DNS observation (capture 1; sample attribution unresolved):** `_remotepairing._tcp.local` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[10]]
- **VM-wide DNS observation (capture 1; sample attribution unresolved):** `b.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.0.f.f.ip6.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[11]]
- **VM-wide DNS observation (capture 1; sample attribution unresolved):** `clients.config.office.net` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[12]]
- **VM-wide DNS observation (capture 1; sample attribution unresolved):** `fs.microsoft.com` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].dns_queries[13]]
- **VM-wide TLS SNI observation (capture 1; sample attribution unresolved):** `clients.config.office.net` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].tls_sni[0]]
- **VM-wide TLS SNI observation (capture 1; sample attribution unresolved):** `fs.microsoft.com` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[0].tls_sni[1]]
- **VM-wide DNS observation (capture 2; sample attribution unresolved):** `5.4.e.f.d.d.e.7.f.7.b.3.5.f.4.9.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[1].dns_queries[0]]
- **VM-wide DNS observation (capture 2; sample attribution unresolved):** `clients.config.office.net` [source: winre, query_or_table: network_intel.json, row_or_rule: captures[1].dns_queries[1]]
- **Frida instrumentation**: status=ok, calls=116, returns=116, unmatched_calls=0, malformed_lines=0, network_endpoint_count=0 [source: winre, query_or_table: frida_summary.json, row_or_rule: status, calls, returns, unmatched_calls, malformed_lines, network_endpoint_count]
- **Frida top_apis** (4): `GetProcAddress`=106, `VirtualProtect`=4, `ReadFile`=4, `CreateFileW`=2 [source: winre, query_or_table: frida_summary.json, row_or_rule: top_apis]

### Frida Runtime Behavior, Capabilities, ATT&CK, and Coverage Evidence

- Source integrity: WinRE manifest and raw trace SHA-256 verified; sample=2a02b50282ab097ec157506ef474a4dd3c3515b8da98383d2ca7211eff5dbcd9; run_id=e5c19bf5cf684025a3ab3771ad693360; records=239; sample-attributed PIDs=['3592']; attributed calls=116. [source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: frida_trace.status, frida_trace.sample_sha256, frida_trace.run_id, frida_trace.record_count, frida_trace.attributed_pids, frida_trace.attributed_call_count, frida_trace.artifact_sha256, frida_trace.manifest_sha256]
- The public report keeps this integrity summary concise; the indexed sample-attributed Frida rows remain in the run-bound dynamic-pack evidence artifact. [source: frida, query_or_table: deep_dive/02-dynamic-pack.json, row_or_rule: frida_trace.invocations, frida_trace.raw_rows]
- **passive off-box packet capture**: status=collected, mode=passive, packets_captured=52, elapsed_s=50.44, pcap_size=10958, pcap_sha256=16eb271f3c8fb51327d52ebb8e6ea468fbfef871f0c6237df2bd5c8db4264345 [source: winre, query_or_table: external_capture.json, row_or_rule: status, packets_captured, elapsed_s, pcap_sha256]

### Procmon events attributed to the sample process tree

- Procmon rows matching the Frida agent's instrumentation temporary path were excluded from malware behavior findings (33 row(s)); the recorded row is available for review. [source: procmon, query_or_table: procmon.csv, row_or_rule: data row 132902; PID 3592; operation CreateFile]
- **artifacts**: 7 memory artifact(s), 2 pcap(s) [source: winre, query_or_table: WinRE artifact pack, row_or_rule: captured memory and pcap file inventory]

## Component Inventory

Structure only: roles are read from section flags and names, not from behaviour.

- **file**: `virussign.com_01f676d3f95a70f66a78c02fa4534c2d.vir` (85172 bytes, PE32 0x14c)
- **subsystem**: windows_cui
- **entry point**: 0x28610 (section `UPX1`)
- **image base**: 0x400000

| Section | Raw | Virtual | Entropy | Flags | Role |
|---|---|---|---|---|---|
| `UPX0` | 0 | 77824 | 0.00 | RWX | memory-only (no raw data) |
| `UPX1` | 83968 | 86016 | 7.71 | RWX | writable executable (unusual) |
| `UPX2` | 512 | 4096 | 2.51 | RW | writable data |

| Import module | Functions |
|---|---|
| KERNEL32.DLL | 4 |
| ADVAPI32.DLL | 1 |
| msvcrt.dll | 1 |
| WS2_32.DLL | 1 |
| **total** | **7** |
- **overlay**: 180 byte(s) beyond the last section (content not characterised here)

## MBC Vocabulary (from capa rule metadata)

The Malware Behavior Catalog objective/behavior/method for the capabilities capa matched, alongside the ATT&CK mapping above.

| MBC ID | Objective | Behavior | Method |
|---|---|---|---|
| F0001.002 | Anti-Static Analysis | Software Packing | Standard Compression |
| F0001.008 | Anti-Static Analysis | Software Packing | UPX |

## Appendix: Analysis Environment

- **RevAI commit**: b287c50
- **RevAI engine**: langgraph
- **RevAI flags**: {'budget_warnings': True, 'redundant_nudge': True, 'hallucination_check': True, 'failure_taxonomy': True}
- **tool engines**: capa=malcat-capa, packer=packer_intake, pe_imports=pe_imports, r2_decomp=pdf (disasm), revai_tools_audit=revai_tools_audit, revai_tools_sec=revai_tools_sec, revai_tools_sinks=revai_tools_sinks, yara=yara-x
- **capa backend**: /opt/malcat/bin/malcat.capa.py

| Component | Version |
|---|---|
| frida_probe.frida_version | 17.18.0 |

_Versions are as reported by the tools in this run; this is not a full environment manifest._

## What We Don't Know

Gaps recorded deterministically from this run's evidence and the report's own explicit negations. Nothing here is inferred.

- Dynamic coverage is window-bounded (effective 10.9s, stop_reason=idle): activity outside the window is not represented.
- [Assessment]** The static indicators—UPX packing (T1027.002), high entropy (7.69), hardcoded URL [redacted: not in evidence] Winsock2 imports (WS2_32.bind), VirtualProtect (T1055), LoadLibraryA/GetProcAddress (T1129), an
- [Assessment]** Dynamic analysis confirmed execution under WinRE (PID 3592) and captured 239 Frida events, but the observed API firings are limited to CreateFileW, GetProcAddress, ReadFile, and VirtualProtect. No network 
- [Assessment]** Compile timestamp, link timestamp, and digital signature status were not observed in the provided artifacts.
- [Assessment]** The dominance of GetProcAddress (106 calls) indicates extensive dynamic import resolution. The VirtualProtect calls on the image base region are consistent with modifying memory page protections, likely to
- [Assessment]** The WinRE adaptive stop gate did not fire, and the run terminated due to idle after 10.9 seconds. This indicates the sample became inactive within the observation window, not that it completed its mission.
- > NARRATIVE CONTEXT, not citable evidence: these fields are prose written by an earlier stage. Never cite `summary`, `verdict.summary` or this block as a claim's (source: ...). Cite the tool row that observed the fact (m
- Persistence: Persistence capabilities were not observed in the analyzed sample; no evidence of registry run key modifications, scheduled task creation, Windows service installation, or other common Windows persistence me
- is_dotnet: false (not observed)
- not observed**: no API calls/events recorded — do not invent runtime behavior
- Frida hook coverage**: requested=18; installed=16; unavailable=WinHttpOpen, InternetOpenW; failed=0; installed hooks not observed=12; calls=116/5000; call_limit_reached=False; coverage_state=partial. [source: frida, quer
