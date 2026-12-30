# Tool Stack (28 tools)

The standard-mode deep dive runs **28 tools automatically** via `TOOL_MANIFEST`,
plus **27 agent-callable tools** in the deep-dive `ToolRegistry`. The agentic deep
dive binds the **16-tool** LangGraph graph over that registry and runs the rest
through the deterministic checklist. All tools are format-aware — each runs only
when it applies to the sample's file type.

## Core tools

| Tool | What it does |
| :--- | :--- |
| **Ghidra** (SQL-first) | Static analysis via ghidrasql v0.0.7 — functions, imports, strings, decompile, plus unpacked-payload `ghidrasql --binary` queries (`payload_sql.ghidra`). ghidrasql is by Elias Bachaalany (github.com/0xeb/ghidrasql), used under the Human-Origin Source License v1.0 |
| **IDA Pro** (optional) | Same SQL-first analysis via idasql v0.0.18.1 (IDA 9.3 build) when installed. idasql is by Elias Bachaalany (github.com/allthingsida/idasql), used under the Human-Origin Source License v1.0 |
| **Malcat** | Native capa engine + full MCP analysis (triage views, constants, anomalies, decompile). Note: its `entropy` field is not whole-file entropy — `malcat_analyze` replaces it with computed whole-file Shannon bits/byte and preserves the original as `entropy_malcat_raw` |
| **capa** | Capability detection (Mandiant fallback when Malcat absent) |
| **FLOSS** | Obfuscated/decoded/stack strings |
| **YARA** | Signature scanning (in-process yara-x engine) |
| **radare2** | Disassembly / decompile |
| **Speakeasy** | Windows API emulation |
| **emulation_oracle** (`emulation_oracle.py`) | PE (all) — Bounded Speakeasy pass: dynamically resolved imports, executed-address mapping to functions, memory regions. Env-gated (`REVAI_ENABLE_EMULATION_ORACLE=1`), runs in deep-dive; evidence persisted `deep_dive/03-oracle.json` and surfaced to the agent. Oracle only — never verdicts |
| **Frida** | Static probe + runtime trace |
| **oletools** | Office/VBA macro analysis |
| **pefile / LIEF** | PE structure, entropy, imports, overlay, TLS |
| **z3** | MBA / opaque-predicate verification |
| **angr** | CFF-deflatten / symbolic execution (pipx venv; enabled via `ENABLE_DEOBFUSCATION_PASS=1`) |
| **revai-tools** (`revai_tools_sec`) | PE / ELF | Mitigations-with-consequence: PE claim-vs-fact (ASLR/DEP/CFG/GS per section flags) and ELF header-fact findings, each with an exploitation consequence note. Runs in quick_scan phase-A and the deep-dive checklist; fail-open — evidence only, never gates |
| **revai-tools** (`revai_tools_sinks`) | PE / ELF / dotnet | Dangerous-API call sites (memcpy, recv, system, …) located inside named functions via radare2 (r2); honest 0-site results recorded. Runs in quick_scan phase-A and the deep-dive checklist; fail-open |
| **revai-tools** (`revai_tools_audit`) | PE / ELF / dotnet | Sink sites with exploitable argument provenance: constant-length vs subtraction/register-source patterns, sink reachability from entry. Deep-dive checklist + agent-callable; fail-open |
| **revai-tools** (`revai_tools_iocs`) | PE / ELF / dotnet / scripts | IOC-export extension: cryptocurrency wallets (BTC/ETH) + defanged IOC merge into `iocs.json` (yara_gen) |

## Extended tools

| Tool | Applies to | What it does |
| :--- | :--- | :--- |
| **LIEF** | PE / ELF / Mach-O / dotnet | Binary structure: sections, entropy, imports, exports, imphash, overlay, TLS, Authenticode |
| **diec** (Detect It Easy CLI) | PE / ELF / Mach-O / dotnet | Packer / compiler / language identification |
| **packer_intake** (`packer_intake.py`) | PE | Deterministic packer-suspicion checklist + section entropy: exec/writable sections, EP location, raw-vs-virtual mismatch, memory-only sections, exec-section entropy, few-imports with loader APIs, embedded-payload hint. Runs in quick_scan Phase A; feeds the evidence pack |
| **pdfid** | PDF | Suspicious PDF element counts (JS, OpenAction, Launch, …) |
| **FindCrypt** | PE / ELF / dotnet | Crypto constant detection via Ghidra headless (124 signatures) |
| **GoReSym** | PE / ELF | Go binary symbol recovery (version, modules, functions) |
| **RIFT** | PE / ELF | Rust metadata: version, crates, architecture, compiler |
| **ilspycmd** | dotnet | .NET C# decompilation (headless ILSpy) |
| **pycdc** | unknown | Python bytecode (.pyc) decompilation |
| **scdbg** | PE (shellcode) | x86 shellcode emulation via Wine console exe |
| **upx_unpack** | PE (packed) | UPX unpacking for samples the packer checklist flags, so the unpacked image — not the stub — is what gets analysed |
| **dotnet_analyze** | dotnet | .NET assembly analysis: metadata, entry point, and a bounded ILSpy decompile excerpt for the agent |
| **xor_string_search** | PE / ELF | XOR-encoded string search (single- and multi-byte keys, bounded results) — encoded configs and C2 strings that plain strings miss |
| **unpack_oracle** (`unpack_oracle.py`) | PE (packed) | Emulation-assisted generic unpacking: detects memory-only executable sections, polls the emulated PC for the OEP transition, and carves the unpacked image from emulated memory (FixDump-style raw=virtual rebuild). Output: `unpacked_<name>` payload + OEP + in-memory import/IAT readout. Env-gated (`REVAI_ENABLE_UNPACK_PASS=1`), runs in deep-dive when the packer checklist flags the sample; artifacts under `logs/<sha>/unpack/` |
| **ELF wrapper** | ELF | readelf/objdump/nm structural summary |
| **signature_match** | agent-callable | Function matching vs crypto/stdlib/winapi DBs |
| **api_lookup** (`api_lookup.py`) | agent-callable (sample not required) | Offline Windows-API knowledge index: reference text, curated malicious-use notes and malapi.io attack categories for a symbol as a disassembler shows it (A/W, Nt/Zw, `__imp_`, `@N` decoration all fold), plus full-text search. Grounding only — never verdicts, never capability matching (capa owns that); fail-open when the index is absent |
| **compare_files** (`binary_diff.py`) | agent-callable (needs a second path) | Structural comparison of two binaries (loader vs payload, packed vs unpacked): sizes and hashes, imphash equality, shared/unique sections with entropy deltas, import overlap, and exact 64-byte chunk containment. Facts only — no similarity score, no family or authorship claim |
| **z3 / angr** | agent-callable | MBA deobfuscation / CFF deflatten |

## Agent-callable tools (deep-dive ToolRegistry)

### Bound to the LangGraph graph (the default engine)

ghidra_query · ida_query · ghidra_decompile · ida_decompile · capa_analyze · malcat_analyze ·
yara_scan · floss_extract · pe_import_signals · speakeasy_emulate · r2_decompile ·
z3_solve · angr_analyze · api_lookup · compare_files · load_skill

### In the registry, run by the deterministic checklist instead

signature_match · dotnet_analyze · frida_static_probe · upx_unpack ·
xor_string_search · shellcode_extract · olevba_analyze · peepdf_analyze ·
revai_tools_sec · revai_tools_sinks · revai_tools_audit

The split is deliberate: the checklist already covers the static scanners, so the
agent's inventory is the SQL-first RE core plus the extras that benefit from the
model choosing when to call them. (The legacy custom engine alias was retired in
`v2.0.0`; `langgraph` is the sole agentic engine.)

`load_skill` is bound to the agent graph as well as the registry. The deep-dive
prompt instructs the model to load a procedure before doing the work it covers,
so a name the graph cannot execute would make the instruction a dead end: the
step is consumed, the procedure never arrives, and the agent falls back to
recall — the failure the skills layer exists to prevent.

### API lookup index

`api_lookup` answers "what is this API and how is it abused?" from a local SQLite
index, so API claims are grounded instead of recalled. The index is built by
`api_index_build.py` from `assets/api_index/malapi.json` (369 curated malapi.io
APIs: malicious-use notes, attack categories, signatures, parameters).

Coverage is expandable to the full Win32 reference plus kernel DDI with
`--sdk-api <MicrosoftDocs/sdk-api checkout> --sdk-api <windows-driver-docs-ddi checkout>`
— ~46k APIs, with Microsoft's prose rendered to plain text (no HTML renderer
needed) and COM interface methods kept as a fallback that can never shadow a real
function of the same name. Documentation columns are zlib-compressed per row; the
default 369-API index is ~0.7 MB, the full corpus ~55 MB. The full build is
deployed to the VM but deliberately not committed — build it with
`scripts/build-api-index.sh`, full guide in [`api-index.md`](api-index.md).

Attribution for the bundled data lives in `assets/api_index/NOTICE.md` and inside
the index's `meta` table. The upstream asset's capa-combination layer is
deliberately not ingested — capability matching is already the pipeline's own
`capa` stage.

### Binary comparison

`compare_files` answers "is B the payload of A?" with measured facts rather than a
score: container metadata, imphash equality, section-name overlap with entropy
deltas, import overlap, and exact 64-byte chunk containment between the two files
as given. Non-PE inputs fall back to the byte-level comparison, and the output
states plainly that containment is alignment-sensitive and says nothing about
authorship. Standalone: `python3 cli.py compare <a> <b> [--json]`.

## Format-aware routing

`TOOL_MANIFEST` declares each tool's `applies_to` formats and a wall-clock timeout.
The runner only executes tools that apply to the detected file type — Speakeasy is
never required for .NET, FLOSS is never run on ELF, etc. — and each tool's timeout is
enforced so a hung scanner cannot stall the pipeline.

## revai-tools integration

The revai-tools analysis modules (PE/ELF parsers, mitigations, sink-site audit,
IOC extraction) **ship flat among the pipeline scripts** — `revai/cli.py` plus the
analysis modules (`pe.py`, `elf.py`, `mitigations.py`, `sinkcat.py`, `r2backend.py`,
…) sit next to `v2_lib.py` in the repo and deploy to `/opt/scripts/` with everything
else. The `revai_tools_*` wrappers in `v2_lib.py` run `cli.py <subcmd> <sample> --json`
as a subprocess from the scripts directory. All four are **fail-open**: an error,
timeout, or format mismatch is recorded (`error`/`skipped` +
`reason:not_applicable:<fmt>`) and never gates a stage. Results persist in
`quick_scan/00-tools-raw.json` (`revai_tools_sec` / `revai_tools_sinks`), the
deep-dive evidence pack, and `iocs.json` (`revai_tools` provenance block).

## Related

- Per-tool operational details: [`docs/OPERATE.md`](OPERATE.md)
- Install/prereqs: [`docs/PREREQUISITES.md`](PREREQUISITES.md)
- Remote dynamic companion (WinRE): [`docs/WINRE-REMOTE.md`](WINRE-REMOTE.md)
