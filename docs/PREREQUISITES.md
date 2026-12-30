# Prerequisites (required before or during setup)

## Before You Run Setup (User Prerequisites)

| # | Category | Requirement | Notes / Fix |
|---|----------|-------------|-------------|
| 1 | **Host Machine** | Workstation running VMware Workstation / VirtualBox / KVM; `ssh`, `scp`, `git` | For Combined mode, host also runs `WinRE/install/setup-winre.ps1` |
| 2 | **VM Baselines** | **REMnux / Ubuntu 24.04** (`>= 8 GB` RAM, `>= 100 GB` disk, Python 3.12/3.13, Node >= 18) + optional **Windows 10 x64 FlareVM** | WinRE detonation targets Windows 10 x64 (not Win11) |
| 3 | **3-Link Host-Only Network & Air-Gap** | Private host-only subnet connecting `<REMNUX_IP>` and `<FLARE_IP>`; **remove NAT/bridged internet from FlareVM after provisioning** | `setup-winre-capture.sh` auto-detects interface/source IP from `<FLARE_IP>` — no hardcoded subnet |
| 4 | **Windows OpenSSH ACLs** | FlareVM `sshd` running, inbound TCP/`<FLARE_SSH_PORT>` allowed, key in `C:\ProgramData\ssh\administrators_authorized_keys` | Fix ACL: `icacls C:\ProgramData\ssh\administrators_authorized_keys /inheritance:r /grant "SYSTEM:F" /grant "Administrators:F"` |
| 5 | **Optional Commercial Tools** | **IDA Pro** (`/opt/ida`) + **Malcat** (`/opt/malcat`) — both optional; Ghidra-primary works fully without them | **IDA Free trap:** never leave IDA Free installed alongside IDA Pro on FlareVM (shadows IDAPython/idasql) |
| 6 | **Secrets Strictly Off FlareVM** | Store LLM keys only in `/opt/revai/config/llm.env` (and `/opt/winre/.env` for Combined mode), `chmod 600` | **Never** place `.env` or API keys on the FlareVM guest |
| 7 | **Manual Base + GOLD Snapshots** | Take a Base snapshot before provisioning and a clean `CLEAN-GOLD` snapshot after `verify-flarevm.ps1` passes (`0 FAIL`) | Snapshot creation & revert are strictly **manual operator actions** |

RevAI expects these on the REMnux analysis VM. `install/setup-remnux.sh`
installs Python deps and will **build `ghidrasql`** when possible. Two items
are **vendor / licensed** and must be placed manually.

> **Malcat is optional, not required.** The pipeline fully works without it —
> every Malcat-dependent stage soft-fails and falls back to other engines
> (Mandiant capa, FLOSS, pe_imports, Ghidra). We strongly **recommend** it
> because its native capa engine is measurably faster and more reliable (see
> [Why Malcat's capa engine](#why-malcats-capa-engine)). Not everyone can use
> commercial tools — that is respected.

## Required

| Component | Expected path | How to get it |
|-----------|---------------|---------------|
| **Ghidra** | `/opt/ghidra` (with `support/analyzeHeadless`) | Official NSA/Ghidra build or REMnux package; symlink to `/opt/ghidra` if needed. **Ghidra 12.1+** required for ghidrasql v0.0.7 |
| **CADRE PE Loader** | `/opt/ghidra/Ghidra/Extensions/CADRE/` | Custom Ghidra PE loader extension — ensures import references are created for packed/binder PEs. Pre-installed on the deployment VM; source in `extensions/cadre-pe-loader/`. |
| **ghidrasql** | `/usr/local/bin/ghidrasql` | Installed by `install/install-ghidrasql.sh` (prefers the prebuilt Linux release from [0xeb/ghidrasql](https://github.com/0xeb/ghidrasql) with source-build fallback via [0xeb/libghidra](https://github.com/0xeb/libghidra)). **Current pinned release: ghidrasql v0.0.7.** ghidrasql is by Elias Bachaalany, used under the Human-Origin Source License v1.0 |
| **LLM API** | `/opt/revai/config/llm.env` | Copy `config/llm.env.template` and fill model / URL / key |
| **JDK 21 + CMake** | on `PATH` | Used to build LibGhidraHost + ghidrasql (setup installs via apt when missing); Gradle is provided by Ghidra's bundled wrapper |

### Upgrading ghidrasql or libghidra

`install/install-ghidrasql.sh` rebuilds from source. To upgrade a live deployment
**without** a full rebuild, install the staged release and validate it before
trusting it:

1. **Verify the artifacts first.** Check them against the release's own
   `SHA256SUMS` before installing anything.
2. **Back up what is there**, including any locally patched jar. A drop-in can
   silently discard a hotfix — the previous LibGhidraHost jar carried a
   v0.0.2-era `SymbolsRuntime.class` patch that upstream no longer shipped.
   Investigate whether the patched code path has callers before deciding; on that
   one it did not, so upstream's canonical variant was equivalent.
3. **Validate with `scripts/validate-ghidrasql-sql.py`** — run it against the
   same project *before* and *after* the swap and compare the whole query set.
   Every query our deep-dive runs is in it, so a schema or behaviour change
   shows up as a diff rather than as a silently broken deep dive.
4. **Confirm the signal extractors** still return byte-identical results on a
   stored project, then restart the service.

Install only when no run is active — a swap mid-run leaves headless servers
holding the old jar.

## Recommended (optional): Malcat

| Component | Expected path | How to get it |
|-----------|---------------|---------------|
| **Malcat** | `/opt/malcat/bin/malcat.mcp.py` + `malcat.capa.py` | **Optional** — download from [malcat.fr](https://malcat.fr/download.html), install under `/opt/malcat`, activate license. Pipeline soft-fails without it. |

**What you get:** Malcat provides (1) its native **capa engine** (`malcat.capa.py`) used as the primary capability detector, and (2) a full static-analysis MCP server (`malcat.mcp.py`) for triage views, constants, anomalies, and carved files.

**Install:**
1. Download the Linux package from https://malcat.fr/download.html (Ubuntu 24.04 build)
2. **Rename the downloaded archive to `malcat.zip`** and drop it at `internal/malcat.zip` in this repo — the setup script auto-installs from there (any Malcat version works; we intentionally don't hardcode a version suffix)
3. Extract to `/opt/malcat` so `/opt/malcat/bin/malcat.mcp.py` exists (or let `install/setup-remnux.sh` do it)
4. Install Python deps: `sudo pip3 install --break-system-packages -r /opt/malcat/requirements.txt`
5. Register the native module: `sudo bash -c 'echo /opt/malcat/bin > /usr/lib/python3/dist-packages/malcat.pth'`
6. Activate your license (run the GUI once, or the activation flow per Malcat docs)

`install/setup-remnux.sh` includes an **optional Malcat step** that performs steps 2–4 automatically if the archive is present at `internal/malcat.zip`; it soft-fails (warns and continues) if the archive is missing or the install errors.

## revai-tools (in-repo, flat)

| Component | Expected path | How to get it |
|-----------|---------------|---------------|
| **revai-tools** | `/opt/scripts/cli.py` + `/opt/scripts/{pe,elf,mitigations,sinkcat,…}.py` | Ships in this repo flat among the pipeline scripts (`revai/`) — deployed automatically with the pipeline, no extra install |
| **radare2** (sink/audit backends) | `r2` on `PATH` | Standard REMnux package (also installed by `install/setup-remnux.sh`) |

**Fail-open contract:** the `revai_tools_*` wrappers in `v2_lib.py` run
`cli.py <subcmd> <sample> --json` as a subprocess from the scripts directory. A
missing radare2, error, timeout, or format mismatch is recorded (`error` / `skipped`
+ `reason:not_applicable:<fmt>`) and never gates a stage — the pipeline remains fully
functional without it.

### Why Malcat's capa engine

Measured 10-sample benchmark on real malware (Malcat 0.9.15 native vs Mandiant capa 9.4.0 vs capa-rs):

| Metric | Winner |
|--------|--------|
| **Speed** | **Malcat** — ~1–7s on all 10 samples; Mandiant 0.6–145s when it finishes, 3/10 timeout at 300s |
| **Reliability** | **Malcat** — 10/10 OK; Mandiant 7/10; capa-rs 2/10 (SMDA/parse failures) |
| **Usable signal on hard samples (3–8 MB, installer/packer-packed)** | **Malcat only** — Mandiant times out |

Full per-sample table is in [`docs/malcat-capa-engine.md`](malcat-capa-engine.md). If Malcat is absent, the pipeline falls back to Mandiant capa automatically — results are still honest, just potentially slower or incomplete on hard samples.

## Extended tool stack (V7)

These tools are wired into `TOOL_MANIFEST` and run automatically per file format
when the standard-mode deep-dive battery runs; the agentic deep dive reaches the
static ones through its deterministic checklist instead. Installed on the
deployment VM; the exact install steps vary by tool (see below).

| Tool | Applies to | What it does |
|------|-----------|--------------|
| **LIEF** | PE / ELF / Mach-O / dotnet | Binary structure: section entropy, imports, exports, imphash, overlay, TLS, Authenticode |
| **diec** (Detect It Easy CLI) | PE / ELF / Mach-O / dotnet | Packer / compiler / language identification |
| **pdfid** | PDF | Suspicious PDF element counts (JS, OpenAction, Launch, etc.) |
| **FindCrypt** | PE / ELF / dotnet | Crypto constant detection via Ghidra headless (124 signatures) |
| **GoReSym** | PE / ELF | Go binary symbol recovery (version, modules, functions) |
| **RIFT** | PE / ELF | Rust metadata: version, crates, architecture, compiler |
| **ilspycmd** | dotnet | .NET C# decompilation (headless ILSpy) |
| **pycdc** | unknown | Python bytecode (.pyc) decompilation |
| **scdbg** | PE (shellcode) | x86 shellcode emulation via Wine console exe |
| **ELF wrapper** | ELF | readelf/objdump/nm structural summary |
| **signature_match** | agent-callable | Function matching vs crypto/stdlib/winapi DBs |
| **api_lookup** | agent-callable (sample not required) | Offline Windows-API knowledge index (reference + malicious-use notes + attack categories); index at `/opt/revai/api_index/api_index.db` |
| **compare_files** | agent-callable (needs a second path) | Structural comparison of two binaries (loader vs payload): imphash, section/import overlap, chunk containment |
| **z3 / angr** | agent-callable | MBA deobfuscation / CFF deflatten (extensions/deobfuscation) |

**Install notes:**
- `diec`, `pdfid`, `pycdc`, `ilspycmd`, `scdbg`, wine: present on REMnux (`pdfid` also via pip)
- `GoReSym`, `RIFT`, `FindCrypt`: installed automatically by `install/setup-remnux.sh` (network required; each step soft-fails with a warning). Manual fallback:
  - `GoReSym`: download `GoReSym-linux.zip` from [mandiant/GoReSym releases](https://github.com/mandiant/GoReSym/releases), place the binary at `/opt/goresym/GoReSym`
  - `RIFT`: clone [microsoft/RIFT](https://github.com/microsoft/RIFT) to `/opt/rift/`, `pip install ar lief Requests`, create `/opt/rift/rift_config_linux.cfg` with Linux paths
  - `FindCrypt`: clone [d3v1l401/FindCrypt-Ghidra](https://github.com/d3v1l401/FindCrypt-Ghidra), copy `FindCrypt.java` to `/opt/ghidra/Ghidra/Features/BytePatterns/ghidra_scripts/`, `findcrypt_ghidra/` DB to `~/`
- `angr`: installed automatically via `pipx` (deobfuscation pass)
- `signature_match` DBs: `crypto.json` / `stdlib.json` / `winapi.json` under `/opt/revai/signatures/`
- `api_lookup` index: the bundled default (`assets/api_index/api_index.db`, 369 malapi.io APIs) is built offline from `assets/api_index/malapi.json` and installed to `/opt/revai/api_index/` by `scripts/deploy.sh`. An index already present on the VM is preserved — force the bundled default with `REVAI_FORCE_API_INDEX=1`. Full Win32 + kernel coverage (~46k APIs) is an optional user-run prerequisite: build it once with `scripts/build-api-index.sh` and copy it to the VM — full recipe, licences and troubleshooting in [`api-index.md`](api-index.md).

## Optional

| Component | Notes |
|-----------|--------|
| **IDA Pro 9.x** | `/opt/ida` + `idasql` on PATH — used alongside Ghidra when present. `install/setup-remnux.sh` installs idasql v0.0.18.1 (version-matched 9.2/9.3/9.4 build) by Elias Bachaalany, used under the Human-Origin Source License v1.0 |
| **Ghidra Function ID** | FIDB files ship with Ghidra (`Ghidra/Features/FunctionID/data/`); applied automatically during analysis |

## Verify

```bash
./install/verify-remnux.sh
```

Expect `Result: PASS` with ghidrasql + Ghidra + deployed scripts present (Malcat and IDA optional — the verifier soft-fails on their absence).
