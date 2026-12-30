# Installation

## Before You Run Setup (User Prerequisites)

Confirm all 7 items in [`PREREQUISITES.md`](PREREQUISITES.md) before running setup:
1. Host workstation with `ssh`/`scp`/`git` (and hypervisor).
2. Ubuntu 24.04 / REMnux VM (`>= 8 GB` RAM, `>= 100 GB` disk) + optional Windows 10 x64 FlareVM.
3. Host-only network linking `<REMNUX_IP>` and `<FLARE_IP>` (air-gap FlareVM after setup).
4. FlareVM OpenSSH `administrators_authorized_keys` ACLs (`SYSTEM:F`, `Administrators:F`).
5. Optional IDA Pro / Malcat (Ghidra-primary works fully free; avoid IDA Free shadowing IDA Pro).
6. Secrets kept strictly on REMnux (`/opt/revai/config/llm.env`, `/opt/winre/.env`, `chmod 600`) — never on FlareVM.
7. Manual `Base` and `CLEAN-GOLD` hypervisor snapshots.

## Deployment Modes (3 Supported Paths)

| Mode | Command(s) |
|---|---|
| **1. RevAI Standalone Only** | `sudo ./install/setup-remnux.sh --mode revai-only` (static RE + Web UI `http://<REMNUX_IP>:5000`) |
| **2. WinRE Standalone Only** | Run `install\setup-winre.ps1 -Mode standalone` in the [WinRE](https://github.com/Ganron007/WinRE) repo (Host UI `:5001` + FlareVM) |
| **3A. Combined — Order A** *(WinRE already on FlareVM)* | Run `sudo ./install/setup-remnux.sh --mode combined --flare-host <FLARE_IP> --flare-user <FLARE_USER> --flare-ssh-key <SSH_KEY_PATH>` — auto-detects `C:\WinRE`, checks `.clean_snapshot`, configures passive capture & runs `smoke_flare.py` |
| **3B. Combined — Order B** *(RevAI installed first, WinRE later)* | 1) Run `sudo ./install/setup-remnux.sh --mode revai-only` (or `--mode combined`) on REMnux<br>2) Run `powershell -ExecutionPolicy Bypass -File install\setup-winre.ps1 -Mode combined` on your Windows Host<br>3) Re-link idempotently on REMnux: `sudo ./install/setup-remnux.sh --link-winre --flare-host <FLARE_IP> --flare-user <FLARE_USER>` |

## Requirements

- REMnux (Ubuntu 24.04 LTS-based) or equivalent isolated Ubuntu 24.04 analysis VM.
- At least 8 GB RAM and 100 GB disk (200 GB recommended for corpora + Ghidra projects).
- An OpenAI-compatible LLM API endpoint (**required**).
- **Ghidra**, **ghidrasql**, and optionally **Malcat** — see [`PREREQUISITES.md`](PREREQUISITES.md).

## What is installed

`install/setup-remnux.sh` installs and configures:

- System RE packages (radare2, yara, ghidra, python3-*, build tools, common utilities).
- Python deps from `requirements.txt` (Flask UI, triage wrappers, LangGraph + `langchain-openai` for large mode).
- **ghidrasql** via `install/install-ghidrasql.sh` (downloads the matching prebuilt Linux release of [0xeb/ghidrasql](https://github.com/0xeb/ghidrasql) when available, with source-build fallback via [0xeb/libghidra](https://github.com/0xeb/libghidra) using Ghidra's bundled Gradle wrapper).
- **angr** via `pipx` (deobfuscation / symbolic execution; the wrapper runs it from its pipx venv).
- Extended static stack: **GoReSym**, **RIFT**, **FindCrypt** — downloaded and installed to their expected paths when absent.
- Deobfuscation extensions: **z3 MBA verification** and **CFF-deflatten** to `/opt/revai/deobfuscation/` and `/opt/revai/cff-deflatten/` (the latter with its own venv).
- **force_pe_imports** GhidraScript — re-runs the PE ImportTable analyzer when the stock one misses references (the packed/binder import fixup).
- **LibGhidraHost patch** — external symbols in the `ListSymbols` RPC (VB6 / packed PE imports).
- **capa-signatures** at `/opt/capa-signatures` (empty by design, so standalone capa does not error on missing signatures).
- **idasql** CLI + IDA plugin — only when IDA Pro is installed (version-matched 9.2/9.3/9.4 build of v0.0.18.1).
- **WinRE (optional dynamic companion)** — off by default: `REVAI_WITH_WINRE=1 sudo -E ./install/setup-remnux.sh` clones the public [WinRE](https://github.com/Ganron007/WinRE) repo to `/opt/winre`, creates its venv, scaffolds `.env`, and configures passive `tcpdump` capture on the REMnux VMnet2 interface when WinRE is present. Capture is filtered to the Flare guest IP and requests promiscuous mode; Flare keeps its own route, DNS, FakeNet, and VMnet2 peer access. REMnux forwarding remains disabled. Without WinRE, RevAI stays static-only; reports state that WinRE runtime evidence is unavailable, and the optional setup step warns. See [WinRE Remote](WINRE-REMOTE.md) for the topology and packet-visibility validation.
- capa-rules + flattened YARA under `/opt/samples/rules/flat/` (with `yara_x` compile-time quarantine moving incompatible rules into `/opt/samples/rules/quarantine/`).
- Lab dirs: `/opt/samples/`, `/opt/scripts/`, `/opt/revai/`.

Every optional step soft-fails with a warning: the pipeline reports honestly and
degrades to the remaining engines.

**Malcat** is not auto-downloaded (vendor license). Place it at `/opt/malcat` so `/opt/malcat/bin/malcat.mcp.py` exists before audited runs. The pipeline runs without Malcat (`--skip-malcat`); only audited runs require it.

## revai-tools (in-repo, flat)

The `revai_tools_*` wrappers invoke the **revai-tools** CLI (`cli.py` — stdlib-only
PE/ELF parsers, mitigations-with-consequence, sink-site + provenance audit,
wallet/IOC extraction), which **ships in this repo** flat among the pipeline scripts
(`revai/cli.py`, `revai/mitigations.py`, `revai/sinkcat.py`, …) and deploys to
`/opt/scripts/` with the rest of the pipeline. No external download, no extra
install — the wrappers run `cli.py` from the scripts directory automatically.

Every wrapper is **fail-open**: missing radare2 (sink/audit backends), error,
timeout, or format-mismatch is recorded and never gates a stage.

See [`PREREQUISITES.md`](PREREQUISITES.md) for the full contract.

## Run the setup script

```bash
git clone https://github.com/Ganron007/RevAI.git
cd RevAI
# Scripts ship executable in git — no chmod needed (avoiding dirty worktree)
sudo ./install/setup-remnux.sh
```

The script is idempotent. If Ghidra was installed later:

```bash
sudo ./install/install-ghidrasql.sh
```

## Optional: IDA Pro

If you own IDA Pro 9.x for Linux:

1. Install to `/opt/ida`.
2. Run `install/setup-remnux.sh` — it installs the matching **idasql** CLI (`/usr/local/bin/idasql`) and IDA plugin automatically (v0.0.18.1 build for the detected IDA 9.2/9.3/9.4). Verify with `idasql --version`.
3. Pipeline uses IDA SQL alongside Ghidra; otherwise Ghidra-only.

Do not commit IDA installers or licenses.

## Verify

```bash
./install/verify-remnux.sh
```

Expect `Result: PASS` (ghidrasql + Ghidra + deployed scripts + smoke preflight; Malcat optional).

For the full release gate — wiring harness, test suite, optional pefile parity, and
the VM harness + smoke when `REVAI_VM_SSH` is set:

```bash
./scripts/verify-release.sh
```

To run a sample end-to-end under the watchdog (streams stages, classifies the
first anomaly with the stage it belongs to, honours the reboot-before-every-run
rule, and refuses to start over a live run):

```bash
./scripts/run-watched.sh /path/to/sample
```

## Next step

Configure LLM and deploy: see [`DEPLOY.md`](DEPLOY.md) · day-to-day: [`OPERATE.md`](OPERATE.md).
