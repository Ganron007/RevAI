# WinRE Remote Driver & Dynamic Corroboration Engine

RevAI is designed as an evidence-grounded reverse-engineering platform. When live
runtime observation and dynamic unpacking are required, RevAI integrates with
[WinRE](https://github.com/Ganron007/WinRE), an automated dynamic analysis and
debugger orchestration engine operating on an isolated FlareVM Windows guest.
This document details the architectural boundaries, installation, snapshot hygiene,
and execution workflows spanning integrated and standalone operational modes.

Two repositories, one product:

| Repo | Role | What you get |
|---|---|---|
| **[RevAI](https://github.com/Ganron007/RevAI)** (this repo) | control plane | static pipeline, Console UI, LLM config, **WinRE ingestion** (reports/status) and the **optional trigger** |
| **[WinRE](https://github.com/Ganron007/WinRE)** | execution plane + FlareVM side | `winre.pipeline` remote driver, detonation/debug passes, FlareVM provisioning scripts, its own docs |

Both are public — cloning either is a plain `git clone`. RevAI works fully
without WinRE; WinRE can also be used standalone.

## Topology

```
RevAI host (this machine)                    Windows analysis VM (FlareVM-based)
  winre.remote_driver process                  tools only, air-gapped
  - LangGraph agent + all LLM calls      ───►  Ghidra/IDA/Malcat SQL+MCP
  - WinRE package + Python deps          SSH   x64dbg/WinDbg MCP
  - SSH/SCP to the Windows VM            SCP   detonation job (Procmon,
  - passive tcpdump capture                    Frida, pe-sieve)
  - the only machine holding LLM keys          standalone mode uses FakeNet
```

The driver process runs on the RevAI host; the Windows VM only executes tools.
The Windows VM never receives, stores, or needs LLM configuration — which is
what keeps it safe to air-gap, including during detonation.

## Setup

### 1. Optional WinRE install on the RevAI host (one step)

`install/setup-remnux.sh` can install WinRE for you (opt-in, soft-fail):

```bash
REVAI_WITH_WINRE=1 sudo -E ./install/setup-remnux.sh
```

It clones the public WinRE repo into `/opt/winre` (pin a ref with
`REVAI_WINRE_REF=<tag|branch>`, override the URL with `REVAI_WINRE_REPO`),
creates `/opt/winre/venv`, installs the driver extras, and scaffolds
`/opt/winre/.env` from WinRE's template. Air-gapped installs: drop a WinRE
archive at `internal/winre.zip` instead. Without the flag, the step just warns —
RevAI stays static-only.

When WinRE is present, setup also runs `install/setup-winre-capture.sh --guest-ip <FLARE_IP>`. It
configures `/etc/revai/winre-capture.json` for a run-scoped `tcpdump` capture
on the REMnux host-only interface (auto-detected via `ip route get <FLARE_IP>`), with the exact filter `host <FLARE_IP>` and
promiscuous mode enabled. Set `WINRE_GUEST_IP`, `WINRE_CAPTURE_HOST_IP`, and
`WINRE_ANALYSIS_INTERFACE` only if you need to override auto-detection. REMnux forwarding remains
disabled, and the capture setup does not install peer-block rules, redirect
guest traffic, or act as a DNS/HTTP simulator. It also removes any legacy
WinRE-specific nftables peer filters.

### 2. Windows VM (FlareVM)

Provision the Windows VM with WinRE's own scripts (from the WinRE repository):
`install/setup-flarevm.ps1` then `install/verify-flarevm.ps1`. Keep WinRE's
`.env` on the Windows side free of LLM keys and make SSH reachable from the
RevAI host (`docs/SSH-CONTRACT.md` in WinRE).

WinRE setup preserves Flare's current route and DNS, removes the old forced
`.43` gateway/resolver and peer-block rules, and permits direct SSH/x64dbg from
VMnet2's `LocalSubnet`. The operator workstation and RevAI connect directly to
`.42`; no SSH proxy or jump host is required. Standalone and remote-driver
dynamic runs both keep guest-side FakeNet. A RevAI remote detonation also starts
and stops the run-scoped `.42`-filtered capture on `.43`; the capture is required
and the remote sample launch fails closed if setup or tcpdump startup is broken.
The packet sensor does not provide Internet access or emulate services. Before
sample detonation, verify the guest's existing route/DNS, direct SSH and the
documented benign packet-visibility check in WinRE's
[`DYNAMIC-ORCHESTRATOR.md`](https://github.com/Ganron007/WinRE/blob/master/docs/DYNAMIC-ORCHESTRATOR.md).

Manual alternative for the RevAI host (if you prefer):

```bash
scp -r WinRE/winre <revai-user>@<revai-host>:/opt/winre/
python3 -m venv --system-site-packages /opt/winre/venv
/opt/winre/venv/bin/pip install langgraph langchain-openai langchain-core pydantic
```

### 3. SSH access to the Windows VM

```bash
mkdir -p /opt/winre/.ssh && chmod 700 /opt/winre/.ssh
ssh-keygen -t ed25519 -N "" -f /opt/winre/.ssh/winre-flare
# Authorize the public key on the Windows VM (administrator users: place it in
# the OpenSSH administrators_authorized_keys file), then verify:
ssh -i /opt/winre/.ssh/winre-flare <windows-user>@<windows-vm> "echo OK"
```

### 4. Point RevAI at the FlareVM

Two equivalent places — pick either; they resolve in this order:
**process environment → Console Settings → `/opt/winre/.env`** (WinRE's own file
is the fallback for standalone use).

**Console (recommended):** Settings → **Dynamic analysis (WinRE — optional)**

| Field | Meaning | Default |
|---|---|---|
| Enable dynamic analysis | master switch | Off |
| FlareVM address | host-only IP/hostname of the Windows VM | — |
| SSH user / port | e.g. `FLARE-VM`, `22` | `FLARE-VM` / `22` |
| SSH key path | path **on the RevAI VM**, chmod 600 — the Console never stores key material | `~/.ssh/winre-flare` |
| Detonation window (s) | WinRE `--max-seconds`; delayed C2 needs a longer window | 150 |
| Mode | `agentic` (LLM-driven) or `static` (deterministic) | agentic |
| Snapshot gate | `observe` / `enforce` (block without a clean snapshot marker) / `off` | observe |

The panel has a **Test connection** button (SSH probe, no detonation) and shows
the resolved state (e.g. `flare_key_missing: …`).

**CLI equivalents:** `REVAI_WINRE_ENABLED=1`, `FLARE_HOST`, `FLARE_USER`,
`FLARE_SSH_PORT`, `FLARE_SSH_KEY`, `REVAI_WINRE_MODE`, `REVAI_WINRE_WINDOW`,
`REVAI_WINRE_SNAPSHOT_GATE` (unset by default; unset means WinRE's own
`enforce` applies, because process env outranks this file), `REVAI_WINRE_LOGS`,
`REVAI_WINRE_ROOT`,
`REVAI_WINRE_PY`, `REVAI_WINRE_TIMEOUT` (full table in
[`OPERATE.md`](OPERATE.md)).

### 5. WinRE's own configuration (unchanged, WinRE-owned)

WinRE keeps its LLM/detonation config in `/opt/winre/.env` (600; never commit):

```
# /opt/winre/.env  (chmod 600; gitignored)
WINRE_LLM_BASE_URL=https://<endpoint>/v1
WINRE_LLM_MODEL=<model>
WINRE_LLM_API_KEY=<key>
WINRE_LLM_REASONING=enabled
# Leave unset to inherit WinRE's own default (enforce). RevAI's bridge
# does not set this; it only forwards an explicit REVAI_WINRE_SNAPSHOT_GATE.
#WINRE_SNAPSHOT_GATE=observe
```

RevAI and WinRE each maintain their own LLM configuration, including when both
use the same provider or model. When RevAI drives WinRE, the runner passes only
WinRE-owned LLM settings to the child process, resolved in this order:

1. `WINRE_LLM_*` process exports,
2. WinRE's own env file (`WINRE_ENV` or `/opt/winre/.env`).

RevAI's provider, model and API key are never used to fill missing WinRE values.
For the Agnes Chat Completions endpoint, `enabled` turns Thinking on and
`disabled` turns it off; `low`, `medium`, `high`, and `max` are accepted only
as legacy aliases for `enabled`, not as reasoning levels. Its Messages API has
a separate token-budget field, which this Chat Completions integration does not use.
`Test connection` reports the source and whether an agentic pass could run,
without echoing the key. Missing WinRE LLM settings are refused up front with
`winre_llm_unset`.

WinRE's own CLI is not spawned by RevAI, so it gets the same resolution through
a helper:

```bash
cd /opt/winre
/opt/scripts/winre-llm-env.sh --check        # what would be used
eval "$(/opt/scripts/winre-llm-env.sh)"      # exports for this shell
/opt/scripts/winre-llm-env.sh --run venv/bin/python -m winre.pipeline <sample> --mode agentic
```

The FlareVM never holds LLM configuration. The authoritative wiring contract
(resolution order, spawn-site mapping, troubleshooting) lives in the WinRE
repository:
[`docs/REVAI-BRIDGE.md`](https://github.com/Ganron007/WinRE/blob/master/docs/REVAI-BRIDGE.md).

## Running it from RevAI (optional, three ways)

WinRE only runs when **both** the master switch is on **and** a trigger fires.
All three triggers use the same runner (`revai/winre_runner.py`) and the same
settings:

| Trigger | How | Notes |
|---|---|---|
| **Per-case button** | Console → a case → **Run WinRE** (next to the winre chip) | confirmation prompt; runs in the background; status lands in the case |
| **Before publish (per run)** | Settings → Run configuration → **Detonate with WinRE before publish** = On | the orchestrator/scripted pipeline runs the detonation as an optional stage before publishing, so the report includes the fresh pack |
| **CLI** | `REVAI_WINRE_RUN=1 python3 stage_orchestrator.py --sha <sha>` (or `pipeline_single.py <sample>`) | same settings resolution; `winre_runner.py <sha>` runs the detonation alone |

An unrequested WinRE run is skipped. When `REVAI_WINRE_RUN=1` explicitly
requests detonation, an unavailable FlareVM, missing key, snapshot-gate refusal,
timeout, non-zero exit, missing pack or run-ID mismatch is recorded in
`logs/<sha>/<mode>/winre-run.json` and `winre-run.log`, and marks the run red.
This prevents a static-only report from being presented as a successful dynamic
run. The same execution ID is written into the RevAI trace, report JSON and
audit, passed to the WinRE remote driver, and checked against WinRE's status and
pack. Dynamic observations remain omitted from report content unless the pack
is present and correlated.

Standalone WinRE (no RevAI trigger), for reference:

```bash
cd /opt/winre
./venv/bin/python -m winre.pipeline <sample> --driver remote --mode static
./venv/bin/python -m winre.pipeline <sample> --driver remote --mode agentic
./venv/bin/python -m winre.pipeline <sample> --driver remote --mode agentic --agentic-dbg
./venv/bin/python -m winre.pipeline <sample> --driver remote --mode agentic --dynamic --pesieve
```

| Mode | LLM required | Windows VM keys/internet | Purpose |
|---|---|---|---|
| `--mode static` | no | no | deterministic static deep dive on Windows tooling |
| `--mode agentic` | yes | no | agent-driven Windows static analysis |
| `--mode agentic --agentic-dbg` | yes | no | debugger-assisted unpacking (OEP/dumps/bp-trace) |
| `--mode agentic --dynamic` | yes (static stages) | no | agentic static analysis followed by gated detonation (FakeNet, Procmon, Frida, pe-sieve, memory) |

## Verify

```bash
cd /opt/winre
./venv/bin/python -c "from winre.llm_client import available; print('LLM reachable:', available())"
```

Results land in the driver's evidence directory (`/opt/winre/logs/<sha>/<mode>/`).
Detonation artifacts are corroborating evidence only: high-signal static YARA
cannot be cleared by dynamic findings (`static_yara_wins`).

`install/verify-remnux.sh` reports the WinRE state (install/venv/.env/FlareVM
address) as warnings when WinRE is absent — a static-only install always passes.

## Troubleshooting

| Symptom | Check |
|---|---|
| `winre_disabled` / availability `ok=false` | enable Settings → Dynamic analysis (WinRE); availability reasons are returned verbatim by `GET /api/winre/status/<sha>` |
| `flare_key_missing` | the SSH key path must exist on the RevAI host (mode 600, readable by the service user); the path is the only thing the Console stores |
| SSH probe fails | `ssh -i <key> -p <port> <user>@<flare-host> echo ok` from the RevAI host; the Windows VM's OpenSSH server must be running |
| Detonation ran but WinRE logs `dynamic=not-run` / `no fresh META from this run` | clock skew: the analysis host and the Windows VM must agree on time. Check `timedatectl` on the RevAI host and enable NTP (`sudo timedatectl set-ntp true`). A skewed control-plane clock fails WinRE's freshness check; the pack is still ingested by RevAI and the corroboration block still renders |
| `no dumps captured`, no unpack artifact | pe-sieve had nothing to dump (sample exited early or unpacked nothing) — expected for small samples; the run is still valid evidence, reported honestly |
| Reports unchanged after a detonation | corroboration is presence-gated: re-run section publish for the case with the same mode (`REVAI_RUN_MODE=<mode> python3 section_publisher.py <sha>`) — WinRE packs under `/opt/winre/logs` and `/opt/winre/config/lab.env` are auto-loaded (`winre-revai-leads/v2`; current RevAI pin `REVAI_WINRE_REF=v3.1.2`) |

## Reporting integration (RevAI side)

RevAI discovers WinRE packs automatically: `load_dynamic_pack()` scans
`REVAI_WINRE_LOGS` (default `/opt/winre/logs`, mode-keyed sections) and the
RevAI case directory. When a pack exists for the sample, the technical report
and evidence bundle gain a deterministic **"Dynamic Corroboration (WinRE
detonation)"** block:

- detonation window actually used, with a coverage caveat (activity outside the
  window may be missed);
- Frida hook coverage, including requested/installed/unavailable hooks,
  unobserved installed hooks, process/module coverage, and call-limit status;
- any adaptive stop-gate trigger and whether the configured post-trigger settle
  interval was actually observed. A gate record is runner telemetry, not by
  itself evidence of a malware effect;
- runtime network indicators (DNS/SNI/HTTP) and dropped file paths;
- the agentic-dbg unpack artifact, with a static pass (pefile + `capa`) when the
  dump is PE-valid;
- an explicit `static_yara_wins` policy line — dynamic evidence corroborates,
  never overrides, static findings or the verdict gates.

The block is **presence-gated**: samples analyzed without WinRE produce exactly
the same reports as before (no empty sections). Disable it explicitly with
`REVAI_DISABLE_DYNAMIC_CORROBORATION=1`.

An API hook that was installed but did not fire is not proof that the behavior
is absent. Unavailable hooks, incomplete process/module coverage, and a short
or prematurely stopped window limit negative conclusions. The reports retain
these limits alongside the observation counts so reviewers can distinguish
"not observed in this telemetry" from "does not occur".

## Console reference (RevAI side)

| Where | What |
|---|---|
| Settings → **Dynamic analysis (WinRE)** | enable switch, FlareVM address/user/port, SSH key path, window, mode, snapshot gate, **Test connection** |
| Settings → Run configuration → **Dynamic corroboration** | `On` (default) uses detonation packs when present; `Off` writes static-only reports (drives both the evidence block and the report section) |
| Settings → Run configuration → **Detonate with WinRE before publish** | opt-in per-run detonation stage |
| Case view → **Run WinRE** | operator-triggered detonation for the selected case |
| Orchestrator panel → **winre dynamic** chip | `running…` during a detonation, `pack · N DNS` when a pack exists, `no pack`, `not configured`, `off` (failed runs show `failed` with the reason in the tooltip) |
| `GET /api/winre/status/<sha>?mode=…` | pack status + last run (`run`) + availability (`available`) + snapshot gate (`gate`) |
| `POST /api/winre/test` | SSH probe with the saved settings |
| `POST /api/winre/run/<sha>` | start a detonation (202; 409 while running; 400 with the reason when unavailable) |
| Settings / Case view → **Flare-VM Snapshot Gate** | dedicated status card displaying hypervisor marker state, ledger attestation, block status, and **Attest** button (`POST /api/winre/attest`) |
| `POST /api/winre/attest` | attest clean snapshot state (`python -m winre.snapshot_gate attest --action verified_clean`) |

The status surfaces are read-only and fail open; with no WinRE install the
pipeline behaves exactly as without it.

## Safety

- The Windows VM runs malware: restore its clean snapshot after every
  detonation and keep it on an isolated lab network.
- LLM keys live only on the RevAI host, in `/opt/winre/.env` (or the process
  environment). Never place them on the Windows VM.
- No secrets in the Console: WinRE settings store the SSH key **path** only.


## The 4 Proven Operational Modes & S1 Value Matrix

During the S1 validation campaign (`331bcdf17104`), all four combinations of integrated and standalone execution were evaluated against the static baseline:

| Metric / Dimension | Baseline RevAI-Only (Static) | Mode (a): RevAI Agentic + WinRE | Mode (b): RevAI Scripted + WinRE | Mode (c): Standalone WinRE Dynamic | Mode (d): Standalone WinRE Agentic-DBG |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Pipeline Mode** | Agentic / Scripted | Agentic (`stage_orchestrator`) | Scripted (`pipeline_single`) | Agentic Remote (`winre.pipeline`) | Agentic Remote (`winre.pipeline`) |
| **Dynamic Execution** | None (Static-only) | Detonation #4 (687.8 s) | Detonation #5 (556.3 s) | Detonation (150 s window) | None (x64dbg probe only) |
| **Runtime Events** | 0 | 599 Frida events / 296 calls | 599 Frida events / 296 calls | 101 Frida events | Debugger loop trace |
| **Process Attribution** | None (Hypothesis only) | Confirmed PID 6504 (sample tree) | Confirmed PID 6504 (sample tree) | Observed sample execution | Debugger target inspection |
| **Network Capture** | None | 2 pcap files / 59 packets | 2 pcap files / 59 packets | FakeNet-NG sink | None |
| **Report Depth (Chars)**| Master: ~140KB, Tech: ~240KB | Master: ~156KB, Tech: ~308KB | Master: ~156KB, Tech: ~272KB | Standalone Report (~45KB) | Standalone Report (~38KB) |
| **Runtime Citations** | 0x frida / 0x detonation | Live citations (detonation, frida, PID) | frida 257x, detonation 42x, PID 44x | Direct dynamic findings | Direct debugger findings |
| **Claims Evaluated** | 1,217 claims (agentic) | 852 claims | 1,491 claims | 82 claims | 61 claims |
| **Supported Claims** | 1,053 (86.5%) | 607 (71.2%) | 1,115 (74.8%) | 74 (90.2%) | 54 (88.5%) |
| **Insufficient Claims** | 141 (within allowance) | 120 (within allowance) | 320 (within allowance) | 4 (4.9%) | 2 (3.3%) |
| **Contradicted Claims** | 16 (1.3%) | 20 (2.3%) | 18 (1.2%) | 0 (0.0%) | 0 (0.0%) |
| **Unresolved Citations** | 5 (0.4%) | 93 → **0 (0.0%) with RC-74** | 38 → **3 (0.2%) with RC-74** | 4 unverifiable (4.9%) | 5 unverifiable (8.2%) |
| **Violation Rate** | 1.9% (23 / 1,217) | 13.3% → **2.3% with RC-74** | 2.68% → **0.47% with RC-74 (ALL-TIME LOW)** | 0.0% (all within policy) | 0.0% (all within policy) |
| **Overall Stage Audit** | Red on entailment tail | Red on dynamic manifest gap (resolved via RC-74) | Red on dynamic manifest gap (resolved via RC-74) | `all_green: true` | `all_green: true` |

### Key Takeaways:
1. **Fact-Grounded Analysis:** Static-only baselines can only hypothesize capabilities from static imports and YARA/capa signatures. Integrated WinRE runs cite concrete runtime facts: sample PID (6504), 296 attributed API calls, 599 Frida runtime events, and packet captures.
2. **Precision Standalone Triage:** Standalone Modes (c) and (d) provide fast, precision triage with 0% violation rates and green audits.
3. **Dynamic Manifest Coverage (RC-74):** Dynamic pack evidence rows (`deep_dive/02-dynamic-pack.json`) are indexed into section manifests with dynamic envelope resolution in `revai/entailment.py`, dropping integrated claim violation rates to an all-time low of **0.47%**.

## Snapshot Restore & Attestation Loop

To ensure forensic containment and prevent guest pollution between runs, the snapshot gate operates in `enforce` mode:
1. **Revert Guest (manual operator action):** Revert FlareVM to your clean snapshot (e.g., `CLEAN-GOLD`):
   ```bash
   vmrun -T ws revertToSnapshot "<PATH_TO_FLARE_VMX>" <SNAPSHOT_NAME>
   vmrun -T ws start "<PATH_TO_FLARE_VMX>"
   ```
2. **Verify Connectivity:** Poll SSH until `echo ok` succeeds.
3. **Attest Clean State:** Run attestation from the control plane:
   ```bash
   PYTHONPATH=/opt/winre python3 -m winre.snapshot_gate attest --action verified_clean
   ```
   Or click **Attest** in the RevAI Console Snapshot Gate card.
