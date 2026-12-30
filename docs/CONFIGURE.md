# Configuration

RevAI is fully environment-driven. No LLM model, API key, endpoint, or reasoning level is hardcoded in the pipeline scripts. Runtime settings are read from `/opt/revai/config/llm.env`, which the systemd service loads at startup.

The Console (Flask UI) reads the LLM key from that same file through the service environment — **the UI never stores or accepts secrets**. The Settings page only manages non-secret options (model, base URL, reasoning, run configuration); the API key is reported as configured / not configured and must be set in `/opt/revai/config/llm.env`.

The same rule covers the optional **Dynamic analysis (WinRE)** panel: it stores the FlareVM address, SSH user/port, the SSH key **path**, detonation window, mode and snapshot gate — never key material. The runner exports those values as `FLARE_*` for the WinRE invocation (`docs/WINRE-REMOTE.md`).

You can also override settings per run through the React Console **Settings** tab; these are persisted to `/opt/samples/pipeline-config.json` and injected into every stage subprocess.

## LLM configuration (`llm.env`)

| Variable | Required | Description |
|---|---|---|
| `REVAI_LLM_MODEL` | Yes | OpenAI-compatible model name — use whatever your provider exposes. This is the **default** model: the agentic tool loop plus every call that does not ask for a specific role (triage verdict, scripted deep dive, function recovery, reports, v3 sections). |
| `REVAI_LLM_API_URL` | Yes | OpenAI-compatible URL — both a base URL (e.g. `https://host/v1`) and a full `/chat/completions` endpoint are accepted. |
| `REVAI_LLM_API_KEY` | Yes | API key for the above endpoint. |
| `REVAI_LLM_REASONING` | No | Provider-specific reasoning control. The Meta-compatible Chat Completions API accepts `reasoning_effort`: `minimal`, `low`, `medium`, `high`, or `xhigh` (`xhigh` has the same reasoning strength as `high`; see [the API reasoning docs](https://dev.meta.ai/docs/reasoning)). `enabled` maps to `high`; `disabled` maps to `minimal` because that API does not document a disabled mode. DeepRelay (`https://api.deeprelay.ai/v1`) accepts `reasoning_effort` (`none`, `minimal`, `low`, `medium`, `high`, `xhigh`, `max`, per model capabilities) and maps `disabled`/`off` to `none` without emitting `thinking`. Agnes-style endpoints use `chat_template_kwargs.enable_thinking` as a boolean instead of effort levels; legacy level names map to enabled. Effort-labeled providers whose documented values are exactly `low`/`medium`/`high` (the `step_plan` endpoint) receive the configured effort verbatim and nothing else — no undocumented `thinking` object is fabricated for them; `minimal` aliases to `low`, and `enabled`/`disabled` keep the provider default. **Set the level explicitly on reasoning providers**: models default to reasoning when the field is absent, so a missing field runs at model-default depth. Any other OpenAI-compatible provider receives `reasoning_effort` with the configured effort value (and `thinking.type` alongside it, the generic shape), on both the urllib and LangChain request paths. |
| `REVAI_LLM_TEMPERATURE` | No | Temperature for LLM judge calls. Default `0.0` — the value that makes runs reproducible — clamped to `[0.0, 2.0]`. The key **is read and applied**: it is written into every judge request body and into the LangGraph paths. A non-numeric value falls back to the default rather than failing a run. `config/llm.env.template` ships it commented out on purpose: an active non-zero value silently makes runs non-reproducible, and no measurement has shown a benefit. |
| `REVAI_LLM_CONTEXT_TOKENS` | No | Effective model context window override (tokens; default `1000000`; clamped to `512000` on Agnes). |
| `REVAI_LLM_TIMEOUT` | No | Read timeout (seconds) for LLM judge calls. Default `300`. A timeout earns one retry at the same reasoning setting with a doubled window. If that also times out, RevAI uses a lower provider-supported effort (for the Meta-compatible API, `xhigh`/`high` steps down to `medium`) or disables thinking only when the endpoint documents that switch. The pipeline's stage timeout remains the outer limit. |
| `REVAI_GHIDRA_CONTEXT_TIMEOUT_S` | No | Per-query timeout (seconds) for the Ghidra / IDAsql lookups that build function-recovery context. Default `120`, floored at `15`; an unparseable value falls back to the default rather than failing a stage. It exists because one hanging context query would otherwise stall a whole recovery run — raise it only on a project large enough that legitimate queries time out. |
| `REVAI_BENIGN_RECOVERY_CAP` | No | Maximum function-recovery candidate cap on high-confidence benign controls (`verdict` in `benign`/`clean`/`legitimate` with zero malicious domain findings, or `artifact_gen` marked `not_applicable`). Default `12`. Prevents spending long LLM/SQL budgets renaming dozens of clean OS/utility functions. |
| `REVAI_RECOVERY_SKIP_STDLIB` | No | Default `1`: skip already-named runtime/stdlib boilerplate functions (e.g., Go `runtime.*`/`fmt.*`/`crypto/*`/`net.*`/`syscall/*`, C/CRT prefixes) during Stage 5 function recovery, tagging them `source="symbol_table"` and `skipped_reason="stdlib_skipped"` so recovery focuses on user/malware logic. Set `0` to include stdlib functions in LLM recovery. |
| `REVAI_LLM_MAX_TOKENS` | No | Per-request **output** cap (`max_tokens`), per call — not a run budget. Default `32768`. The value is clamped to the configured model's published output limit when RevAI has a provider-specific limit implemented. It remains a guard rail against pathological requests, not a run-wide budget. Raising it is not a substitute for splitting oversized requests — calls that exceeded the prior `16384` limit were rejected as truncated and retried, costing one report stage ~1,331s of its 3,600s budget. Oversized report calls are now split per section. |
| `REVAI_FLOSS_MAX_STRINGS` | No | How many FLOSS strings reach the prompt. Default `300` (was `80`). Indicator-shaped strings — registry paths, URLs, IPs, emails, file paths, `Global\`/`Local\` mutexes, script and executable names — claim this budget **first**, in any FLOSS category, and the artifact records `ioc_shaped_total` / `ioc_shaped_sampled` / `ioc_shaped_dropped` so a truncated indicator set is visible rather than silent. The ordering matters more than the number: taking strings in FLOSS category order starved `static_strings` last, which is where plain registry paths and URLs live. On win32k_dll that dropped all seven real UTF-16 registry paths — including `...\Winlogon\SpecialAccounts\UserList` — from the evidence the report was written from. |
| `REVAI_LLM_STREAM` | No | `1` (default) sends LLM requests with `stream=True` and logs time-to-first-token, total seconds and tokens/sec per call. `0` restores plain non-streaming requests. Streaming is on by default because a non-streaming socket carries no bytes until the response is complete, so "slow" and "dead" are the same observation; with streaming, a slow generation is visible as a slow generation. If the endpoint ignores `stream=True` the client falls back to a plain POST automatically. |
| `REVAI_DEPTH` | No | `1` / `true` / `on` enables **depth mode** — a separate, opt-in run that follows the main pipeline and aims to understand HOW the sample works, not whether it is malicious. Off by default. `full` selects the **full depth profile** (plan #26): the same post-pipeline run on the domain-node substrate — every capability domain investigated by its own bounded tool-calling node, a raised ceiling, and emulation/unpack/solver forced on for the investigation. Long runtimes are expected there by design. Its output is a function map (`understanding.json`), never a verdict, and it never gates the main pipeline. Costs more and takes longer by design. |
| `REVAI_ENABLE_BEHAVIOURAL_MODEL` | No | `1` builds the **behavioural model** stage — what the sample *does*, assembled from the run's own artifacts: capabilities with their provenance, the concrete objects they act on (registry keys, URLs, domains, IPs, files, mutexes), the observations backing each, and the gaps. Off by default, so a run without it is byte-identical. Built deterministically, never authored by the model: a model-authored behavioural model is a plausible story, and a plausible story about a malware sample is the most expensive kind of wrong. Opt out with `REVAI_DISABLE_BEHAVIOURAL_MODEL=1` |
| `REVAI_DOMAIN_GRAPH` | No | `1` / `true` / `yes` / `on` runs the deep dive as named capability-domain nodes instead of one flat ReAct loop. Off by default so the flat engine remains the default path. **Live-proven on real samples** across the 2026-11 feature-proof campaign (both modes, 8/8 samples) and on every `REVAI_DEPTH=full` depth run. If no domain produces a substantive answer, the deep dive falls back to the flat engine automatically and records the fallback in the stage history; there is no setting for this |
| `REVAI_DEEP_DIVE_GRAPH` | No | RC-97/A4: the domain-node graph (one bounded tool-calling node per capability domain) is the deep dive's DEFAULT phase — region-level understanding in every run. An explicit `0` restores the flat ReAct planner loop; a failed or empty graph pass falls back to the flat loop. Live-proven on the feature-proof campaign. See OPERATE.md 4.75 |
| `REVAI_DEEP_DIVE_GRAPH_MAX_STEPS` | No | Step budget for the domain-graph deep-dive phase. Default `16` |
| `REVAI_DOMAIN_MAX_STEPS` | No | Super-step ceiling for one capability-domain node. Default `60` — a floor rather than a constant: it rises with `REVAI_DOMAIN_STEP_BUDGET` (`max(60, budget*12+8)`) so a larger ask keeps its runaway bound proportional. LangGraph counts super-steps, not tool calls, and one agent turn can fan out to several tools, so this cannot express "at most N tool calls" — it is the runaway bound, sized to leave a thorough node room to reach an answer. Measured on packed_rook_native: at a ceiling of 20, `persistence` (12 tool calls) and `c2_network` (10) were truncated, and a truncated node can never be reported as `observed`. A non-numeric or zero value falls back to the default rather than disabling the node |
| `REVAI_DOMAIN_STEP_BUDGET` | No | Tool calls each domain node is ASKED to spend. Default `3`. This is a request, not a cap: the runtime ceiling is counted in super-steps, which is not the same unit as tool calls, so a node that overruns is recorded with `over_budget` rather than stopped. Per-domain budgets mean a stubborn injection question can no longer consume the whole run before persistence was ever looked at. A non-numeric or zero value falls back to the default rather than failing a run |
| `REVAI_DISABLE_CAPABILITY_COVERAGE` | No | `1` suppresses the capability-coverage ledger — the deterministic report section that lists, per capability domain, what the deep dive examined and determined, and names the domains left unknown. Off-switch only; the ledger has no other setting. Generated from the analysis record, never authored |
| `REVAI_LOGS_DIR` | No | Root of the per-sample case directories (default `/opt/samples/logs`). `depth_agent.py` reads it to decide whether a sample has been run at all: a sha whose case directory does not exist makes the depth stage exit 3 rather than report an empty map, so a mis-invocation cannot pass for "the sample has no functions". |
| `REVAI_DEPTH_MAX_ATTEMPTS` | No | How many times the depth convergence loop may investigate ONE capability domain. Default `1`. Retrying a region that just came back unknown spins -- the same question, the same tools, the same answer, forever; measured at 27,162,541 LLM calls for three regions before attempts were bounded. A region that stays unknown after its attempts is **costed and declared**, not retried. A non-numeric or zero value falls back to 1 rather than disabling the bound |
| `REVAI_DEPTH_CEILING_SECONDS` | No | Depth mode's ceiling. Default `7200` (2 hours) for the standard profile and `14400` (4 hours) for `REVAI_DEPTH=full` — long runtimes are expected there by design. The ceiling does not truncate — hitting it forces a *consolidate and declare* phase, so a cutoff yields a partial-but-honest map with the remaining unknowns explicitly costed, never nothing. |
| `REVAI_DEPTH_FULL_MAX_STEPS` | No | The deep-dive step budget the full profile asks the domain-node substrate for, per pass. Default `16`. The per-domain tool budget is `REVAI_DOMAIN_STEP_BUDGET` (the full profile asks for `8` when unset); this is the outer step budget for the pass. |
| `REVAI_STEERING_FILE` | No | Path to a file of analyst notes read before the run (L1 light steering). Absent by default. The note is context, not an instruction: tool evidence outranks it and it cannot set a verdict. |
| `REVAI_CASE_DIR` | No | Case directory for a single-stage invocation. `depth_agent.py <target>` accepts either a case directory or a sample sha256 and resolves a sha through the normal `case_dir()` rule; setting this supplies the directory directly. A target that resolves to no directory on disk exits `3` rather than reporting an empty map, so a mis-invocation cannot look like "the sample has no functions". |
| `REVAI_TECHNICAL_SECTIONWISE` | No | Default `1`: the technical report is generated one section per LLM call, with evidence routed to the sections that need it. Set `0` to restore the single-call assembly — which is retained only as a rollback lever, because asking one call for all 13 sections exceeds the per-request output budget and returns a truncated report (measured 2026-10-01 on win32k_dll: 1 of 13 sections, 10 stubs). |
| `REVAI_MASTER_CROSS_REVIEW` | No | Default `0` (off): Master v3 runs a single parallel Pass 1 with bounded repair only on failing sections; set `1` to restore the slower Pass-2 cross-section rewrite (`cross_refs=True`). |
| `REVAI_STAGE_TIMEOUT_DEEP_DIVE` | No | Per-stage timeout (seconds) override for the deep-dive stage. Default `14400`. Added in RC-66 to bound runs while honoring provider socket timeouts. |
| `REVAI_DEEP_MAX_STEPS` | No | Step budget for the agentic deep-dive tool loop. Default `120` (raised from `16` in RC-90: 16 steps could not unpack AND decompile a packed sample — the static checklist alone consumes most of them, measured 29 tool calls with the payload left unanalysed). The hard bound is the stage wall clock `REVAI_STAGE_TIMEOUT_DEEP_DIVE` (14400 s), not an arbitrary step count, so a step that hangs is stopped by its own tool timeout. |
| `REVAI_PAYLOAD_DECOMPILE_TOP_N` | No | How many of an unpacked payload's functions to decompile. Default `30` — everything Malcat enumerates. RC-90b: this runs deterministically in the deep dive (not on model request), because Malcat's own deep profile caps `decompile_top_n` at 3, which recovered 3 of the payload's 30 functions and left its body unread. |
| `REVAI_DECOMPILE_MAX_FUNCS` | No | RC-97/A1: how many of the SAMPLE's functions to decompile in the deep dive, walking Malcat's own relevance-ranked list (the old loop took the first 1/3). Default `100`. The enumeration is raised to cover this budget, every skip is recorded with its reason in `decompile_coverage`, and the decompiled rows are citable via `malcat.decompilation_rows` in the section manifests. |
| `REVAI_DECOMPILE_BUDGET_S` | No | RC-97/A1: wall-clock share for the sample-wide decompilation pass. Default `1200` s — the pass stops gracefully at the deadline and records `skipped_budget`, so a thousand-function sample cannot starve the rest of the deep dive. |
| `REVAI_ENABLE_DECODER_VERIFY` | No | RE-3: run the sandboxed pure-Python decoder verification node (`decoder_verify.py`) between deep dive and YARA generation, emitting `verified_decodings.json`. Default `1` (set `0` to opt out). |
| `REVAI_DECODER_VERIFY_TIMEOUT` | No | RE-3: hard subprocess timeout in seconds for `decoder_verify.py` (capped at `15` s). Default `10`. |
| `REVAI_DECODER_MEM_MB` | No | Memory rlimit (MiB) applied inside the decoder verification runner. Default `512`. |
| `REVAI_DECODER_CPU_S` | No | CPU rlimit (seconds) applied inside the decoder verification runner; defaults to the decoder timeout plus a small margin. |
| `REVAI_MCP_TIMEOUT_S` | No | Per-read deadline (seconds) for stdio MCP calls (`McpJsonClient`, used by Malcat / ghidra-rpc). A hung server raises `TimeoutError` and its process tree is killed. Default `120`. |
| `REVAI_MALCAT_BUDGET_S` | No | Outer wall-clock budget (seconds) for one `malcat_analyze` run across all its MCP tool calls. Default `1200`. |
| `REVAI_ENTAILMENT_DEADLINE_S` | No | Global wall-clock deadline (seconds) for the sequential claim-entailment review batches. Remaining claims are marked `not-reviewed` and `review_error` is recorded when it expires. Default `900`. |
| `REVAI_WINRE_MAX_PE_DUMPS` | No | Maximum number of WinRE PE dumps staged and Ghidra-indexed per run. Default `8`. |
| `REVAI_WINRE_MAX_DUMP_MB` | No | Maximum size (MiB) for a staged WinRE dump/blob. Default `25`. |
| `REVAI_WINRE_INDEX_BUDGET_S` | No | Total wall-clock budget (seconds) for Ghidra indexing of staged WinRE PE dumps. Default `900`. |
| `REVAI_ALLOW_LOCAL_EXECUTION` | No | Explicit safety gate (`1`) allowing `frida_trace_runtime` (`frida -f`) to execute the sample on the analysis host. Disabled by default; use only inside a disposable sandbox VM. `frida_static_probe` is the safe default. |
| `REVAI_DEOBFUSCATION_DIR` | No | Override directory for the deobfuscation extension (`invoke_z3_or_angr.py`). Default search order: this override, `/opt/revai/deobfuscation`, repo `extensions/deobfuscation`, `/opt/scripts/extensions/deobfuscation`. |
| `REVAI_INTAKE_MALCAT_TRIAGE` | No | Set `1` to force the legacy intake Malcat triage pass. By default intake defers Malcat to quick_scan's deep profile (one Malcat run per sample) and only reuses an existing `malcat-triage.json`. |
| `REVAI_SOURCE_EVIDENCE_MAX_CHARS` | No | Corpus character budget for report evidence assembly. Default `600000` (lowered from `900000` in RC-73 to prevent exceeding LLM context limits on token-dense JSON evidence). |
| `REVAI_LLM_PLANNER_MODEL` | No | The **agentic tool loop** (the ReAct planner bound to the deep-dive tool registry) — the call-heavy role. Defaults to `REVAI_LLM_MODEL`. |
| `REVAI_LLM_VERDICT_MODEL` | No | The **judgment role**: every call that renders a judgment about the sample — the quick-scan triage verdict, the scripted deep-dive judge, and the agentic final judge. Defaults to `REVAI_LLM_MODEL`. It does not move function recovery, the reports or the v3 sections, so pinning the strongest model here costs two calls per scripted run and one per agentic run. |
| `REVAI_LLM_REVIEWER_MODEL` | No | Optional independent **claim-reviewer role** used by `entailment.py` semantic review. When blank, inherits `REVAI_LLM_MODEL` (`reviewer_is_independent=false`). When set to a different model (and/or distinct API URL), sets `reviewer_is_independent=true` in `claim-entailment.json` and the Console UI. |
| `REVAI_LLM_REVIEWER_API_URL` | No | Optional OpenAI-compatible base URL (or full `/chat/completions` URL) for the independent claim-reviewer model. Defaults to `REVAI_LLM_API_URL`. |
| `REVAI_LLM_REVIEWER_API_KEY` | No | Optional API key for the independent claim-reviewer endpoint (set in `/opt/revai/config/llm.env` only — never accepted or stored by the Web UI). Defaults to `REVAI_LLM_API_KEY`. |

> **Role separation.** All three names are resolved independently (`v2_lib.get_default_model` /
> `get_planner_model` / `get_verdict_model`) and each role pin falls back to `REVAI_LLM_MODEL`, so a
> single-model setup only needs the one value. Every report records the model it was produced with, and
> the run gate plus the quality pack carry the resolved `default` / `planner` / `judgment` names, so the
> routing can be verified per case instead of trusted. The Console can override the default model for
> console-started runs; it never overrides the two role pins.

> **Provider-agnostic.** RevAI works with any OpenAI-compatible chat-completions API — no provider, model, or endpoint is hardcoded. The pipeline normalizes LLM output regardless of the JSON key the model returns for report content (`markdown`, `mark`, `content`, `body`, `text`, `report`, or `output`) via `v2_lib.normalize_llm_json`. Fenced JSON, prose-wrapped JSON, and raw markdown are all tolerated.

If `REVAI_LLM_API_KEY` is not set, the fallback chain is:
1. `REVAI_LLM_API_KEY` from the process environment
2. `/opt/secrets/cadre.env` (legacy lab secrets file)

### WinRE Dynamic Companion Configuration

WinRE operates as an automated dynamic execution engine and remote driver on this host (`/opt/winre`), orchestrating an isolated FlareVM Windows guest over SSH/MCP. Its LLM configuration stays strictly separate from RevAI in every mode. Resolution order, first match wins per variable:

1. The process environment (`WINRE_LLM_*`),
2. WinRE's own env file: `WINRE_ENV` when set, otherwise `/opt/winre/.env`.

| Configuration Surface | What to write / manage |
|---|---|
| `/opt/revai/config/llm.env` | RevAI provider, model, key and reasoning only |
| `/opt/winre/.env` (chmod 600, never commit) | `WINRE_LLM_BASE_URL`, `WINRE_LLM_MODEL`, `WINRE_LLM_API_KEY`, `WINRE_LLM_REASONING` |
| FlareVM Guest | **Nothing** — the Windows VM never holds LLM configuration; all LLM calls happen in the driver process on the REMnux host |
| RevAI Console (**Dynamic analysis**) | FlareVM address, SSH user/port, SSH key **path** (chmod 600), detonation window, driver mode, and snapshot gate |

RevAI never fills missing WinRE settings from its own configuration. An agentic pass without WinRE's required settings is refused up front with `winre_llm_unset`. **Test connection** (`POST /api/winre/test`) probes SSH reachability and reports the LLM source without echoing the key.

#### Driver & Detonation Flags

| Variable | Default | Purpose |
|---|---|---|
| `REVAI_WINRE_ENABLED` | `off` | Master switch enabling dynamic analysis in the Console and pipeline. |
| `REVAI_WINRE_RUN` | `off` | Pipeline trigger: detonates sample before deep dive in scripted or agentic runs. |
| `REVAI_WINRE_MODE` | `agentic` | Remote driver mode: `agentic` (LangGraph ReAct) or `static` (deterministic). |
| `REVAI_WINRE_WINDOW` | `150` | Maximum detonation window in seconds (`--max-seconds`). |
| `REVAI_WINRE_SNAPSHOT_GATE` | `enforce` | Snapshot gate policy: `enforce` (strictly requires clean hypervisor marker and attested ledger), `observe` (advisory), or `off`. |
| `REVAI_WINRE_LOGS` | `/opt/winre/logs` | Evidence pack root directory scanned by `load_dynamic_pack()`. |
| `REVAI_AGENTIC_PLANNER` | `off` | Agentic stage sequencing (RC-84, 2026-11-19): by default the agentic spine runs the stage tools in a fixed deterministic order. Set to `1` to restore the legacy LangGraph ReAct LLM planner (voluntary opt-in; the planner's stage-order instruction was the source of non-compliant orders, which is why the deterministic spine is now the default). |
| `FLARE_HOST` / `FLARE_USER` | `192.168.77.42` / `FLARE-VM` | Windows FlareVM guest IP address and SSH user account. |
| `FLARE_SSH_KEY` / `FLARE_SSH_PORT` | `~/.ssh/winre-flare` / `22` | Path to private SSH key on REMnux host (chmod 600) and SSH port. |

Running WinRE's CLI directly instead of through RevAI:

```bash
/opt/scripts/winre-llm-env.sh --check     # verify configured variables
eval "$(/opt/scripts/winre-llm-env.sh)"   # export into current shell
```

Full operational guide: [`WINRE-REMOTE.md`](WINRE-REMOTE.md).

## Optional: IDA Pro

If you have a licensed IDA Pro 9.3 for Linux installed at `/opt/ida` with `idasql` on `PATH`, the pipeline will use it in addition to Ghidra. If not, the pipeline falls back to Ghidra SQL only.

## Environment reload

After editing `/opt/revai/config/llm.env`:

```bash
sudo systemctl restart revai
```

## Troubleshooting

- If the UI shows **"No LLM backend configured"**, check that `llm.env` exists and is loaded by the service.
- If LLM calls fail, confirm the base URL is reachable from REMnux and that the model name matches your provider: `curl <REVAI_LLM_API_URL>/models`.
