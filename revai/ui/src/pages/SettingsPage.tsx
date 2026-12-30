import { useEffect, useState } from 'react'
import { getPipelineMap, getSettings, saveSettings, testReviewer, testWinre } from '../api/client'
import type { LlmSettings, RunConfig } from '../api/types'
import { Button, ErrorBanner, Field, Icon, Input, Muted, NoteBanner, PageHeader, Panel, Select } from '../ds'

const PROFILES: Array<{ value: string; label: string; hint: string }> = [
  { value: 'standard', label: 'Standard', hint: '40 recursion · 16 steps · 1 retry' },
  { value: 'generous', label: 'Generous', hint: '80 recursion · 32 steps · 2 retries' },
  { value: 'unlimited', label: 'Unlimited (lab)', hint: '200 recursion · 64 steps · 5 retries' },
]

// Mirrors revai/routes/_ctx.py DEFAULT_RUN_CONFIG (server is authoritative).
const DEFAULT_RUN_CONFIG: RunConfig = {
  profile: 'standard',
  depth: false,
  depth_profile: 'd0',
  depth_full_max_steps: 16,
  stage_retries: 1,
  tool_retries: 1,
  timeout_scale: 1,
  recursion_limit: 40,
  deep_max_steps: 32,
  retry_transient_only: true,
  budget_warnings: true,
  redundant_nudge: true,
  hallucination_check: true,
  failure_taxonomy: true,
  // Fast / deterministic / core defaults: ON
  behavioural_model: true,
  decoder_verify: true,
  domain_graph: true,
  deep_dive_graph: true,
  deep_dive_graph_max_steps: 16,
  emulation_oracle: true,
  unpack_pass: true,
  deobfuscation_pass: true,
  ti_enrich: true,
  winre_dynamic: true,
  // Heavy optional defaults: OFF (opt-in)
  agentic_recovery: false,
  artifact_gen: false,
  hitl_verdict: false,
  winre_run: false,
  recovery_max_funcs: 200,
  recovery_tier_cap: 20,
}

export default function SettingsPage() {
  const [cfg, setCfg] = useState<LlmSettings>({})
  const [rc, setRc] = useState<RunConfig>(DEFAULT_RUN_CONFIG)
  const [msg, setMsg] = useState<string | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const [winreTesting, setWinreTesting] = useState(false)
  const [winreTestMsg, setWinreTestMsg] = useState<string | null>(null)
  const [revTesting, setRevTesting] = useState(false)
  const [revTestMsg, setRevTestMsg] = useState<string | null>(null)
  const [version, setVersion] = useState<string | null>(null)

  const handleTestReviewer = async () => {
    setRevTesting(true)
    setRevTestMsg(null)
    try {
      const r = await testReviewer()
      setRevTestMsg(
        r.ok
          ? `OK · ${r.model} (${r.reviewer_is_independent ? 'independent' : 'shared with writer'})`
          : `failed: ${r.error || 'unknown error'}`,
      )
    } catch (e) {
      setRevTestMsg(`failed: ${e instanceof Error ? e.message : String(e)}`)
    } finally {
      setRevTesting(false)
    }
  }

  const testConnection = async () => {
    setWinreTesting(true)
    setWinreTestMsg(null)
    try {
      const r = await testWinre()
      setWinreTestMsg(
        r.ok
          ? `connected to ${r.user}@${r.host}:${r.port}`
          : `failed: ${r.error || 'unknown error'}`,
      )
    } catch (e) {
      setWinreTestMsg(`failed: ${e instanceof Error ? e.message : String(e)}`)
    } finally {
      setWinreTesting(false)
    }
  }

  useEffect(() => {
    void (async () => {
      try {
        const [s, pm] = await Promise.all([
          getSettings(),
          getPipelineMap().catch(() => null),
        ])
        setCfg(s)
        setRc({ ...DEFAULT_RUN_CONFIG, ...(s.run_config || {}) })
        if (pm?.version) setVersion(String(pm.version))
      } catch (e) {
        setErr(e instanceof Error ? e.message : String(e))
      }
    })()
  }, [])

  const save = async () => {
    setSaving(true)
    setErr(null)
    setMsg(null)
    try {
      const res = await saveSettings({
        llm_model: cfg.llm_model || '',
        llm_api_url: cfg.llm_api_url || '',
        llm_reasoning: cfg.llm_reasoning || '',
        reviewer_model: cfg.reviewer_model || '',
        reviewer_api_url: cfg.reviewer_api_url || '',
        // Optional dynamic companion (WinRE) — non-secret; key is a path only.
        winre_enabled: Boolean(cfg.winre_enabled),
        flare_host: cfg.flare_host || '',
        flare_user: cfg.flare_user || 'FLARE-VM',
        flare_ssh_port: Number(cfg.flare_ssh_port ?? 22),
        flare_ssh_key: cfg.flare_ssh_key || '~/.ssh/winre-flare',
        winre_logs: cfg.winre_logs || '/opt/winre/logs',
        winre_mode: cfg.winre_mode || 'agentic',
        winre_window: Number(cfg.winre_window ?? 150),
        winre_adaptive: Boolean(cfg.winre_adaptive ?? false),
        winre_pesieve: Boolean(cfg.winre_pesieve ?? true),
        winre_agentic_dbg: Boolean(cfg.winre_agentic_dbg),
        winre_snapshot_gate: cfg.winre_snapshot_gate || 'enforce',
        winre_llm_source: 'winre_env',
        run_config: {
          profile: rc.profile || 'standard',
          depth_profile: rc.depth_profile || 'd0',
          depth_full_max_steps: Number(rc.depth_full_max_steps ?? 16),
          stage_retries: Number(rc.stage_retries ?? 1),
          tool_retries: Number(rc.tool_retries ?? 1),
          timeout_scale: Number(rc.timeout_scale ?? 1),
          recursion_limit: Number(rc.recursion_limit ?? 40),
          deep_max_steps: Number(rc.deep_max_steps ?? 16),
          retry_transient_only: Boolean(rc.retry_transient_only),
          budget_warnings: Boolean(rc.budget_warnings ?? true),
          redundant_nudge: Boolean(rc.redundant_nudge ?? true),
          hallucination_check: Boolean(rc.hallucination_check ?? true),
          failure_taxonomy: Boolean(rc.failure_taxonomy ?? true),
          agentic_recovery: Boolean(rc.agentic_recovery),
          emulation_oracle: Boolean(rc.emulation_oracle),
          unpack_pass: Boolean(rc.unpack_pass),
          deobfuscation_pass: Boolean(rc.deobfuscation_pass),
          artifact_gen: Boolean(rc.artifact_gen),
          decoder_verify: rc.decoder_verify !== false,
          depth: Boolean(rc.depth),
          // Plan #8/#20 (2026-11-07): the behavioural model, the domain-graph
          // substrate and the domain-graph deep-dive phase; plus the CLI-parity
          // gates the SPA never sent (ti_enrich) and the HITL verdict stop.
          behavioural_model: Boolean(rc.behavioural_model),
          domain_graph: Boolean(rc.domain_graph),
          deep_dive_graph: Boolean(rc.deep_dive_graph),
          deep_dive_graph_max_steps: Number(rc.deep_dive_graph_max_steps ?? 16),
          ti_enrich: Boolean(rc.ti_enrich),
          hitl_verdict: Boolean(rc.hitl_verdict),
          winre_dynamic: Boolean(rc.winre_dynamic ?? true),
          recovery_max_funcs: Number(rc.recovery_max_funcs ?? 40),
          recovery_tier_cap: Number(rc.recovery_tier_cap ?? 5),
          winre_run: Boolean(rc.winre_run),
        },
      })
      setCfg(res.config)
      setMsg('Saved · LLM + run configuration')
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="app-main" style={{ overflowY: 'auto' }}>
      <div style={{ maxWidth: 680, margin: '0 auto' }}>
        <PageHeader
          title="Settings"
          subtitle={`LLM-only · static RE · LangGraph orch${version ? ` · v${version}` : ''}`}
        />
        {err && <ErrorBanner>{err}</ErrorBanner>}
        {msg && <NoteBanner>{msg}</NoteBanner>}

        <Panel title="LLM backend" style={{ marginTop: 'var(--sp-4)' }}>
          <div style={{ display: 'grid', gap: 'var(--sp-3)' }}>
            <Field label="Model">
              <Input
                value={cfg.llm_model || ''}
                onChange={(e) => setCfg({ ...cfg, llm_model: e.target.value })}
                placeholder="deepseek-v4-flash / deepseek-v4-pro"
              />
            </Field>
            <Field label="API URL">
              <Input
                value={cfg.llm_api_url || ''}
                onChange={(e) => setCfg({ ...cfg, llm_api_url: e.target.value })}
                placeholder="https://api.deepseek.com"
              />
            </Field>
            <Field
              label="API key"
              hint="read by the service from /opt/revai/config/llm.env — the console never stores secrets"
            >
              <div style={{ padding: '6px 0', color: 'var(--fg-dim)' }}>
                {cfg.llm_api_key_set
                  ? `configured (source: ${cfg.llm_key_source || '/opt/revai/config/llm.env'})`
                  : 'not configured — create /opt/revai/config/llm.env and set REVAI_LLM_API_KEY'}
              </div>
            </Field>
            <Field
              label="Thinking / reasoning"
              hint="Provider-specific: use a toggle (enabled/disabled) or an effort level (low/medium/high) per your provider documentation."
            >
              <Input
                value={cfg.llm_reasoning || ''}
                onChange={(e) => setCfg({ ...cfg, llm_reasoning: e.target.value })}
                placeholder="enabled"
              />
            </Field>
            <Muted>
              Product mode: {cfg.product_mode || 'LLM-only · static RE · LangGraph orch'}
            </Muted>
          </div>
        </Panel>

        <Panel title="Independent Reviewer Model (Optional)" style={{ marginTop: 'var(--sp-4)' }}>
          <Muted>
            Leave blank to inherit the main LLM backend (reviewer_is_independent=false). Set a
            distinct model or API URL to verify report claims independently in entailment checks.
          </Muted>
          <div style={{ display: 'grid', gap: 'var(--sp-3)', marginTop: 'var(--sp-3)' }}>
            <Field label="Reviewer model" hint="REVAI_LLM_REVIEWER_MODEL (blank = inherits main model)">
              <Input
                value={cfg.reviewer_model || ''}
                onChange={(e) => setCfg({ ...cfg, reviewer_model: e.target.value })}
                placeholder="(inherits main model)"
              />
            </Field>
            <Field label="Reviewer API URL" hint="REVAI_LLM_REVIEWER_API_URL (blank = inherits main URL)">
              <Input
                value={cfg.reviewer_api_url || ''}
                onChange={(e) => setCfg({ ...cfg, reviewer_api_url: e.target.value })}
                placeholder="(inherits main API URL)"
              />
            </Field>
            <Field
              label="Reviewer API key"
              hint="optional REVAI_LLM_REVIEWER_API_KEY in /opt/revai/config/llm.env (blank = inherits main key)"
            >
              <div style={{ padding: '6px 0', color: 'var(--fg-dim)' }}>
                {cfg.reviewer_api_key_set
                  ? 'configured separately in /opt/revai/config/llm.env'
                  : 'inherits main REVAI_LLM_API_KEY'}
              </div>
            </Field>
            <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--sp-3)' }}>
              <Button type="button" onClick={handleTestReviewer} disabled={revTesting}>
                {revTesting ? 'Testing…' : 'Test reviewer'}
              </Button>
              <Muted>
                Status: {cfg.reviewer_is_independent ? 'independent' : 'shared with main model'}
                {revTestMsg ? ` · ${revTestMsg}` : ''}
              </Muted>
            </div>
          </div>
        </Panel>

        <Panel title="Dynamic analysis (WinRE — optional)" style={{ marginTop: 'var(--sp-4)' }}>
          <Muted>
            WinRE detonates the sample on an isolated FlareVM and returns a pack the reports
            cite as corroboration. Install it with the optional setup step (docs/WINRE-REMOTE.md).
            These settings are non-secret — the SSH key is stored as a path only; key material
            never leaves disk.
          </Muted>
          <div style={{ display: 'grid', gap: 'var(--sp-3)', marginTop: 'var(--sp-3)' }}>
            <Field
              label="Enable dynamic analysis"
              hint="master switch — off means no detonation and static-only reports"
            >
              <Select
                value={cfg.winre_enabled ? '1' : '0'}
                onChange={(e) => setCfg({ ...cfg, winre_enabled: e.target.value === '1' })}
              >
                <option value="0">Off (default)</option>
                <option value="1">On</option>
              </Select>
            </Field>
            <Field label="FlareVM address" hint="host-only IP of the Windows analysis VM (e.g. 192.168.77.42)">
              <Input
                value={cfg.flare_host || ''}
                onChange={(e) => setCfg({ ...cfg, flare_host: e.target.value })}
                placeholder="192.168.77.42"
              />
            </Field>
            <Field label="SSH user">
              <Input
                value={cfg.flare_user || ''}
                onChange={(e) => setCfg({ ...cfg, flare_user: e.target.value })}
                placeholder="FLARE-VM"
              />
            </Field>
            <Field label="SSH port">
              <Input
                type="number"
                min={1}
                value={cfg.flare_ssh_port ?? 22}
                onChange={(e) => setCfg({ ...cfg, flare_ssh_port: Number(e.target.value) })}
              />
            </Field>
            <Field
              label="SSH key path"
              hint="path on this VM, chmod 600 — the Console never stores key material"
            >
              <Input
                value={cfg.flare_ssh_key || ''}
                onChange={(e) => setCfg({ ...cfg, flare_ssh_key: e.target.value })}
                placeholder="~/.ssh/winre-flare"
              />
            </Field>
            <Field
              label="Detonation window (seconds)"
              hint="WinRE --max-seconds; delayed C2 needs a longer window"
            >
              <Input
                type="number"
                min={30}
                value={cfg.winre_window ?? 150}
                onChange={(e) => setCfg({ ...cfg, winre_window: Number(e.target.value) })}
              />
            </Field>
            <Field label="Mode">
              <Select
                value={cfg.winre_mode || 'agentic'}
                onChange={(e) => setCfg({ ...cfg, winre_mode: e.target.value })}
              >
                <option value="agentic">agentic (default)</option>
                <option value="static">static</option>
              </Select>
            </Field>
            <Field
              label="Snapshot gate"
              hint="enforce blocks detonation without a clean FlareVM snapshot marker"
            >
              <Select
                value={cfg.winre_snapshot_gate || 'enforce'}
                onChange={(e) => setCfg({ ...cfg, winre_snapshot_gate: e.target.value })}
              >
                <option value="enforce">enforce (default)</option>
                <option value="observe">observe (advisory)</option>
                <option value="off">off</option>
              </Select>
            </Field>
            <Field
              label="WinRE LLM configuration"
              hint="WinRE uses its own provider, model and key on the driver host for every mode"
            >
              <span className="mono">WinRE .env / WINRE_LLM_* exports</span>
            </Field>
            <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--sp-2)' }}>
              <Button
                tone="ghost"
                disabled={winreTesting}
                onClick={() => void testConnection()}
                icon={<Icon.check size={13} />}
              >
                {winreTesting ? 'Testing…' : 'Test connection'}
              </Button>
              {winreTestMsg && <Muted>{winreTestMsg}</Muted>}
            </div>
            <Muted>Test uses the saved settings — press Save first after editing.</Muted>
            {cfg.winre_available && !cfg.winre_available.ok && (
              <Muted>state: {cfg.winre_available.reason}</Muted>
            )}
          </div>
        </Panel>

        <Panel title="Run configuration" style={{ marginTop: 'var(--sp-4)' }}>
          <Muted>
            Applied to every pipeline run started from this console (agentic retries,
            budgets, tool timeout scale). CLI runs can override via REVAI_* env vars.
          </Muted>
          <div style={{ display: 'grid', gap: 'var(--sp-3)', marginTop: 'var(--sp-3)' }}>
            <Field label="Budget profile">
              <Select
                value={rc.profile || 'standard'}
                onChange={(e) => setRc({ ...rc, profile: e.target.value })}
              >
                {PROFILES.map((p) => (
                  <option key={p.value} value={p.value}>
                    {p.label} — {p.hint}
                  </option>
                ))}
              </Select>
            </Field>
            <Field
              label="Depth profile"
              hint="post-pipeline: d0 deepens the pipeline's own evidence; full (#26) investigates every capability domain on the domain-node substrate with tools, a raised ceiling and forced emulation/unpack/solver — long runtimes expected"
            >
              <Select
                value={rc.depth_profile || 'd0'}
                onChange={(e) => setRc({ ...rc, depth_profile: e.target.value })}
              >
                <option value="d0">d0 — vocabulary loop over the pipeline's evidence</option>
                <option value="full">full — domain-node substrate (plan #26)</option>
              </Select>
            </Field>
            <Field
              label="Full-profile step budget"
              hint="deep-dive steps per domain-node pass (REVAI_DEPTH_FULL_MAX_STEPS); the per-domain tool budget is the domain step budget"
            >
              <Input
                type="number"
                min={1}
                value={rc.depth_full_max_steps ?? 16}
                onChange={(e) =>
                  setRc({ ...rc, depth_full_max_steps: Number(e.target.value) })
                }
              />
            </Field>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 'var(--sp-3)' }}>
            <Field label="Stage retries" hint="transient failures only (0 = none)">
              <Input
                type="number"
                min={0}
                max={10}
                value={rc.stage_retries ?? 1}
                onChange={(e) => setRc({ ...rc, stage_retries: Number(e.target.value) })}
              />
            </Field>
            <div
              style={{
                borderLeft: '3px solid #f59e0b',
                background: 'rgba(245, 158, 11, 0.10)',
                padding: 'var(--sp-2) var(--sp-3)',
                color: '#fcd34d',
                fontSize: 12,
                lineHeight: 1.45,
              }}
            >
              WARNING — stage retries are expensive: each retry re-runs the WHOLE
              stage, all its tools plus every LLM call. Keep at 0-1 unless a
              stage is flaky. Tool retries are the cheap layer.
            </div>
            <Field label="Tool retries" hint="per transient failure (timeout / MCP closed / connection)">
              <Input
                type="number"
                min={0}
                max={5}
                value={rc.tool_retries ?? 1}
                onChange={(e) => setRc({ ...rc, tool_retries: Number(e.target.value) })}
              />
            </Field>
            <Field label="Tool timeout scale" hint="1.0 = manifest timeouts">
                <Input
                  type="number"
                  step={0.5}
                  min={0.5}
                  max={10}
                  value={rc.timeout_scale ?? 1}
                  onChange={(e) => setRc({ ...rc, timeout_scale: Number(e.target.value) })}
                />
              </Field>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 'var(--sp-3)' }}>
              <Field label="Orchestrator recursion" hint="planner tool-call budget">
                <Input
                  type="number"
                  min={10}
                  max={500}
                  value={rc.recursion_limit ?? 40}
                  onChange={(e) => setRc({ ...rc, recursion_limit: Number(e.target.value) })}
                />
              </Field>
              <Field label="Deep-dive max steps" hint="agent loop steps">
                <Input
                  type="number"
                  min={4}
                  max={128}
                  value={rc.deep_max_steps ?? 16}
                  onChange={(e) => setRc({ ...rc, deep_max_steps: Number(e.target.value) })}
                />
              </Field>
            </div>
            <Field label="Retry only transient failures">
              <Select
                value={rc.retry_transient_only === false ? '0' : '1'}
                onChange={(e) => setRc({ ...rc, retry_transient_only: e.target.value === '1' })}
              >
                <option value="1">Yes — timeout / MCP / connection only (recommended)</option>
                <option value="0">No — retry any failure</option>
              </Select>
            </Field>

            <div style={{ marginTop: 'var(--sp-2)' }}>
              <Muted>Agent-loop discipline (deep-dive features, default ON)</Muted>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 'var(--sp-3)' }}>
              <Field label="Budget warnings">
                <Select
                  value={rc.budget_warnings === false ? '0' : '1'}
                  onChange={(e) => setRc({ ...rc, budget_warnings: e.target.value === '1' })}
                >
                  <option value="1">On</option>
                  <option value="0">Off</option>
                </Select>
              </Field>
              <Field label="Redundant-call nudge">
                <Select
                  value={rc.redundant_nudge === false ? '0' : '1'}
                  onChange={(e) => setRc({ ...rc, redundant_nudge: e.target.value === '1' })}
                >
                  <option value="1">On</option>
                  <option value="0">Off</option>
                </Select>
              </Field>
              <Field label="Hallucination check">
                <Select
                  value={rc.hallucination_check === false ? '0' : '1'}
                  onChange={(e) => setRc({ ...rc, hallucination_check: e.target.value === '1' })}
                >
                  <option value="1">On</option>
                  <option value="0">Off</option>
                </Select>
              </Field>
              <Field label="Failure taxonomy">
                <Select
                  value={rc.failure_taxonomy === false ? '0' : '1'}
                  onChange={(e) => setRc({ ...rc, failure_taxonomy: e.target.value === '1' })}
                >
                  <option value="1">On</option>
                  <option value="0">Off</option>
                </Select>
              </Field>
            </div>

            <div style={{ marginTop: 'var(--sp-2)' }}>
              <Muted>Analysis-stage extras (emulation, unpacking, symbolic deobfuscation)</Muted>
            </div>
            <Field label="Emulation oracle" hint="bounded Speakeasy pass: dyn-import resolution + executed functions">
              <Select
                value={rc.emulation_oracle ? '1' : '0'}
                onChange={(e) => setRc({ ...rc, emulation_oracle: e.target.value === '1' })}
              >
                <option value="1">On — run emulation oracle</option>
                <option value="0">Off (default)</option>
              </Select>
            </Field>
            <Field label="Unpack pass" hint="emulation-assisted unpacking for packed samples (runs when packer checklist flags)">
              <Select
                value={rc.unpack_pass ? '1' : '0'}
                onChange={(e) => setRc({ ...rc, unpack_pass: e.target.value === '1' })}
              >
                <option value="1">On — carve unpacked payloads</option>
                <option value="0">Off (default)</option>
              </Select>
            </Field>
            <Field label="Angr / Z3 deobfuscation" hint="verify MBA/CFF claims and deflatten control flow">
              <Select
                value={rc.deobfuscation_pass ? '1' : '0'}
                onChange={(e) => setRc({ ...rc, deobfuscation_pass: e.target.value === '1' })}
              >
                <option value="1">On — symbolic deobfuscation</option>
                <option value="0">Off (default)</option>
              </Select>
            </Field>
            <Field
              label="Analysis scripts"
              hint="generate a sample-specific extraction script, run it sandboxed, then re-derive every claimed value from the sample bytes (plan #11). Adds an 'Appendix: Analysis Scripts' report section; never gates the verdict"
            >
              <Select
                value={rc.artifact_gen ? '1' : '0'}
                onChange={(e) => setRc({ ...rc, artifact_gen: e.target.value === '1' })}
              >
                <option value="1">On — generate + verify extraction script</option>
                <option value="0">Off (default)</option>
              </Select>
            </Field>
            <Field
              label="Agentic function recovery (Stage 3.5)"
              hint="bottom-up call-graph symbol & type recovery via Ghidra/IDA pseudocode (agentic_recover_v4)"
            >
              <Select
                value={rc.agentic_recovery ? '1' : '0'}
                onChange={(e) => setRc({ ...rc, agentic_recovery: e.target.value === '1' })}
              >
                <option value="1">On — recover function names & types</option>
                <option value="0">Off (default)</option>
              </Select>
            </Field>
            <Field
              label="Behavioural model (plan #8)"
              hint="deterministic what-the-sample-does model from the run's own artifacts: capabilities with provenance, the objects they act on, and the gaps — each capability citing exact evidence rows"
            >
              <Select
                value={rc.behavioural_model ? '1' : '0'}
                onChange={(e) => setRc({ ...rc, behavioural_model: e.target.value === '1' })}
              >
                <option value="1">On — append the behavioural model</option>
                <option value="0">Off (default)</option>
              </Select>
            </Field>
            <Field
              label="Domain-graph capability coverage (plan #20 substrate)"
              hint="one bounded tool-calling node per capability domain; produces the per-domain capability ledger the behavioural model reads"
            >
              <Select
                value={rc.domain_graph ? '1' : '0'}
                onChange={(e) => setRc({ ...rc, domain_graph: e.target.value === '1' })}
              >
                <option value="1">On — domain-node capability ledger</option>
                <option value="0">Off (default)</option>
              </Select>
            </Field>
            <Field
              label="Domain-graph deep dive (plan #20)"
              hint="REPLACE the flat ReAct deep-dive planner loop with the domain-node graph (forces the capability substrate on). A failed graph pass falls back to the flat loop"
            >
              <Select
                value={rc.deep_dive_graph ? '1' : '0'}
                onChange={(e) => setRc({ ...rc, deep_dive_graph: e.target.value === '1' })}
              >
                <option value="1">On — domain-node deep dive</option>
                <option value="0">Off (default)</option>
              </Select>
            </Field>
            <Field
              label="Decoder verify (Stage 4.8)"
              hint="sandboxed pure-Python decoder check -> verified_decodings.json (default ON)"
            >
              <Select
                value={rc.decoder_verify === false ? '0' : '1'}
                onChange={(e) => setRc({ ...rc, decoder_verify: e.target.value === '1' })}
              >
                <option value="1">On (default) — verify candidate decoders</option>
                <option value="0">Off</option>
              </Select>
            </Field>
            <Field
              label="Depth mode (post-pipeline)"
              hint="opt-in deeper post-audit understanding pass (REVAI_DEPTH=1|full); off by default for faster runs"
            >
              <Select
                value={rc.depth ? '1' : '0'}
                onChange={(e) => setRc({ ...rc, depth: e.target.value === '1' })}
              >
                <option value="0">Off (default)</option>
                <option value="1">On — run depth pass after audit</option>
              </Select>
            </Field>
            <Field
              label="TI enrichment"
              hint="hash-only threat-intelligence enrichment when keys are configured (REVAI_TI_ENRICH)"
            >
              <Select
                value={rc.ti_enrich === false ? '0' : '1'}
                onChange={(e) => setRc({ ...rc, ti_enrich: e.target.value === '1' })}
              >
                <option value="1">On (default)</option>
                <option value="0">Off</option>
              </Select>
            </Field>
            <Field
              label="HITL verdict stop"
              hint="halt before publish when the quick and deep verdicts disagree, for human reconciliation (the scripted and agentic spines already honor this)"
            >
              <Select
                value={rc.hitl_verdict ? '1' : '0'}
                onChange={(e) => setRc({ ...rc, hitl_verdict: e.target.value === '1' })}
              >
                <option value="1">On — stop on verdict conflict</option>
                <option value="0">Off (default)</option>
              </Select>
            </Field>
            <div style={{ marginTop: 'var(--sp-2)' }}>
              <Muted>WinRE companion (optional): Windows detonation evidence</Muted>
            </div>
            <Field
              label="Dynamic corroboration"
              hint="include WinRE detonation evidence — runtime network, sample-process file create/write rows, Frida-decoded paths, and unpack artifact — as a corroboration block and a deterministic report section. Decoded paths alone do not prove file creation. Requires packs under the WinRE logs root; absent packs are reported as not present"
            >
              <Select
                value={rc.winre_dynamic ? '1' : '0'}
                onChange={(e) => setRc({ ...rc, winre_dynamic: e.target.value === '1' })}
              >
                <option value="1">On (default) — use packs when present</option>
                <option value="0">Off — static-only reports</option>
              </Select>
            </Field>
            <Field
              label="Detonate with WinRE before publish"
              hint="optional: run the WinRE remote driver on the FlareVM during this run, then publish with the fresh pack. Requires the dynamic settings below + REVAI_WINRE_RUN for CLI runs. A Flare-side failure is recorded and never blocks the static run"
            >
              <Select
                value={rc.winre_run ? '1' : '0'}
                onChange={(e) => setRc({ ...rc, winre_run: e.target.value === '1' })}
              >
                <option value="0">Off (default) — use an existing pack</option>
                <option value="1">On — detonate first</option>
              </Select>
            </Field>
            <Field label="Recovery max functions" hint="candidate budget for function recovery (default 40)">
              <Input
                type="number"
                min={1}
                value={rc.recovery_max_funcs ?? 40}
                onChange={(e) => setRc({ ...rc, recovery_max_funcs: Number(e.target.value) })}
              />
            </Field>
            <Field label="Recovery tier cap" hint="per-tier function cap for bottom-up analysis (default 5)">
              <Input
                type="number"
                min={1}
                value={rc.recovery_tier_cap ?? 5}
                onChange={(e) => setRc({ ...rc, recovery_tier_cap: Number(e.target.value) })}
              />
            </Field>
          </div>
        </Panel>
        <div style={{ marginTop: 'var(--sp-3)' }}>
          <Button tone="primary" disabled={saving} onClick={() => void save()} icon={<Icon.check size={13} />}>
            {saving ? 'Saving…' : 'Save'}
          </Button>
        </div>
      </div>
    </div>
  )
}
