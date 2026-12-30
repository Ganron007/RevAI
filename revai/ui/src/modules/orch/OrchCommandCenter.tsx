import { useEffect, useMemo, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { attestWinre, orchTrace, runWinre } from '../../api/client'
import { STAGE_LABELS, STAGE_ORDER } from '../../api/schema'
import { Badge, Button, EmptyState, Icon, Kpi, Panel, SourceBadge } from '../../ds'
import { useCase } from '../../pages/caseContext'
import type { OrchLive } from '../../api/types'

type Tool = NonNullable<OrchLive['tools']>[number]

function lightState(
  tools: Tool[],
  stageName: string,
  running: boolean,
  currentTool?: string | null,
  currentStage?: string | null,
): 'idle' | 'done' | 'run' | 'err' | 'skipped' {
  if (running && (currentStage === stageName || (currentTool && toolStageKey(currentTool) === stageName))) {
    return 'run'
  }
  const hits = tools.filter((t) => {
    const st = (t.stage || toolStageKey(t.tool)).toLowerCase()
    return st === stageName
  })
  const last = hits[hits.length - 1]
  if (!last) return 'idle'
  if (last.skipped || last.status === 'skipped') return 'skipped'
  if (last.status === 'running') return 'run'
  if (last.status === 'error' || last.status === 'failed') return 'err'
  if (last.rc === 0 || last.status === 'ok' || last.status === 'done') return 'done'
  if (last.rc != null && last.rc !== 0) return 'err'
  return 'idle'
}

function toolStageKey(tool?: string | null) {
  const t = (tool || '').replace(/^run_/, '').replace(/_agentic$/, '')
  if (t === 'section_publish' || t === 'section' || t === 'publish') return 'correlate'
  if (t === 'winre') return 'winre_dynamic'
  if (t === 'quick') return 'quick_scan'
  if (t === 'yara') return 'yara_gen'
  return t
}

function fmtDur(s?: number | null) {
  if (s == null) return ''
  if (s < 60) return `${s.toFixed(1)}s`
  return `${Math.floor(s / 60)}m${Math.round(s % 60).toString().padStart(2, '0')}s`
}

/* ── Stage timeline ─────────────────────────────────────────────────── */
function StageTimeline({
  tools,
  running,
  currentTool,
  currentStage,
  onJump,
}: {
  tools: Tool[]
  running: boolean
  currentTool?: string | null
  currentStage?: string | null
  onJump: (stage: string) => void
}) {
  const stages = [...STAGE_ORDER, 'check_quality']
  const total = tools.reduce((acc, t) => acc + (t.duration_s || 0), 0) || 1
  return (
    <div className="timeline">
      {stages.map((s) => {
        const st = lightState(tools, s, running, currentTool, currentStage)
        const dur = tools
          .filter((t) => (t.stage || toolStageKey(t.tool)) === s)
          .reduce((acc, t) => acc + (t.duration_s || 0), 0)
        const flexGrow = Math.max(1, Math.round((dur / total) * 10))
        return (
          <div
            key={s}
            className={`tl-seg ${st}`}
            style={{ flexGrow }}
            onClick={() => onJump(s)}
            data-tip={`${STAGE_LABELS[s] || s}${dur ? ` · ${fmtDur(dur)}` : ''}`}
          >
            <div className="name">{STAGE_LABELS[s] || s}</div>
            <div className="meta">
              {st === 'skipped' ? 'SKIPPED (opt-in)' : dur ? fmtDur(dur) : st === 'run' ? '…' : '—'}
            </div>
          </div>
        )
      })}
    </div>
  )
}

/* ── Agent trace tree ───────────────────────────────────────────────── */
function TraceTree({ tools, highlightStage }: { tools: Tool[]; highlightStage?: string | null }) {
  const [open, setOpen] = useState<Record<string, boolean>>(() => {
    const init: Record<string, boolean> = {}
    for (const t of tools) {
      const st = t.status === 'error' || t.status === 'failed' || (t.rc != null && t.rc !== 0)
      if (st) init[t.tool || ''] = true
    }
    return init
  })

  useEffect(() => {
    if (highlightStage) setOpen((o) => ({ ...o, [highlightStage]: true }))
  }, [highlightStage])

  // Group by outer stage tool (run_*) — nested events under deep dive
  const outer = tools.filter((t) => (t.tool || '').startsWith('run_') || (t.tool || '') === 'read_verdicts')
  const nested = tools.filter((t) => !outer.includes(t))

  const rowCls = (t: Tool) => {
    if (t.skipped || t.status === 'skipped') return 'skipped'
    if (t.status === 'running') return 'run'
    if (t.status === 'error' || t.status === 'failed' || (t.rc != null && t.rc !== 0)) return 'err'
    return 'ok'
  }

  const renderRow = (t: Tool, idx: number, child = false) => {
    const name = t.tool || `tool-${idx}`
    const expandable = !child && nested.length > 0 && name === 'run_deep_dive_agentic'
    const isOpen = open[name] ?? false
    return (
      <div key={`${name}-${idx}`}>
        <div
          className={`trace-row ${rowCls(t)}`}
          onClick={() => expandable && setOpen((o) => ({ ...o, [name]: !isOpen }))}
          style={{ ...(child ? { paddingLeft: 8 } : {}), cursor: expandable ? 'pointer' : 'default' }}
        >
          {expandable ? (
            <span className={`trace-chev${isOpen ? ' open' : ''}`}>
              <Icon.chevron size={12} />
            </span>
          ) : (
            <span style={{ width: 14 }} />
          )}
          <span className="tname">{name}</span>
          <span className="tmeta">
            <span>{t.status || (t.rc === 0 ? 'ok' : '—')}</span>
            <span>rc={t.rc ?? '—'}</span>
            <span>{fmtDur(t.duration_s)}</span>
          </span>
        </div>
        {expandable && isOpen && (
          <div className="trace-children">
            {nested.map((n, i) => renderRow(n, i, true))}
            {nested.length === 0 && <div className="muted" style={{ padding: 4 }}>no nested events captured</div>}
          </div>
        )}
      </div>
    )
  }

  if (!tools.length) return <EmptyState title="No tool events yet" detail="Run the orchestrator to populate the trace" />
  return <div className="trace">{outer.length ? outer.map((t, i) => renderRow(t, i)) : tools.map((t, i) => renderRow(t, i))}</div>
}

/* ── Live console ───────────────────────────────────────────────────── */
function LiveConsole({ live }: { live: OrchLive | null }) {
  const ref = useRef<HTMLPreElement>(null)
  const [paused, setPaused] = useState(false)
  const file = live?.log_tail || []
  const task = live?.task_log_tail || []
  const lines = file.length ? file : task
  const text = lines.join('\n') || '(empty — waiting for orchestrator output)'

  useEffect(() => {
    if (!paused && ref.current) ref.current.scrollTop = ref.current.scrollHeight
  }, [text, paused])

  return (
    <>
      <div className="console-toolbar">
        <Badge tone={live?.running ? 'run' : 'default'} pulse={!!live?.running}>
          {live?.running ? 'LIVE' : 'static'}
        </Badge>
        <span className="muted" style={{ fontSize: 'var(--tx-xs)' }}>
          {lines.length} lines
        </span>
        <span className="spacer" style={{ marginLeft: 'auto' }} />
        <Button size="sm" tone="ghost" onClick={() => setPaused((p) => !p)} icon={paused ? <Icon.play size={12} /> : <Icon.pause size={12} />}>
          {paused ? 'Resume' : 'Pause'}
        </Button>
      </div>
      <pre ref={ref} className="console" onMouseEnter={() => live?.running && setPaused(true)}>
        {text}
      </pre>
    </>
  )
}

/* ── Quality gate bar ───────────────────────────────────────────────── */
function QualityBar({ live }: { live: OrchLive | null }) {
  const [showIssues, setShowIssues] = useState(false)
  const issues = live?.quality_issues || []
  const checks = live?.quality_checks || {}
  const green = live?.quality_green
  const am = live?.audit_meta
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--sp-2)' }}>
      <div className={`qgate ${green ? 'green' : green === false ? 'red' : ''}`}>
        <Badge tone={green ? 'ok' : green === false ? 'danger' : 'default'}>
          {green ? 'QUALITY GATE GREEN' : green === false ? 'QUALITY GATE FAIL' : 'NO GATE DATA'}
        </Badge>
        {am?.reviewer_is_independent != null && (
          <span className="qgate-item" title={am.reviewer_model ? `Reviewer: ${am.reviewer_model}` : undefined}>
            <Badge tone={am.reviewer_is_independent ? 'ok' : 'default'}>
              {am.reviewer_is_independent ? 'reviewer: independent' : 'reviewer: shared'}
            </Badge>
          </span>
        )}
        {am?.relocated_total != null && am.relocated_total > 0 && (
          <span className="qgate-item" title="Real facts verified in a sibling case artifact (non-blocking)">
            <Badge tone="info">relocated: {am.relocated_total}</Badge>
          </span>
        )}
        {am?.depth_status && (
          <span className="qgate-item">
            <Badge tone={am.depth_status === 'ok' || am.depth_status === 'done' ? 'ok' : 'default'}>
              depth: {am.depth_status}
            </Badge>
          </span>
        )}
        {checks &&
          Object.entries(checks)
            .filter(([, v]) => v && typeof v === 'object' && 'source' in v)
            .map(([k, v]) => (
              <span key={k} className="qgate-item">
                <span className="muted">{k}</span>
                <SourceBadge source={v.source} />
                {v.chars != null && <span className="mono" style={{ fontSize: 'var(--tx-xs)' }}>{Math.round(v.chars / 1000)}k</span>}
              </span>
            ))}
        {issues.length > 0 && (
          <button
            type="button"
            className="qgate-item"
            onClick={() => setShowIssues((v) => !v)}
            style={{ color: 'var(--danger)', background: 'none', border: 0, cursor: 'pointer', padding: 0, font: 'inherit' }}
            title="Show or hide quality gate issues"
          >
            <Icon.alert size={13} /> {`${issues.length} ${issues.length === 1 ? 'issue' : 'issues'}`}
          </button>
        )}
      </div>
      {showIssues && issues.length > 0 && (
        <div className="panel" style={{ padding: 'var(--sp-3)', fontSize: 'var(--tx-xs)' }}>
          <ul style={{ margin: 0, paddingLeft: '1.2em', display: 'grid', gap: 4 }}>
            {issues.map((it, idx) => (
              <li key={idx} className="mono" style={{ color: 'var(--danger)', overflowWrap: 'anywhere' }}>
                {String(it)}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}

/* ── Main ───────────────────────────────────────────────────────────── */
export default function OrchCommandCenter() {
  const { sha, sample, live, refreshLive, runOptions, setRunOptions, mode: runMode } = useCase()
  const [, setTrace] = useState<Record<string, unknown> | null>(null)
  const [jumpStage, setJumpStage] = useState<string | null>(null)
  const [winreBusy, setWinreBusy] = useState(false)
  const [winreMsg, setWinreMsg] = useState<string | null>(null)
  const [showOpts, setShowOpts] = useState(false)

  const runWinreDetonation = async () => {
    if (!sha) return
    const ok = window.confirm(
      'Detonate this sample on the configured WinRE FlareVM now?\n\n' +
        'This runs the remote driver and may take several minutes. ' +
        'A Flare-side failure is recorded and never blocks the static run.',
    )
    if (!ok) return
    setWinreBusy(true)
    setWinreMsg(null)
    try {
      const r = await runWinre(sha, runMode)
      setWinreMsg(r.ok ? 'detonation started — watch the winre dynamic chip' : `failed: ${r.error}`)
      void refreshLive()
    } catch (e) {
      setWinreMsg(`failed: ${e instanceof Error ? e.message : String(e)}`)
    } finally {
      setWinreBusy(false)
    }
  }

  // RC-69 (2026-11-11): after the operator restored the FlareVM in the
  // hypervisor, one click records the control-plane attestation so the gate
  // re-arms. The restore itself is deliberately NOT a product feature.
  const doAttestWinre = async () => {
    setWinreBusy(true)
    setWinreMsg(null)
    try {
      const r = await attestWinre()
      setWinreMsg(
        r.ok
          ? 'attested verified_clean — the gate is armed'
          : `attest failed: ${r.error ?? `rc=${r.rc ?? '—'}`}`,
      )
      void refreshLive()
    } catch (e) {
      setWinreMsg(`attest failed: ${e instanceof Error ? e.message : String(e)}`)
    } finally {
      setWinreBusy(false)
    }
  }

  const gate = live?.winre?.gate as
    | { mode?: string; marker?: boolean; ledger_clean?: boolean; last_action?: string; blocked?: boolean; reason?: string; error?: string; vm_state?: { last_action?: string; detail?: string } | null }
    | undefined
  const gateLastAction = gate?.last_action ?? gate?.vm_state?.last_action
  const gateDirty = !!gate && gate.marker === true && gate.ledger_clean !== true

  useEffect(() => {
    if (!sha || live?.running || !live?.artifacts?.orchestrator_trace) return
    let cancelled = false
    void orchTrace(sha, runMode)
      .then((t) => {
        if (!cancelled) setTrace(t)
      })
      .catch(() => {
        if (!cancelled) setTrace(null)
      })
    return () => {
      cancelled = true
    }
  }, [sha, runMode, live?.running, live?.artifacts?.orchestrator_trace])

  const tools = useMemo(() => live?.tools || [], [live?.tools])
  const deep = live?.deep || {}
  const currentTool = live?.current_tool || (typeof live?.current === 'string' ? live.current : null)
  const currentStage = live?.current_stage || null

  return (
    <div>
      <div className="kpi-strip">
        <Kpi
          label="truly_green"
          value={live?.truly_green == null ? '—' : live.truly_green ? 'true' : 'FALSE'}
          tone={live?.truly_green ? 'ok' : live?.truly_green === false ? 'danger' : undefined}
          tip="all_green + quality gate + zero failed tools"
        />
        <Kpi
          label="quality"
          value={live?.quality_green == null ? '—' : live?.quality_green ? 'green' : 'FAIL'}
          tone={live?.quality_green ? 'ok' : live?.quality_green === false ? 'warn' : undefined}
        />
        <Kpi
          label="deep tools"
          value={
            Array.isArray(deep.successful_tool_calls)
              ? deep.successful_tool_calls.length
              : typeof deep.successful_tool_calls === 'number'
                ? deep.successful_tool_calls
                : '—'
          }
          tone="info"
          tip="successful tool calls inside nested LangGraph deep dive"
        />
        <Kpi
          label="deep gates"
          value={`${deep.checklist_ok ? '✓' : '·'}${deep.sql_deep_ok ? '✓' : '·'}`}
          tone={deep.checklist_ok && deep.sql_deep_ok ? 'ok' : undefined}
          tip={`checklist_ok=${String(deep.checklist_ok)} sql_deep_ok=${String(deep.sql_deep_ok)}`}
        />
        <Kpi label="engine" value={deep.engine || '—'} tone="accent" />
        <Kpi
          label="winre dynamic"
          value={
            !live?.winre
              ? '—'
              : live.winre.run?.state === 'restore_required' || live.winre.restore_required
                ? 'restore required'
                : live.winre.run?.state === 'running'
                  ? 'running…'
                  : !live.winre.corroboration_enabled
                    ? 'off'
                    : live.winre.pack_present
                      ? `pack · ${live.winre.dns ?? 0} DNS`
                      : live.winre.root_present
                        ? 'no pack'
                        : 'not configured'
          }
          tone={
            live?.winre?.run?.state === 'restore_required' || live?.winre?.restore_required
              ? 'danger'
              : live?.winre?.run?.state === 'running'
                ? 'info'
                : live?.winre?.run?.state === 'failed'
                  ? 'danger'
                  : live?.winre?.pack_present
                    ? 'ok'
                    : undefined
          }
          tip={
            live?.winre
              ? `root=${live.winre.logs_root} present=${live.winre.pack_present} ` +
                `source=${live.winre.source ?? '—'} http=${live.winre.http ?? 0} ` +
                `sni=${live.winre.sni ?? 0} ` +
                `files_written=${live.winre.files_created_written ?? 0} ` +
                `decoded_paths=${live.winre.frida_decoded_paths ?? 0} ` +
                `artifact=${live.winre.unpack_artifact ?? '—'} section=${live.winre.section_renders} ` +
                `run=${live.winre.run?.state ?? '—'}${live.winre.run?.error ? ` (${live.winre.run.error})` : ''} ` +
                `${live.winre.run?.restore_hint ? `hint: ${live.winre.run.restore_hint} ` : ''}` +
                `${live.winre.run?.clock?.skew_s != null ? `clock_skew=${live.winre.run.clock.skew_s}s${live.winre.run.clock.warn ? '!' : ''} ` : ''}` +
                `available=${live.winre.available?.ok ? 'yes' : (live.winre.available?.reason ?? '—')}`
              : 'WinRE dynamic corroboration status unavailable'
          }
        />
        <Kpi
          label="elapsed"
          value={live?.elapsed_s != null ? fmtDur(live.elapsed_s) : '—'}
        />
        <span style={{ marginLeft: 'auto', alignSelf: 'center' }}>
          {gate && (gateDirty || gate.ledger_clean === false) && (
            <span style={{ marginRight: 'var(--sp-2)', fontSize: 11, color: 'var(--danger)' }}>
              gate dirty ({gateLastAction ?? '—'}) — restore the FlareVM, then attest
            </span>
          )}
          <Button
            size="sm"
            tone={gateDirty ? 'primary' : 'ghost'}
            disabled={winreBusy || !gate || (gate.marker !== true || gate.ledger_clean === true)}
            onClick={() => void doAttestWinre()}
            title="After restoring the FlareVM to its GOLD snapshot, record the verified-clean attestation from this control plane"
          >
            {winreBusy ? '…' : 'Attest clean'}
          </Button>
          <Button
            size="sm"
            tone="ghost"
            onClick={() => setShowOpts((v) => !v)}
            title="Toggle optional stages for the next Run orch invocation"
          >
            {showOpts ? 'Hide options' : 'Run options'}
          </Button>
          <Button
            size="sm"
            tone="ghost"
            disabled={!sha || !sample || winreBusy}
            onClick={() => void runWinreDetonation()}
            title="Run the optional WinRE detonation on the configured FlareVM (Settings → Dynamic analysis)"
          >
            {winreBusy ? 'winre…' : 'Run WinRE'}
          </Button>
          <Link
            to={`/cases/${sha}/steering`}
            style={{ marginLeft: 'var(--sp-2)', marginRight: 'var(--sp-2)', fontSize: 'var(--tx-xs)' }}
            title="Open L2 mid-run steering directives and L3 steering history"
          >
            {live?.running ? 'L2 Steer live →' : 'Steering →'}
          </Link>
          <Button size="sm" tone="ghost" icon={<Icon.refresh size={12} />} onClick={() => void refreshLive()}>
            Refresh
          </Button>
          {winreMsg && (
            <span style={{ marginLeft: 'var(--sp-2)', fontSize: 11, opacity: 0.8 }}>{winreMsg}</span>
          )}
        </span>
      </div>

      <Panel title="Stage timeline" style={{ marginBottom: 'var(--sp-4)' }}>
        {showOpts && (
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 14, alignItems: 'center', marginBottom: 'var(--sp-3)', padding: '8px 10px', background: 'var(--bg-2)', border: '1px solid var(--line)', borderRadius: 'var(--r-sm)', fontSize: 'var(--tx-xs)' }}>
            {(
              [
                ['behavioural_model', 'Behavioural model'],
                ['decoder_verify', 'Decoder verify'],
                ['agentic_recovery', 'Function recovery'],
                ['artifact_gen', 'Artifact gen'],
                ['depth', 'Depth'],
                ['winre_run', 'WinRE'],
              ] as const
            ).map(([k, lbl]) => (
              <label key={k} style={{ display: 'inline-flex', alignItems: 'center', gap: 6, cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={Boolean(runOptions?.[k])}
                  onChange={(e) => setRunOptions({ ...runOptions, [k]: e.target.checked })}
                />
                <span>{lbl}</span>
              </label>
            ))}
          </div>
        )}
        <StageTimeline
          tools={tools}
          running={!!live?.running}
          currentTool={currentTool}
          currentStage={currentStage}
          onJump={(s) => setJumpStage(s)}
        />
      </Panel>

      <div className="split-55" style={{ marginBottom: 'var(--sp-4)' }}>
        <Panel title="Agent trace">
          <TraceTree tools={tools} highlightStage={jumpStage} />
        </Panel>
        <Panel title="Live console">
          <LiveConsole live={live} />
        </Panel>
      </div>

      <QualityBar live={live} />

      {live?.audit_meta && (live.audit_meta.verdict || (live.audit_meta.key_artifacts?.length ?? 0) > 0) && (
        <Panel title="Audit & key artifacts" style={{ marginTop: 'var(--sp-4)' }}>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10, alignItems: 'center', marginBottom: 8, fontSize: 'var(--tx-xs)' }}>
            {live.audit_meta.verdict && (
              <Badge tone={live.audit_meta.verdict === 'malicious' ? 'danger' : live.audit_meta.verdict === 'benign' ? 'ok' : 'warn'}>
                {live.audit_meta.verdict}{live.audit_meta.score != null ? ` ${live.audit_meta.score}` : ''}
              </Badge>
            )}
            {live.audit_meta.all_green != null && (
              <Badge tone={live.audit_meta.all_green ? 'ok' : 'danger'}>
                all_green: {String(live.audit_meta.all_green)}
              </Badge>
            )}
            {live.audit_meta.claims_total != null && (
              <span className="mono muted">
                supported {live.audit_meta.supported_total ?? 0}/{live.audit_meta.claims_total} · relocated {live.audit_meta.relocated_total ?? 0} · violations {live.audit_meta.violations_total ?? 0}
              </span>
            )}
            <Link to={`/cases/${sha}/reports`} style={{ marginLeft: 'auto', fontSize: 'var(--tx-xs)' }}>
              Reports →
            </Link>
            <Link to={`/cases/${sha}/evidence`} style={{ fontSize: 'var(--tx-xs)' }}>
              Evidence →
            </Link>
          </div>
          {(live.audit_meta.key_artifacts?.length ?? 0) > 0 && (
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
              {live.audit_meta.key_artifacts!.map((rel) => (
                <Link
                  key={rel}
                  to={rel.endsWith('.md') && rel.includes('AUDIT-REPORT') ? `/cases/${sha}/reports` : `/cases/${sha}/evidence`}
                  className="mono"
                  style={{ fontSize: '0.7rem', padding: '2px 7px', border: '1px solid var(--line)', borderRadius: 3, background: 'var(--bg-2)', color: 'var(--tx-1)' }}
                >
                  {rel}
                </Link>
              ))}
            </div>
          )}
        </Panel>
      )}
    </div>
  )
}
