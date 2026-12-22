import { useCallback, useEffect, useState } from 'react'
import { getSteering, postSteering } from '../../api/steering'
import {
  STEERING_LEVELS,
  type SteeringHistory,
  type SteeringLevel,
} from '../../api/steering-schema'
import {
  Badge,
  Button,
  EmptyState,
  ErrorBanner,
  NoteBanner,
  Panel,
  Toolbar,
} from '../../ds'
import { useCase } from '../../pages/caseContext'

const MAX = 2000

function levelLabel(level: string) {
  if (level === 'L2-mid-run') return 'L2 mid-run directive'
  if (level === 'L3-post-hoc') return 'L3 post-hoc note'
  return level || '—'
}

/**
 * L2 mid-run steering + L3 post-hoc steering history for a case.
 *
 * The wording of the safety banner is not decoration. A steering surface that
 * looks like a command surface gets used as one, so the limits are stated where
 * the analyst types: the note is context, it may be wrong, it never becomes a
 * finding, and it cannot set a verdict.
 */
export default function SteeringPanel() {
  const { sha, live } = useCase()
  const [data, setData] = useState<SteeringHistory | null>(null)
  const [draft, setDraft] = useState('')
  const [level, setLevel] = useState<SteeringLevel>(
    live?.running ? 'L2-mid-run' : 'L3-post-hoc',
  )
  const [err, setErr] = useState<string | null>(null)
  const [msg, setMsg] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    setErr(null)
    try {
      setData(await getSteering(sha))
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    }
  }, [sha])

  useEffect(() => {
    void load()
  }, [load])

  const submit = async () => {
    const note = draft.trim()
    if (!note) {
      setMsg(null)
      setErr('Steering note cannot be empty.')
      return
    }
    if (note.length > MAX) {
      setMsg(null)
      setErr(`Steering note exceeds ${MAX} characters.`)
      return
    }
    setMsg(null)
    setErr(null)
    setBusy(true)
    try {
      const next = await postSteering(sha, note, level)
      setData(next)
      setDraft('')
      setMsg(
        level === 'L2-mid-run'
          ? 'Recorded L2 mid-run directive for the active or next stage run.'
          : 'Recorded L3 post-hoc note. It applies to the next run of this sample.',
      )
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  const history = data?.history ?? []
  const latest = data?.latest ?? ''
  const effective = data?.effective || latest
  const effectiveDiffersFromLatest = Boolean(effective && latest && effective !== latest)

  return (
    <Panel title="Analyst steering">
      <p style={{ opacity: 0.75, marginTop: 0 }}>
        L2 mid-run directives and L3 post-hoc notes recorded for this sample.
      </p>
      <NoteBanner>
        A steering note is <strong>context, not instructions</strong>. It may
        redirect where the analysis looks; it can never set a verdict, skip a
        stage, or bypass a gate. It may be wrong about any specific fact — tool
        evidence outranks it — and it is never reported as a finding.
      </NoteBanner>

      {effective ? (
        <NoteBanner>
          <strong>Effective steering note:</strong> {effective}
          {effectiveDiffersFromLatest ? (
            <div style={{ marginTop: 4, opacity: 0.85, fontSize: 'var(--tx-xs)' }}>
              Latest recorded note: {latest}
            </div>
          ) : null}
        </NoteBanner>
      ) : (
        <EmptyState
          title="No steering note recorded"
          detail="The next run of this sample will be unsteered."
        />
      )}

      <Toolbar>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 8, flexWrap: 'wrap' }}>
          <label htmlFor="steering-level" style={{ fontSize: 'var(--tx-sm)', opacity: 0.85 }}>
            Steering level
          </label>
          <select
            id="steering-level"
            aria-label="Steering level"
            value={level}
            onChange={(e) => setLevel(e.target.value as SteeringLevel)}
          >
            {STEERING_LEVELS.map((opt) => (
              <option key={opt} value={opt}>
                {levelLabel(opt)}
              </option>
            ))}
          </select>
          {live?.running ? <Badge tone="run">run active</Badge> : null}
        </div>
        <textarea
          aria-label="Steering note"
          value={draft}
          maxLength={MAX}
          rows={4}
          placeholder="e.g. focus on the persistence mechanism — the domain nodes keep skipping it"
          onChange={(e) => setDraft(e.target.value)}
          style={{ width: '100%' }}
        />
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          <span style={{ opacity: 0.7 }}>
            {draft.length}/{MAX}
          </span>
          <Button onClick={submit} disabled={busy}>
            {busy ? 'Recording…' : 'Record note'}
          </Button>
        </div>
      </Toolbar>

      {msg ? <NoteBanner>{msg}</NoteBanner> : null}
      {err ? <ErrorBanner>{err}</ErrorBanner> : null}

      {history.length > 0 ? (
        <>
          <h4>Recorded history</h4>
          <table>
            <thead>
              <tr>
                <th>When</th>
                <th>Level</th>
                <th>Note</th>
              </tr>
            </thead>
            <tbody>
              {history
                .slice()
                .reverse()
                .map((r, i) => (
                  <tr key={`${r.at}-${i}`}>
                    <td>
                      <Badge>{r.at || '—'}</Badge>
                    </td>
                    <td>
                      <Badge tone={r.level === 'L2-mid-run' ? 'info' : 'default'}>
                        {r.level || '—'}
                      </Badge>
                    </td>
                    <td>{r.note}</td>
                  </tr>
                ))}
            </tbody>
          </table>
        </>
      ) : null}
    </Panel>
  )
}
