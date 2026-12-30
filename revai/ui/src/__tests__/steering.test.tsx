import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import SteeringPanel from '../modules/steering/SteeringPanel'
import { CaseContext } from '../pages/caseContext'

const SHA = 'b'.repeat(64)

function mockJson(data: unknown, status = 200) {
  return Promise.resolve({
    ok: status >= 200 && status < 300,
    status,
    json: async () => data,
    text: async () => JSON.stringify(data),
    headers: new Headers({ 'content-type': 'application/json' }),
  } as Response)
}

function renderPanel(running = false) {
  return render(
    <CaseContext.Provider
      value={{
        sha: SHA,
        sample: null,
        live: { running } as never,
        mode: 'agentic',
        modes: ['agentic'],
        setMode: () => {},
        refreshLive: async () => {},
        refreshHitl: async () => {},
        runOptions: {},
        setRunOptions: () => {},
      }}
    >
      <MemoryRouter initialEntries={[`/cases/${SHA}/steering`]}>
        <Routes>
          <Route path="/cases/:sha/steering" element={<SteeringPanel />} />
        </Routes>
      </MemoryRouter>
    </CaseContext.Provider>,
  )
}

describe('SteeringPanel (L2 mid-run + L3 history)', () => {
  let postBodies: Array<{ note?: string; level?: string }> = []

  beforeEach(() => {
    postBodies = []
    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
      if (url.includes(`/api/steer/${SHA}`) && (!init || init.method !== 'POST')) {
        return mockJson({
          sha: SHA,
          latest: 'Previous L3 note',
          effective: 'Merged effective L1 note',
          levels: ['L2-mid-run', 'L3-post-hoc'],
          history: [
            {
              at: '2026-12-21T10:00:00Z',
              level: 'L3-post-hoc',
              note: 'Previous L3 note',
            },
          ],
        })
      }
      if (url.includes(`/api/steer/${SHA}`) && init?.method === 'POST') {
        const body = JSON.parse(String(init.body || '{}')) as { note?: string; level?: string }
        postBodies.push(body)
        return mockJson(
          {
            ok: true,
            sha: SHA,
            latest: body.note ?? '',
            effective: body.note ?? '',
            levels: ['L2-mid-run', 'L3-post-hoc'],
            history: [
              {
                at: '2026-12-21T10:00:00Z',
                level: 'L3-post-hoc',
                note: 'Previous L3 note',
              },
              {
                at: '2026-12-21T10:05:00Z',
                level: body.level ?? 'L3-post-hoc',
                note: body.note ?? '',
              },
            ],
          },
          201,
        )
      }
      return mockJson({ ok: true })
    })
  })

  afterEach(() => {
    cleanup()
    vi.restoreAllMocks()
  })

  it('renders effective note and timestamped L3 history', async () => {
    renderPanel(false)
    expect(await screen.findByText(/Merged effective L1 note/i)).toBeInTheDocument()
    expect(screen.getByText(/Latest recorded note: Previous L3 note/i)).toBeInTheDocument()
    expect(screen.getByText('2026-12-21T10:00:00Z')).toBeInTheDocument()
    expect(screen.getByText('L3-post-hoc')).toBeInTheDocument()
  })

  it('validates empty note submission', async () => {
    renderPanel(false)
    await screen.findByText(/Merged effective L1 note/i)
    fireEvent.click(screen.getByRole('button', { name: /Record note/i }))
    expect(await screen.findByText(/Steering note cannot be empty/i)).toBeInTheDocument()
    expect(postBodies).toHaveLength(0)
  })

  it('submits L2 mid-run directive when active run is selected', async () => {
    renderPanel(true)
    await screen.findByText(/run active/i)
    const select = screen.getByLabelText(/Steering level/i) as HTMLSelectElement
    expect(select.value).toBe('L2-mid-run')
    fireEvent.change(screen.getByLabelText(/Steering note/i), {
      target: { value: 'Inspect the XOR decoder loop at 0x401200' },
    })
    fireEvent.click(screen.getByRole('button', { name: /Record note/i }))
    await waitFor(() => {
      expect(postBodies).toHaveLength(1)
    })
    expect(postBodies[0]).toEqual({
      note: 'Inspect the XOR decoder loop at 0x401200',
      level: 'L2-mid-run',
    })
    expect(await screen.findByText(/Recorded L2 mid-run directive/i)).toBeInTheDocument()
    expect(screen.getByText('L2-mid-run')).toBeInTheDocument()
  })
})
