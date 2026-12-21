import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import AppShell from '../layout/AppShell'
import LandingPage from '../pages/LandingPage'
import CasesHub from '../pages/CasesHub'
import StageIntake from '../pages/StageIntake'
import CaseWorkspace from '../pages/CaseWorkspace'
import SettingsPage from '../pages/SettingsPage'

const SHA = 'a'.repeat(64)

function mockJson(data: unknown) {
  return Promise.resolve({
    ok: true,
    status: 200,
    json: async () => data,
    text: async () => JSON.stringify(data),
    headers: new Headers({ 'content-type': 'application/json' }),
  } as Response)
}

function installFetchMock() {
  return vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
    if (url.includes('/api/samples')) {
      return mockJson([
        {
          sha256: SHA,
          display_name: 'demo.exe',
          family_guess: 'smoke',
          verdict: 'suspicious',
          staged_at: '2026-12-21T00:00:00Z',
        },
      ])
    }
    if (url.includes('/api/orch/active')) return mockJson({ active: [] })
    if (url.includes('/api/pipeline-map')) return mockJson({ stages: [] })
    if (url.includes('/api/browse')) return mockJson({ root: '/opt/samples', entries: [] })
    if (url.includes('/api/settings')) return mockJson({ llm: {}, run_config: {} })
    if (url.includes('/api/modes/')) return mockJson({ modes: ['agentic'], default: 'agentic' })
    if (url.includes('/api/hitl/')) return mockJson({ pending: [], pending_count: 0 })
    if (url.includes('/api/orch/')) return mockJson({ running: false, stages: [], events: [] })
    return mockJson({ ok: true })
  })
}

function renderAt(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route element={<AppShell />}>
          <Route index element={<LandingPage />} />
          <Route path="cases" element={<CasesHub />} />
          <Route path="stage" element={<StageIntake />} />
          <Route path="settings" element={<SettingsPage />} />
          <Route path="cases/:sha" element={<CaseWorkspace />}>
            <Route path="orch" element={<div>Orch stub</div>} />
          </Route>
        </Route>
      </Routes>
    </MemoryRouter>,
  )
}

describe('RevAI Console route smoke tests', () => {
  beforeEach(() => {
    installFetchMock()
  })

  afterEach(() => {
    cleanup()
    vi.restoreAllMocks()
  })

  it('renders LandingPage', async () => {
    renderAt('/')
    expect(await screen.findByText(/Malware Reverse-Engineering Lab/i)).toBeInTheDocument()
  })

  it('renders CasesHub with mocked sample', async () => {
    renderAt('/cases')
    expect(await screen.findByText(/demo\.exe/i)).toBeInTheDocument()
  })

  it('renders StageIntake', async () => {
    renderAt('/stage')
    expect(await screen.findByRole('heading', { name: /Stage sample/i })).toBeInTheDocument()
  })

  it('renders CaseWorkspace shell', async () => {
    renderAt(`/cases/${SHA}/orch`)
    await waitFor(() => {
      expect(screen.getByText('Orch stub')).toBeInTheDocument()
    })
    expect(screen.getByText(/Orchestrator/i)).toBeInTheDocument()
  })

  it('renders SettingsPage', async () => {
    renderAt('/settings')
    expect(await screen.findByRole('heading', { name: /^Settings$/i })).toBeInTheDocument()
  })

  it('opens and closes CommandPalette via Ctrl+K / Escape', async () => {
    renderAt('/')
    fireEvent.keyDown(window, { key: 'k', ctrlKey: true })
    const input = await screen.findByPlaceholderText(/Jump to case, or command/i)
    expect(input).toBeInTheDocument()
    fireEvent.keyDown(input, { key: 'Escape' })
    await waitFor(() => {
      expect(screen.queryByPlaceholderText(/Jump to case, or command/i)).not.toBeInTheDocument()
    })
  })
})
