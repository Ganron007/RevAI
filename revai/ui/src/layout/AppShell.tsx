import { useEffect, useState } from 'react'
import { NavLink, Outlet } from 'react-router-dom'
import CommandPalette from '../components/CommandPalette'
import { Icon } from '../ds'
import { LogoMark } from '../ds/Logo'

export default function AppShell() {
  const [online, setOnline] = useState(true)
  const [version, setVersion] = useState<string | null>(null)
  const [paletteOpen, setPaletteOpen] = useState(false)

  useEffect(() => {
    let cancelled = false
    let activeCtrl: AbortController | null = null
    const ping = async () => {
      activeCtrl?.abort()
      const ctrl = new AbortController()
      activeCtrl = ctrl
      try {
        const r = await fetch('/api/pipeline-map', { signal: ctrl.signal })
        if (cancelled || ctrl.signal.aborted) return
        setOnline(r.ok)
        if (r.ok) {
          const data = (await r.json().catch(() => null)) as { version?: string } | null
          if (!cancelled && data?.version) setVersion(String(data.version))
        }
      } catch (e) {
        if (cancelled || (e instanceof DOMException && e.name === 'AbortError')) return
        setOnline(false)
      }
    }
    void ping()
    const id = window.setInterval(() => void ping(), 30000)
    return () => {
      cancelled = true
      activeCtrl?.abort()
      window.clearInterval(id)
    }
  }, [])

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setPaletteOpen((v) => !v)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  return (
    <div className="app-shell">
      <header className="topbar">
        <NavLink to="/" className="topbar-brand">
          <LogoMark size={22} />
          RevAI
          <span className="sub">Console{version ? ` · v${version}` : ''}</span>
        </NavLink>
        <nav className="topbar-nav">
          <NavLink to="/" end>
            Home
          </NavLink>
          <NavLink to="/cases">Cases</NavLink>
          <NavLink to="/stage">Stage</NavLink>
          <NavLink to="/help">Help</NavLink>
          <NavLink to="/settings">Settings</NavLink>
        </nav>
        <div className="topbar-right">
          <button className="palette-trigger" onClick={() => setPaletteOpen(true)}>
            <Icon.search size={13} />
            Search or command…
            <kbd>Ctrl K</kbd>
          </button>
          <span className={`api-health ${online ? 'up' : 'down'}`} data-tip={online ? 'API reachable' : 'API unreachable'}>
            <span className="dot" />
            {online ? 'API' : 'DOWN'}
          </span>
        </div>
      </header>
      <div className="app-body">
        <Outlet />
      </div>
      {paletteOpen && <CommandPalette onClose={() => setPaletteOpen(false)} />}
    </div>
  )
}
