import { useEffect, useRef, useState } from 'react'
import { LiveContext, useLiveFeed } from './api'
import { NavIcon } from './ui'
import Console from './views/Console'
import Channel from './views/Channel'
import Files from './views/Files'
import Messages from './views/Messages'
import Advisor from './views/Advisor'
import Attacks from './views/Attacks'
import Migration from './views/Migration'
import Incidents from './views/Incidents'

const SECTIONS = [
  { label: 'Monitor', items: [
    { id: 'console', label: 'Overview', C: Console },
    { id: 'channel', label: 'Quantum channel', C: Channel },
  ] },
  { label: 'Respond', items: [
    { id: 'incidents', label: 'Incident drills', C: Incidents },
  ] },
  { label: 'Protect', items: [
    { id: 'files', label: 'Encrypt files', C: Files },
    { id: 'messages', label: 'Secure messages', C: Messages },
  ] },
  { label: 'Assure', items: [
    { id: 'advisor', label: 'Advisor and audit', C: Advisor },
    { id: 'attacks', label: 'Attack lab', C: Attacks },
    { id: 'migration', label: 'PQC migration', C: Migration },
  ] },
]
const VIEWS = SECTIONS.flatMap((s) => s.items)
const fromHash = () => (VIEWS.some((v) => v.id === location.hash.slice(1)) ? location.hash.slice(1) : 'console')

function Logo() {
  return (
    <svg width="32" height="32" viewBox="0 0 32 32" aria-hidden>
      <rect width="32" height="32" rx="8" fill="#101828" />
      <path d="M10 22 22 10" stroke="#fff" strokeWidth="2.5" strokeLinecap="round" />
      <path d="M10 10l12 12" stroke="#2459e0" strokeWidth="2.5" strokeLinecap="round" />
    </svg>
  )
}

export default function App() {
  const live = useLiveFeed()
  const [view, setView] = useState(fromHash)
  const [menu, setMenu] = useState(false)
  const first = useRef(true)

  useEffect(() => {
    const onHash = () => { setView(fromHash()); setMenu(false) }
    addEventListener('hashchange', onHash)
    return () => removeEventListener('hashchange', onHash)
  }, [])
  useEffect(() => {
    const v = VIEWS.find((x) => x.id === view)
    document.title = `${v.label} · X-QSO`
    // After a page change, move focus to its title so keyboard and screen-reader users land on the new page.
    if (first.current) { first.current = false; return }
    window.scrollTo(0, 0)
    requestAnimationFrame(() => document.getElementById('page-title')?.focus())
  }, [view])
  useEffect(() => {
    if (!menu) return
    const onKey = (e) => e.key === 'Escape' && setMenu(false)
    addEventListener('keydown', onKey)
    return () => removeEventListener('keydown', onKey)
  }, [menu])

  const go = (id) => { location.hash = id }
  const current = VIEWS.find((v) => v.id === view)
  const Current = current.C

  return (
    <LiveContext.Provider value={live}>
      <a className="skip" href="#main" onClick={(e) => { e.preventDefault(); document.getElementById('page-title')?.focus() }}>Skip to content</a>
      <div className="shell">
        <aside className="sidebar">
          <div className="brand">
            <Logo />
            <div>
              <div className="brand-name">X-QSO</div>
              <div className="brand-sub">Quantum security orchestrator</div>
            </div>
            <button type="button" className="menu-btn" aria-expanded={menu} aria-controls="main-nav" onClick={() => setMenu(!menu)}>
              <span className="sr-only">{menu ? 'Close menu' : 'Open menu'}, current page </span>{current.label}
              <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" aria-hidden>
                {menu ? <path d="M4 4l8 8M12 4l-8 8" /> : <path d="M2.5 4.5h11M2.5 8h11M2.5 11.5h11" />}
              </svg>
            </button>
          </div>
          <nav className={`nav ${menu ? 'open' : ''}`} id="main-nav" aria-label="Main">
            {SECTIONS.map((s) => (
              <div key={s.label} className="nav-group" role="group" aria-labelledby={`nav-${s.label}`}>
                <div className="nav-label" id={`nav-${s.label}`}>{s.label}</div>
                {s.items.map((v) => (
                  <a key={v.id} href={`#${v.id}`} aria-current={v.id === view ? 'page' : undefined} onClick={() => setMenu(false)}>
                    <NavIcon name={v.id} /><span>{v.label}</span>
                  </a>
                ))}
              </div>
            ))}
          </nav>
          <div className="sidebar-foot">
            <span className={`live ${live.connected ? '' : 'off'}`}><i aria-hidden />{live.connected ? 'Simulation running' : 'Reconnecting…'}</span>
            {live.snapshot && <span>Cycle {live.snapshot.tick.toLocaleString()}, {Math.round(live.snapshot.tick_ms)} ms</span>}
            {live.model && <span>Advisor accuracy {(live.model.holdout_accuracy * 100).toFixed(1)}%</span>}
          </div>
        </aside>
        <main className="main" id="main">
          <Current go={go} />
        </main>
      </div>
    </LiveContext.Provider>
  )
}
