import { createContext, useContext, useEffect, useId, useRef, useState } from 'react'
import { CLASS_COLOR, CLASS_NAME, FEATURE_LABELS, STATE_NAME, agentUrl, clock, deviceFetch, forgetDevice, pct, rememberDevice } from './api'

// Heading levels follow the page outline: page h1, section h2, panel h3. A panel outside
// any Section is itself a top-level block and uses h2.
const Level = createContext(2)

export function Section({ title, note, action, children, className = '' }) {
  const id = useId()
  return (
    <section className={`section ${className}`} aria-labelledby={id}>
      <div className="section-head">
        <div>
          <h2 id={id}>{title}</h2>
          {note && <p>{note}</p>}
        </div>
        {action}
      </div>
      <Level.Provider value={3}>{children}</Level.Provider>
    </section>
  )
}

export function Panel({ title, note, action, className = '', flat = false, children, ...rest }) {
  const H = useContext(Level) === 3 ? 'h3' : 'h2'
  const id = useId()
  return (
    <section className={`panel ${flat ? 'flat' : ''} ${className}`} aria-labelledby={title ? id : undefined} {...rest}>
      {(title || action) && (
        <div className="panel-head">
          <div>
            {title && <H className="panel-title" id={id}>{title}</H>}
            {note && <p>{note}</p>}
          </div>
          {action}
        </div>
      )}
      {children}
    </section>
  )
}

export function PageHead({ title, children, action }) {
  return (
    <header className="page-head">
      <div>
        <h1 id="page-title" tabIndex={-1}>{title}</h1>
        {children && <p>{children}</p>}
      </div>
      {action && <div className="row">{action}</div>}
    </header>
  )
}

export function Slider({ label, value, min, max, step = 1, format = (v) => v, onChange, onCommit }) {
  const [local, setLocal] = useState(value)
  useEffect(() => setLocal(value), [value])
  const commit = () => onCommit && local !== value && onCommit(local)
  return (
    <label className="field">
      <div className="top"><span>{label}</span><span>{format(local)}</span></div>
      <input
        type="range" min={min} max={max} step={step} value={local ?? 0}
        onChange={(e) => { const v = Number(e.target.value); setLocal(v); onChange && onChange(v) }}
        onPointerUp={commit} onKeyUp={commit} onBlur={commit}
      />
    </label>
  )
}

export function Seg({ options, value, onChange, label }) {
  const id = useId()
  const refs = useRef([])
  const at = Math.max(0, options.findIndex((o) => o.value === value))
  const onKey = (e) => {
    const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key]
    const to = e.key === 'Home' ? 0 : e.key === 'End' ? options.length - 1 : step ? (at + step + options.length) % options.length : null
    if (to == null) return
    e.preventDefault()
    onChange(options[to].value)
    refs.current[to]?.focus()
  }
  return (
    <div className="field">
      {label && <div className="top"><span id={id}>{label}</span></div>}
      <div className="seg" role="radiogroup" aria-labelledby={label ? id : undefined} onKeyDown={onKey}>
        {options.map((o, i) => (
          <button key={o.value} ref={(el) => (refs.current[i] = el)} type="button" role="radio"
            aria-checked={o.value === value} tabIndex={i === at ? 0 : -1} onClick={() => onChange(o.value)}>{o.label}</button>
        ))}
      </div>
    </div>
  )
}

export function Toggle({ label, checked, onChange, danger }) {
  return (
    <label className="toggle">
      <span>{label}</span>
      <input type="checkbox" role="switch" className={danger ? 'danger' : ''} checked={!!checked} onChange={(e) => onChange(e.target.checked)} />
    </label>
  )
}

export function Button({ busy, disabled, children, className = '', type = 'button', ...rest }) {
  return (
    <button type={type} className={`btn ${className}`} disabled={busy || disabled} {...rest}>
      {busy && <span className="spinner" aria-hidden />}
      {children}
    </button>
  )
}

export function ClassChip({ name }) {
  if (!name) return null
  const tone = name === 'POST_QUANTUM' ? 'l' : name.includes('QUANTUM') ? 'q' : ''
  return <span className={`chip ${tone}`}><span className="sw" style={{ background: CLASS_COLOR[name] }} />{CLASS_NAME[name] || name}</span>
}

export function StateChip({ state }) {
  const tone = state === 'CRITICAL_QKD' ? 'danger' : state === 'NORMAL' ? 'ok' : state === 'THREAT_ELEVATED' ? 'q' : 'warn'
  return <span className={`chip ${tone}`}>{STATE_NAME[state] || state}</span>
}

export function ShapBars({ values, limit = 12 }) {
  const entries = Object.entries(values || {}).sort((a, b) => Math.abs(b[1]) - Math.abs(a[1])).slice(0, limit)
  const max = Math.max(0.01, ...entries.map(([, v]) => Math.abs(v)))
  return (
    <div>
      <div className="shap" role="list" aria-label="How much each input pushed the decision">
        {entries.map(([k, v]) => {
          const w = (Math.abs(v) / max) * 50
          return (
            <div className="shap-row" role="listitem" key={k} aria-label={`${FEATURE_LABELS[k]}: ${v >= 0 ? 'for' : 'against'}, ${Math.abs(v).toFixed(2)}`}>
              <span className="name" title={FEATURE_LABELS[k]}>{FEATURE_LABELS[k] || k}</span>
              <span className="track" aria-hidden>
                <span className={`bar ${v >= 0 ? 'pos' : 'neg'}`} style={v >= 0 ? { left: '50%', width: `${w}%` } : { left: `${50 - w}%`, width: `${w}%` }} />
              </span>
              <span className="val">{v >= 0 ? '+' : '−'}{Math.abs(v).toFixed(2)}</span>
            </div>
          )
        })}
      </div>
      <div className="shap-scale" aria-hidden><span /><span><span>Against</span><span>For</span></span><span /></div>
    </div>
  )
}

// FR-XAI-05: SHAP waterfall. Starts at the model's base value, adds each input's exact Shapley
// value in order of size, and ends at the model's raw score for the chosen option.
export function Waterfall({ base = 0, values, limit = 8 }) {
  const all = Object.entries(values || {}).sort((a, b) => Math.abs(b[1]) - Math.abs(a[1]))
  const top = all.slice(0, limit)
  const rest = all.slice(limit).reduce((s, [, v]) => s + v, 0)
  const steps = [...top, ...(all.length > limit ? [[`${all.length - limit} other inputs`, rest]] : [])]
  let run = base
  const rows = steps.map(([k, v]) => { const from = run; run += v; return { k, v, from, to: run } })
  const pts = [base, ...rows.map((r) => r.to)]
  const lo = Math.min(...pts), hi = Math.max(...pts), pad = (hi - lo) * 0.06 || 1
  const x = (v) => ((v - (lo - pad)) / (hi - lo + 2 * pad)) * 100
  const label = (k) => FEATURE_LABELS[k] || k
  const fmt = (v) => `${v >= 0 ? '+' : '−'}${Math.abs(v).toFixed(2)}`
  return (
    <div className="wf" role="list" aria-label="How each input moved the score from the base value to the final score">
      <div className="wf-row total" role="listitem">
        <span className="name">Base value</span>
        <span className="track" aria-hidden><span className="mark" style={{ left: `${x(base)}%` }} /></span>
        <span className="val">{base.toFixed(2)}</span>
      </div>
      {rows.map((r) => (
        <div className="wf-row" role="listitem" key={r.k} aria-label={`${label(r.k)}: ${fmt(r.v)}`}>
          <span className="name" title={label(r.k)}>{label(r.k)}</span>
          <span className="track" aria-hidden>
            <span className={`wf-bar ${r.v >= 0 ? 'pos' : 'neg'}`} style={{ left: `${x(Math.min(r.from, r.to))}%`, width: `${Math.max(Math.abs(x(r.to) - x(r.from)), 0.4)}%` }} />
          </span>
          <span className="val">{fmt(r.v)}</span>
        </div>
      ))}
      <div className="wf-row total" role="listitem">
        <span className="name">Model score</span>
        <span className="track" aria-hidden><span className="mark strong" style={{ left: `${x(run)}%` }} /></span>
        <span className="val">{run.toFixed(2)}</span>
      </div>
      <p className="caption">Raw score (log-odds) for the chosen option. Blue steps push toward it, grey steps push away. The steps add up exactly.</p>
    </div>
  )
}

export function Probabilities({ probs }) {
  return (
    <div className="probs">
      {Object.entries(probs || {}).map(([k, v]) => (
        <div className="prob" key={k}>
          <span>{CLASS_NAME[k]}</span>
          <span className="t"><i style={{ width: pct(v, 1), background: CLASS_COLOR[k] }} /></span>
          <b>{pct(v)}</b>
        </div>
      ))}
    </div>
  )
}

const SEVERITY = {
  info: { color: 'var(--text-4)', d: 'M8 7v4M8 5h.01', shape: <circle cx="8" cy="8" r="6.25" /> },
  warning: { color: 'var(--warning)', d: 'M8 6.5v3M8 11.5h.01', shape: <path d="M7.13 2.5a1 1 0 0 1 1.74 0l5.5 9.5a1 1 0 0 1-.87 1.5H2.5a1 1 0 0 1-.87-1.5z" /> },
  critical: { color: 'var(--danger)', d: 'M8 5v3.5M8 10.75h.01', shape: <path d="M5.5 1.75h5l3.75 3.75v5l-3.75 3.75h-5L1.75 10.5v-5z" /> },
}

export function SeverityIcon({ level }) {
  const s = SEVERITY[level] || SEVERITY.info
  return (
    <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke={s.color} strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" role="img" aria-label={level}>
      {s.shape}<path d={s.d} />
    </svg>
  )
}

const topic = (e) => (e.message.startsWith('Advisor now recommends') ? 'advisor-rec' : `${e.kind}:${e.message}`)

export function EventFeed({ events, limit = 30 }) {
  if (!events?.length) return <p className="empty">No activity yet. Pick a scenario above to see the system react.</p>
  const rows = []
  for (const e of events) {                          // newest first; fold repeats into the newest one
    const last = rows[rows.length - 1]
    if (last && topic(last.e) === topic(e)) { last.n += 1; last.since = e.ts } else rows.push({ e, n: 1, since: e.ts })
  }
  return (
    <ul className="feed" tabIndex={0} aria-label="Activity, newest first">
      {rows.slice(0, limit).map(({ e, n, since }) => (
        <li key={e.id}>
          <SeverityIcon level={e.severity} />
          <span>{e.message}{n > 1 && <span className="feed-more"> {topic(e) === 'advisor-rec' ? `(the recommendation changed ${n} times since ${clock(since)})` : `(${n} times since ${clock(since)})`}</span>}</span>
          <time dateTime={new Date(e.ts * 1000).toISOString()}>{clock(e.ts)}</time>
        </li>
      ))}
    </ul>
  )
}

export function Note({ tone = '', children }) {
  return <div className={`note ${tone}`} role={tone === 'danger' ? 'alert' : undefined}><SeverityIcon level={tone === 'danger' ? 'critical' : 'info'} /><span>{children}</span></div>
}

export function useToast() {
  const [toast, setToast] = useState(null)
  useEffect(() => {
    if (!toast) return
    const t = setTimeout(() => setToast(null), 4500)
    return () => clearTimeout(t)
  }, [toast])
  const node = (
    <div className="toast-region" role={toast?.err ? 'alert' : 'status'} aria-live={toast?.err ? 'assertive' : 'polite'}>
      {toast && (
        <div className={`toast ${toast.err ? 'err' : ''}`}>
          {toast.err ? <SeverityIcon level="critical" /> : (
            <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="var(--success)" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" aria-hidden><circle cx="8" cy="8" r="6.25" /><path d="m5.5 8 1.75 1.75L10.5 6.5" /></svg>
          )}
          <span>{toast.text}</span>
          <button type="button" className="toast-close" onClick={() => setToast(null)} aria-label="Dismiss">×</button>
        </div>
      )}
    </div>
  )
  return [node, (text, err = false) => setToast({ text, err })]
}

const ICONS = {
  console: <><rect x="3" y="3" width="14" height="14" rx="2" /><path d="M3 8h14M8 8v9" /></>,
  channel: <path d="M2 10h2.5l2-5 3 10 2.5-7 1.5 2H18" />,
  files: <><path d="M11 2.5H5.5a1.5 1.5 0 0 0-1.5 1.5v12a1.5 1.5 0 0 0 1.5 1.5h9A1.5 1.5 0 0 0 16 16V7.5z" /><path d="M11 2.5v5h5M8 11.5h4" /></>,
  messages: <path d="M17 12.5a1.5 1.5 0 0 1-1.5 1.5H7l-3.5 3V4.5A1.5 1.5 0 0 1 5 3h10.5A1.5 1.5 0 0 1 17 4.5z" />,
  advisor: <><circle cx="10" cy="10" r="7" /><path d="M10 13.5v.01M8 8a2 2 0 1 1 2.8 1.8c-.5.3-.8.7-.8 1.2" /></>,
  attacks: <><path d="M10 2.5 16 5v4.5c0 3.75-2.6 6.6-6 8-3.4-1.4-6-4.25-6-8V5z" /><path d="m7.5 10 1.75 1.75L12.5 8.5" /></>,
  migration: <><path d="M3 15.5h14" /><path d="M5 12.5 9 8l3 3 4-5" /><path d="M13 6h3v3" /></>,
  incidents: <><path d="M10 3 2.5 16h15z" /><path d="M10 8v3.5M10 14h.01" /></>,
}

export function NavIcon({ name }) {
  return (
    <svg width="20" height="20" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
      {ICONS[name]}
    </svg>
  )
}

const LockIcon = () => (
  <svg width="18" height="18" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
    <rect x="4" y="9" width="12" height="8" rx="1.5" /><path d="M7 9V6.5a3 3 0 0 1 6 0V9" />
  </svg>
)

// Sign in to one device, the way its owner would unlock it. A new device asks for its one-time
// setup code (from SETUP-CODE.txt next to the device) and a new passcode.
export function DeviceLock({ device, name, purpose }) {
  const [info, setInfo] = useState(null)
  const [code, setCode] = useState('')
  const [setup, setSetup] = useState('')
  const [error, setError] = useState(null)
  const [busy, setBusy] = useState(false)
  useEffect(() => {
    setInfo(null); setError(null)
    if (device) fetch(`${agentUrl(device)}/owner`).then((r) => r.json()).then(setInfo).catch(() => setError('This device is not answering.'))
  }, [device?.device_id])
  if (!device) return <p className="empty">{name} is offline.</p>
  const first = info && !info.has_passcode
  const submit = async (e) => {
    e.preventDefault(); setBusy(true); setError(null)
    try {
      const r = await fetch(`${agentUrl(device)}/owner/login`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(first ? { passcode: code, setup_code: setup } : { passcode: code }),
      })
      const j = await r.json()
      if (!r.ok) throw new Error(j.detail)
      setCode(''); setSetup(''); rememberDevice(device, j.token)
    } catch (err) { setError(err.message) }
    setBusy(false)
  }
  const id = `lock-${device.device_id}`
  const caption = !info ? 'Checking the device…'
    : first ? `New device. Enter the setup code from its SETUP-CODE.txt file and choose a passcode of at least 8 characters. You will need it to ${purpose}.`
      : info.sealed ? `Its keys are sealed since it restarted. Enter the passcode to unseal them and ${purpose}.`
        : `Enter its passcode to ${purpose}.`
  return (
    <form className="lock" onSubmit={submit} aria-labelledby={`${id}-t`}>
      <span className="lock-icon"><LockIcon /></span>
      <div className="lock-text">
        <b id={`${id}-t`}>{first ? `Set up ${name}` : `${name} is locked`}</b>
        <span className="caption">{caption}</span>
        {first && info.setup_file && <span className="caption mono lock-path">{info.setup_file}</span>}
      </div>
      {first && (
        <div className="lock-row">
          <input type="text" value={setup} onChange={(e) => setSetup(e.target.value)} aria-label={`Setup code for ${name}`}
            placeholder="Setup code, e.g. ABCDE-FGHJK" autoComplete="off" spellCheck={false} required />
        </div>
      )}
      <div className={first ? 'lock-row tight' : 'lock-row'}>
        <input type="password" value={code} onChange={(e) => setCode(e.target.value)} aria-label={first ? `New passcode for ${name}` : `Passcode for ${name}`}
          placeholder={first ? 'New passcode' : 'Passcode'} autoComplete={first ? 'new-password' : 'current-password'}
          minLength={first ? 8 : 1} required disabled={!info} />
        <Button type="submit" className="primary" busy={busy} disabled={!info}>{first ? 'Set up' : 'Unlock'}</Button>
      </div>
      {error && <p className="caption danger" role="alert">{error}</p>}
    </form>
  )
}

// Signed-in owner's controls: let drills act on this device for an hour, and lock it.
export function LockButton({ device, name }) {
  const [drills, setDrills] = useState(false)
  useEffect(() => {
    let alive = true
    const load = () => fetch(`${agentUrl(device)}/status`).then((r) => r.json()).then((s) => alive && setDrills(s.drills_allowed)).catch(() => {})
    load()
    const t = setInterval(load, 5000)
    return () => { alive = false; clearInterval(t) }
  }, [device?.device_id])
  const allow = async (on) => {
    const r = await deviceFetch(device, '/owner/drills', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ minutes: on ? 60 : 0 }) })
    if (r.ok) setDrills((await r.json()).drills_allowed)
  }
  const lock = async () => {
    await deviceFetch(device, '/owner/logout', { method: 'POST' }).catch(() => {})
    forgetDevice(device)
  }
  return (
    <div className="device-menu">
      <label className="toggle small" title="Lets incident drills act on this device for one hour">
        <span>Allow drills</span>
        <input type="checkbox" role="switch" checked={drills} onChange={(e) => allow(e.target.checked)} aria-label={`Allow drills on ${name}`} />
      </label>
      <Button className="small ghost" onClick={lock} aria-label={`Lock ${name}`}><LockIcon />Lock</Button>
    </div>
  )
}
