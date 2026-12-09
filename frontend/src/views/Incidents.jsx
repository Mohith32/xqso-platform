import { useEffect, useState } from 'react'
import { api, clock, pct, useLive } from '../api'
import { Button, Note, PageHead, Panel, SeverityIcon, useToast } from '../ui'

const STEPS = [
  { id: 'open', label: 'Fault injected' },
  { id: 'detected', label: 'Detected' },
  { id: 'mitigating', label: 'Fixing' },
  { id: 'resolved', label: 'Verified' },
]
const SEVERITY = { critical: 'danger', high: 'warn', medium: '' }
const KIND_LABEL = { fix: 'Fix', contain: 'Contain', investigate: 'Investigate' }
const EVENT = {
  injected: { label: 'Fault injected', level: 'warning' },
  detected: { label: 'Detected', level: 'critical' },
  contained: { label: 'Contained automatically', level: 'info' },
  action: { label: 'Operator action', level: 'info' },
  effect: { label: 'Effect', level: 'info' },
  resolved: { label: 'Resolved', level: 'ok' },
  closed: { label: 'Ended', level: 'info' },
}
const secs = (s) => (s == null ? '–' : s < 60 ? `${s.toFixed(1)} s` : `${Math.floor(s / 60)} min ${Math.round(s % 60)} s`)

function Check({ ok }) {
  return ok ? (
    <svg width="18" height="18" viewBox="0 0 18 18" fill="none" aria-label="Passing" role="img"><circle cx="9" cy="9" r="8" fill="var(--success-tint)" stroke="var(--success)" /><path d="m5.5 9 2.25 2.25L12.5 6.5" stroke="var(--success)" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" /></svg>
  ) : (
    <svg width="18" height="18" viewBox="0 0 18 18" fill="none" aria-label="Failing" role="img"><circle cx="9" cy="9" r="8" fill="var(--danger-tint)" stroke="var(--danger)" /><path d="m6.5 6.5 5 5m0-5-5 5" stroke="var(--danger)" strokeWidth="1.75" strokeLinecap="round" /></svg>
  )
}

function Stepper({ status }) {
  const order = status === 'closed' ? 0 : STEPS.findIndex((s) => s.id === status)
  return (
    <ol className="stepper" aria-label="Incident progress">
      {STEPS.map((s, i) => (
        <li key={s.id} className={i < order || status === 'resolved' ? 'done' : i === order ? 'now' : ''} aria-current={i === order ? 'step' : undefined}>
          <span className="dot">{i < order || status === 'resolved' ? '✓' : i + 1}</span>{s.label}
        </li>
      ))}
    </ol>
  )
}

const AREAS = ['Quantum channel', 'Endpoints and keys', 'AI and data', 'Integrity and compliance']

function Catalogue({ items, onStart, busy }) {
  return (
    <div className="stack-lg">
      {AREAS.map((area) => {
        const group = items.filter((d) => d.area === area)
        return group.length > 0 && (
          <section key={area} aria-labelledby={`area-${area}`}>
            <h2 id={`area-${area}`} className="area-title">{area} <span className="caption">{group.length} drills</span></h2>
            <DrillCards items={group} onStart={onStart} busy={busy} />
          </section>
        )
      })}
    </div>
  )
}

function DrillCards({ items, onStart, busy }) {
  return (
    <div className="drills">
      {items.map((d) => (
        <section key={d.kind} className="panel drill">
          <div className="row between" style={{ marginBottom: 12 }}>
            <span className={`chip ${SEVERITY[d.severity]}`}>{d.severity === 'critical' ? 'Critical' : 'High'}</span>
            <span className="caption">{d.actions.length} possible responses</span>
          </div>
          <h2>{d.title}</h2>
          <p className="small muted" style={{ margin: '6px 0 20px' }}>{d.what}</p>
          <Button className="small" busy={busy === d.kind} disabled={!!busy} onClick={() => onStart(d.kind)}>Start drill</Button>
        </section>
      ))}
    </div>
  )
}

function Active({ inc, onAction, onClose, busy }) {
  const finished = inc.status === 'resolved' || inc.status === 'closed'
  const elapsed = (inc.resolved_at || Date.now() / 1000) - inc.started
  return (
    <div className="stack-lg">
      <section className="panel">
        <div className="row between" style={{ alignItems: 'flex-start', gap: 24 }}>
          <div>
            <div className="row" style={{ marginBottom: 8 }}>
              <span className={`chip ${SEVERITY[inc.severity]}`}>{inc.severity === 'critical' ? 'Critical' : 'High'}</span>
              {inc.status === 'closed' && <span className="chip">Ended without a verified fix</span>}
            </div>
            <h2 style={{ fontSize: 20, lineHeight: '28px', fontWeight: 600 }}>{inc.title}</h2>
            <p className="muted" style={{ marginTop: 4 }}>{inc.what}</p>
          </div>
          {!finished && <Button className="small danger" onClick={onClose}>End drill</Button>}
        </div>
        <div className="divider" style={{ margin: '20px 0' }} />
        <Stepper status={inc.status} />
        <div className="incident-metrics">
          <div><div className="caption">Time to detect</div><b>{inc.ttd_s == null ? 'Watching…' : secs(inc.ttd_s)}</b>{inc.ttd_cycles != null && <span className="caption"> {inc.ttd_cycles} cycles</span>}</div>
          <div><div className="caption">{finished ? 'Time to resolve' : 'Elapsed'}</div><b>{secs(inc.ttr_s ?? elapsed)}</b></div>
          <div><div className="caption">Verification</div><b>{inc.good_cycles} of {inc.need_cycles} clean cycles</b></div>
          <div><div className="caption">Quantum route</div><b>{inc.path === 'backup' ? 'Backup fibre, 28 km' : 'Primary fibre'}</b></div>
        </div>
      </section>

      {inc.status === 'resolved' && <Note tone="ok">Fixed and verified on live data. Detected in {secs(inc.ttd_s)}, resolved in {secs(inc.ttr_s)}. A signed summary was added to the audit log.</Note>}

      <div className="grid g2">
        <div className="grid">
          <Panel title="Checks on live data" note="Re-evaluated every cycle from real measurements. All must pass for 3 cycles in a row after a fix.">
            {!inc.criteria?.length ? <p className="empty">Waiting for the first cycle…</p> : (
              <ul className="checks">
                {inc.criteria.map((c) => (
                  <li key={c.label}><Check ok={c.ok} /><span>{c.label}</span><b className={c.ok ? '' : 'danger'}>{c.value}</b></li>
                ))}
              </ul>
            )}
          </Panel>
          <Panel title="Responses" note={finished ? 'This drill is finished.' : 'Choose what to do. Each response changes the simulation; nothing is decided in advance.'}>
            <div className="actions">
              {inc.actions.map((a) => (
                <div key={a.id} className={`action ${a.done ? 'done' : ''}`}>
                  <div>
                    <div className="row" style={{ gap: 8 }}><b>{a.label}</b><span className={`chip ${a.kind === 'fix' ? 'q' : ''}`}>{KIND_LABEL[a.kind]}</span>{a.done && <span className="chip ok">Done</span>}</div>
                    <p className="small muted" style={{ marginTop: 4 }}>{a.detail}</p>
                  </div>
                  <Button className={`small ${a.kind === 'fix' && !a.done ? 'primary' : ''}`} busy={busy === a.id} disabled={finished || !!busy} onClick={() => onAction(a.id)}>
                    {a.done ? 'Run again' : 'Run'}
                  </Button>
                </div>
              ))}
            </div>
            {inc.pending?.length > 0 && !finished && <p className="caption" style={{ marginTop: 12 }}>In progress: {inc.pending.join(' ')}</p>}
          </Panel>
        </div>
        <Panel title="Timeline" note="What happened, with the live readings at each moment.">
          <ol className="timeline">
            {inc.timeline.map((t, i) => (
              <li key={i}>
                <SeverityIcon level={EVENT[t.kind]?.level === 'ok' ? 'info' : EVENT[t.kind]?.level} />
                <div>
                  <div className="row" style={{ gap: 8 }}><b>{EVENT[t.kind]?.label || t.kind}</b><time className="caption">{clock(t.ts)}, cycle {t.tick}</time></div>
                  <p>{t.text}</p>
                  {t.reading && <p className="caption">Error rate {pct(t.reading.qber, 1)}, quantum share {pct(t.reading.kbr)}, score {Math.round(t.reading.oqsi)}</p>}
                </div>
              </li>
            ))}
          </ol>
        </Panel>
      </div>
    </div>
  )
}

export default function Incidents() {
  const { snapshot } = useLive()
  const [data, setData] = useState({ catalogue: [], active: null, history: [] })
  const [local, setLocal] = useState(null)
  const [busy, setBusy] = useState(null)
  const [toast, say] = useToast()

  const load = () => api.get('/api/incidents').then((d) => { setData(d); setLocal(d.active) }).catch(() => {})
  useEffect(() => { load() }, [])

  const live = snapshot?.incident
  const inc = live && local && live.id === local.id && live.timeline.length >= local.timeline.length ? live : (local || live)
  const finished = !inc || inc.status === 'resolved' || inc.status === 'closed'
  useEffect(() => { if (inc && finished) api.get('/api/incidents').then((d) => setData((x) => ({ ...x, history: d.history }))).catch(() => {}) }, [inc?.status])   

  const run = async (key, fn) => {
    setBusy(key)
    try { setLocal(await fn()) } catch (e) { say(e.message, true) }
    setBusy(null)
  }
  const start = (kind) => run(kind, () => api.post('/api/incidents', { kind }))
  const act = (id) => run(id, () => api.post(`/api/incidents/${inc.id}/actions/${id}`))
  const close = () => run('close', () => api.post(`/api/incidents/${inc.id}/close`))

  return (
    <>
      <PageHead title="Incident drills" action={local && finished && <Button onClick={() => { setLocal(null) }}>Start another drill</Button>}>
        Inject a real fault into the running system, watch it get detected from live measurements, then fix it. A fix only counts once the live data proves it: every check must pass for three cycles in a row.
      </PageHead>

      <div className="stack-lg">
        {inc && !(finished && !local) ? <Active inc={inc} onAction={act} onClose={close} busy={busy} /> : <Catalogue items={data.catalogue} onStart={start} busy={busy} />}

        {data.history.length > 0 && (
          <section className="panel flush" aria-labelledby="hist-title">
            <div className="panel-pad" style={{ paddingBottom: 16 }}>
              <div className="panel-head" style={{ marginBottom: 0 }}><div><h2 id="hist-title" className="panel-title">Past drills</h2><p>Each one is also recorded as a signed entry in the audit log.</p></div></div>
            </div>
            <div className="scroll-x" tabIndex={0} role="region" aria-label="Past drills table, scrollable">
              <table className="t">
                <thead><tr><th>Drill</th><th>Outcome</th><th>Time to detect</th><th>Time to resolve</th><th>Responses used</th></tr></thead>
                <tbody>
                  {data.history.map((h) => (
                    <tr key={h.id}>
                      <td style={{ fontWeight: 500 }}>{h.title}<div className="caption">{clock(h.started)}</div></td>
                      <td>{h.status === 'resolved' ? <span className="chip ok">Resolved</span> : <span className="chip">Ended</span>}</td>
                      <td>{secs(h.ttd_s)}</td>
                      <td>{h.status === 'resolved' ? secs(h.ttr_s) : '–'}</td>
                      <td className="small muted">{h.actions_taken.map((a) => a.label).join(', ') || 'None'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}
      </div>
      {toast}
    </>
  )
}
