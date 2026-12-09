import { useEffect, useState } from 'react'
import { CLASS_NAME, STATE_NAME, THREATS, api, ms, pct, rate, useLive } from '../api'
import { Legend, LineChart } from '../charts'
import { Button, ClassChip, EventFeed, Note, Panel, Section, Seg, ShapBars, Slider, StateChip, Toggle } from '../ui'

const STATES = {
  NORMAL: [0.6, 0.8, 'Error rate under 5%, key rate over 100 kbps'],
  DEGRADED_QKD: [0.3, 0.6, 'Error rate 5–11% or key rate under 100 kbps'],
  CRITICAL_QKD: [0.05, 0.3, 'Error rate over 11% or key rate under 10 kbps'],
  DEVICE_STRESSED: [0.05, 0.2, 'CPU over 85% or battery under 20%'],
  THREAT_ELEVATED: [0.8, 0.95, 'Threat level elevated or critical'],
}

const lower = (s) => s[0].toLowerCase() + s.slice(1)

export function headline(s) {
  if (!s) return ['Starting the quantum channel…', 'The first exchange of photons takes about half a second.']
  const q = s.qkd.qber
  if (!s.qpcv.valid && s.qkd.aborted && Math.abs(s.qpcv.reported.qber - q) > 0.01)
    return ['Spoofed sensor data was caught. No quantum key is being used.',
      `The sensor claimed a ${pct(s.qpcv.reported.qber, 1)} error rate, but the protocol itself measured ${pct(q, 1)}. The channel is tapped, so every key now comes from ML-KEM.`]
  if (s.qkd.aborted)
    return ['Someone is listening on the channel. Keys now come from ML-KEM only.',
      `The error rate jumped to ${pct(q, 1)}, above the 11% safety limit, so the quantum key was thrown away before it could be used.`]
  const channel = q < 0.03 ? 'The channel is clean' : q < 0.05 ? 'The channel has light noise' : 'The channel is noisy'
  return [`${channel}. ${Math.round(s.kbr.kbr * 100)}% of each key comes from the quantum link.`,
    `${STATE_NAME[s.kbr.state]} state: ${lower(s.kbr.action)}. ${s.override != null ? 'A manual override is active.' : 'The blend re-adjusts the moment conditions change, and re-measures the channel every 1.5 seconds.'}`]
}

function ScenarioBar() {
  const { params, scenarios, setParams, setScenario, snapshot } = useLive()
  const [open, setOpen] = useState(false)
  const [ov, setOv] = useState(0.5)
  // FR-OQSI-04: how much each source counts toward the security score in this deployment
  const [w, setW] = useState(null)
  useEffect(() => { api.get('/api/oqsi/weights').then((r) => setW(r.weights)).catch(() => {}) }, [])
  if (!params) return null                               // after every hook: hook order must never change
  const set = (k) => (v) => setParams({ [k]: v })
  const overrideOn = snapshot?.override != null
  const setOverride = (on, v = ov) => api.post('/api/kbr/override', { value: on ? v : null })
  const setWeight = (k) => (v) => fetch('/api/oqsi/weights', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ...w, [k]: v }) })
    .then((r) => r.json()).then((r) => r.weights && setW(r.weights)).catch(() => {})
  const wfmt = (v) => `×${v.toFixed(2).replace(/\.?0+$/, '')}`
  return (
    <Panel title="Scenario" note="Pick a situation to simulate. Everything on this page reacts within a couple of seconds."
      action={<Button className="small" aria-expanded={open} onClick={() => setOpen(!open)}>{open ? 'Hide manual controls' : 'Adjust manually'}</Button>}>
      <div className="scenario-bar" role="group" aria-label="Scenarios">
        {Object.entries(scenarios || {}).map(([k, label]) => (
          <button key={k} className="pill-btn" aria-pressed={params.scenario === k} onClick={() => setScenario(k)}>{label}</button>
        ))}
        {params.scenario === 'custom' && <span className="pill-btn is-current">Custom settings</span>}
      </div>
      {open && (
        <div className="controls-grid">
          <Slider label="Fibre length" value={params.distance_km} min={1} max={200} format={(v) => `${v} km`} onCommit={set('distance_km')} />
          <Slider label="Channel noise" value={params.noise} min={0} max={0.1} step={0.005} format={(v) => pct(v, 1)} onCommit={set('noise')} />
          <Slider label="Photons intercepted" value={params.eve} min={0} max={1} step={0.05} format={(v) => pct(v)} onCommit={set('eve')} />
          <Seg label="Threat level" value={params.threat} onChange={set('threat')} options={THREATS.map((t, i) => ({ value: i, label: t }))} />
          <Slider label="Device load" value={params.cpu_base} min={5} max={100} format={(v) => `${v}%`} onCommit={set('cpu_base')} />
          <Slider label="Battery" value={params.battery} min={5} max={100} format={(v) => `${v}%`} onCommit={set('battery')} />
          <div className="stack" style={{ alignContent: 'center' }}>
            <Toggle label="Attacker fakes sensor data" checked={params.spoof} onChange={set('spoof')} danger />
            <Toggle label="Override the hybrid allocation" checked={overrideOn} onChange={(on) => setOverride(on)} />
          </div>
          {overrideOn
            ? <Slider label="Hybrid allocation (5–95%)" value={ov} min={0.05} max={0.95} step={0.05} format={(v) => pct(v)} onChange={setOv} onCommit={(v) => setOverride(true, v)} />
            : <p className="caption" style={{ alignSelf: 'center' }}>The override is for emergencies. Sensitive sessions are always served first, and every key keeps the full ML-KEM secret.</p>}
          {w && (
            <>
              <h3 className="controls-head">Security score weighting for this deployment</h3>
              <Slider label="Quantum channel" value={w.qkd} min={0.25} max={4} step={0.25} format={wfmt} onCommit={setWeight('qkd')} />
              <Slider label="Post-quantum crypto" value={w.pqc} min={0.25} max={4} step={0.25} format={wfmt} onCommit={setWeight('pqc')} />
              <Slider label="Operating context" value={w.context} min={0.25} max={4} step={0.25} format={wfmt} onCommit={setWeight('context')} />
              <p className="caption" style={{ alignSelf: 'center' }}>Each change is signed into the audit log. ×1 everywhere is the PRD default.</p>
            </>
          )}
        </div>
      )}
    </Panel>
  )
}

function KeyComposition({ s }) {
  const sources = s?.key.sources || Array(32).fill('none')
  const nQ = s?.key.n_qkd ?? 0
  const [lo, hi] = s?.kbr.band || [0, 0]
  return (
    <section className="panel flush" aria-labelledby="compose-title">
      <div className="panel-pad">
        <div className="panel-head" style={{ marginBottom: 16 }}>
          <div>
            <h2 id="compose-title" className="panel-title">Inside the current key</h2>
            <p>What HKDF-SHA3-256 mixes into this cycle’s AES-256 key: the whole ML-KEM secret, plus as many quantum bytes as the blend ratio allows. Thrown away after use.</p>
          </div>
        </div>
        <div className="compose-head">
          <div className="legend-key"><span className="sw" style={{ background: 'var(--lattice)' }} /><b>32 bytes</b><span>from ML-KEM-768, always</span></div>
          <div className="legend-key"><span className="sw" style={{ background: 'var(--quantum)' }} /><b>{nQ} bytes</b><span>from the quantum channel (BB84)</span></div>
        </div>
        <div className="strip" style={{ gridTemplateColumns: `repeat(${sources.length}, minmax(0, 1fr))` }}
             role="img" aria-label={`All 32 bytes of the ML-KEM secret plus ${nQ} quantum bytes`}>
          {sources.map((src, i) => (
            <div key={i} className={`cell ${src}`} style={{ '--i': i }} />
          ))}
        </div>
        <div className="ratio" aria-hidden>
          <div className="track" />
          <div className="band" style={{ left: `${lo * 100}%`, width: `${(hi - lo) * 100}%` }} />
          <div className="pin" style={{ left: `${(s?.kbr.kbr || 0) * 100}%` }} />
        </div>
        <div className="compose-foot">
          <span>Hybrid allocation <b style={{ color: 'var(--text)' }}>{pct(s?.kbr.kbr, 1)}</b> of ordinary sessions (up to {pct(hi)} in this state). This cycle: {s?.kbr.sessions ? `${s.kbr.sessions.hybrid_sensitive}/${s.kbr.sessions.sensitive} sensitive and ${s.kbr.sessions.hybrid_normal}/${s.kbr.sessions.normal} ordinary sessions got a hybrid key` : '–'}. QKD pool {s?.kbr.pool_bits ?? 0} bits.</span>
          <span>Key fingerprint <span className="mono">{s?.key.fingerprint || '–'}</span></span>
        </div>
      </div>
      <div className="metrics">
        <div className="metric"><div className="k"><abbr title="Quantum bit error rate: the share of bits Alice and Bob disagree on">Error rate</abbr></div><div className="v">{pct(s?.qkd.qber, 1)}</div></div>
        <div className="metric"><div className="k">Secure key rate</div><div className="v">{rate(s?.qkd.key_rate_bps)}</div></div>
        <div className="metric"><div className="k">Secret bits this round</div><div className="v">{s?.qkd.final_bits?.toLocaleString() ?? '–'}</div></div>
        <div className="metric"><div className="k">ML-KEM decapsulation</div><div className="v">{ms(s?.pqc.decaps_ms)}</div></div>
        <div className="metric"><div className="k">Device CPU</div><div className="v">{s ? `${Math.round(s.device.cpu)}%` : '–'}</div></div>
      </div>
    </section>
  )
}

function StateList({ s }) {
  return (
    <Panel title="Blend rules" note="The current state sets the allowed range for the quantum share.">
      <div className="states">
        {Object.entries(STATES).map(([name, [lo, hi, when]]) => {
          const on = s?.kbr.state === name
          const tone = name === 'CRITICAL_QKD' ? 'crit' : name === 'DEGRADED_QKD' || name === 'DEVICE_STRESSED' ? 'warn' : ''
          return (
            <div key={name} className={`state ${on ? `on ${tone}` : ''}`} aria-current={on ? 'true' : undefined}>
              <b>{STATE_NAME[name]}{on && <span className="sr-only"> (current)</span>}</b>
              <span className="rng">{pct(lo)}–{pct(hi)}</span>
              <small>{when}</small>
            </div>
          )
        })}
      </div>
    </Panel>
  )
}

function Why({ s, go }) {
  const e = s?.advisor
  return (
    <Panel title="Why this configuration" note="What the advisor recommends for new files right now, and the inputs that drove it."
      action={<Button className="small" onClick={() => go('advisor')}>Try what-if</Button>}>
      {!e ? <p className="empty">Waiting for the first decision…</p> : (
        <div className="grid g2" style={{ gap: 32 }}>
          <div className="stack">
            <div className="row">
              <ClassChip name={e.recommendation} />
              <span className="small faint">{e.source === 'policy' ? 'Written policy: the AI advisor is offline' : `${pct(e.confidence)} confident, ${Math.round(e.ensemble.agreement * 5)} of 5 models agree`}</span>
            </div>
            <p className="small muted">{e.config}</p>
            <ol className="reasons">
              {e.reasons.map((r) => <li key={r.feature}>{r.text[0].toUpperCase() + r.text.slice(1)}.</li>)}
            </ol>
            {e.consistency_flags.map((f) => <Note key={f} tone="danger">{f}</Note>)}
            {e.escalate && !e.consistency_flags.length && <Note>The models disagree, so this decision is flagged for a person to review.</Note>}
          </div>
          <div>
            <p className="chart-label" style={{ marginBottom: 12 }}>Influence of each input on choosing {CLASS_NAME[e.recommendation].toLowerCase()}</p>
            <ShapBars values={e.shap_values} limit={7} />
          </div>
        </div>
      )}
    </Panel>
  )
}

export default function Console({ go }) {
  const { snapshot: s, history: all, events } = useLive()
  const history = all.slice(-80)          // last ~2 minutes: readable, not a noise wall
  const [h1, sub] = headline(s)
  const labels = history.map((_, i) => (i === history.length - 1 ? 'Now' : ''))
  const good = s && s.oqsi.score >= 75
  const drill = s?.incident && !['resolved', 'closed'].includes(s.incident.status) ? s.incident : null
  return (
    <>
      {drill && (
        <div className="banner" role="status">
          <span><b>Drill in progress: {drill.title}.</b> {drill.status === 'open' ? 'Waiting for detection.' : drill.status === 'detected' ? 'Detected, waiting for a response.' : `Fix applied, verifying (${drill.good_cycles} of ${drill.need_cycles} clean cycles).`}</span>
          <Button className="small" onClick={() => go('incidents')}>Open the drill</Button>
        </div>
      )}
      <div className="status">
        <div>
          <div className="meta">
            {s && <StateChip state={s.kbr.state} />}
            {s && !s.qpcv.valid && <span className="chip danger">Sensor data rejected</span>}
          </div>
          <h1 id="page-title" tabIndex={-1}>{h1}</h1>
          <p>{sub}</p>
        </div>
        <div className="score">
          <div className="lbl"><abbr title="Operational Quantum Security Index: one score for quantum, post-quantum and context">Security score</abbr></div>
          <div className="n" style={{ color: s && !good ? 'var(--warning)' : 'var(--text)' }}>{s ? Math.round(s.oqsi.score) : '–'}<small>/100</small></div>
          <div className="lbl">{s ? s.oqsi.band : 'Measuring'}</div>
        </div>
      </div>

      <div className="stack-lg">
        <ScenarioBar />
        <KeyComposition s={s} />
      </div>

      <Section title="Trends" note="The last two minutes of the live control cycle.">
        <div className="grid g2">
          <Panel title="Security over time" action={<Legend items={[{ label: 'Security score', color: 'var(--text)' }, { label: 'Hybrid allocation', color: 'var(--quantum)' }]} />}>
            <LineChart height={300} xLabels={labels} yTicks={[0, 25, 50, 75, 100]} rightTicks={[0, 0.25, 0.5, 0.75, 1]} rightFormat={(v) => pct(v)}
              ariaLabel={s ? `Security score and quantum share over the last two minutes. Now: score ${Math.round(s.oqsi.score)}, quantum share ${pct(s.kbr.kbr)}.` : 'Security score and quantum share over time'}
              series={[
                { key: 'oqsi', label: 'Security score', color: 'var(--text)', values: history.map((h) => h.oqsi), yFormat: (v) => v.toFixed(0) },
                { key: 'kbr', label: 'Hybrid allocation', color: 'var(--quantum)', axis: 'right', area: true, values: history.map((h) => h.kbr) },
              ]} yFormat={(v) => Math.round(v)} />
          </Panel>
          <Panel title="Quantum channel">
            <div className="stack">
              <div>
                <p className="chart-label">Error rate <span className="faint">(the round is discarded above 11%)</span></p>
                <LineChart height={130} xLabels={labels} yTicks={[0, 0.1, 0.2, 0.3]} yFormat={(v) => pct(v)}
                  ariaLabel={s ? `Error rate over the last two minutes; now ${pct(s.qkd.qber, 1)}, limit 11%.` : 'Error rate over time'}
                  lines={[{ y: 0.11, label: '11% limit', color: 'var(--danger)' }]}
                  series={[{ key: 'qber', label: 'Error rate', color: 'var(--quantum)', values: history.map((h) => h.qber) }]} />
              </div>
              <div>
                <p className="chart-label">Secure key rate</p>
                <LineChart height={110} xLabels={labels} yTicks={[0, 0.5e6, 1e6]} yFormat={(v) => (v ? `${v / 1e6} Mbps` : '0')}
                  ariaLabel={s ? `Secure key rate over the last two minutes; now ${rate(s.qkd.key_rate_bps)}.` : 'Secure key rate over time'}
                  series={[{ key: 'rate', label: 'Key rate', color: 'var(--lattice)', values: history.map((h) => h.key_rate) }]} />
              </div>
            </div>
          </Panel>
        </div>
      </Section>

      <Section title="How the key is chosen" note="The advisor's reasoning, the blend rules it works within, and what the security score is made of.">
        <Why s={s} go={go} />
        <div className="grid g2 align-start">
            <StateList s={s} />
            <Panel title="Score breakdown" note="Each part of the security score and how much it counts right now.">
              {s && (
                <dl className="kv">
                  <dt>Quantum channel <span className="faint">× {s.oqsi.weights.alpha.toFixed(2)}</span></dt><dd>{s.oqsi.components.qkd.toFixed(0)}</dd>
                  <dt>Post-quantum <span className="faint">× {s.oqsi.weights.beta.toFixed(2)}</span></dt><dd>{s.oqsi.components.pqc.toFixed(0)}</dd>
                  <dt>Operating context <span className="faint">× {s.oqsi.weights.gamma.toFixed(2)}</span></dt><dd>{s.oqsi.components.context.toFixed(0)}</dd>
                  <dt>Sensor data check</dt><dd className={s.qpcv.valid ? 'ok' : 'danger'}>{s.qpcv.valid ? 'Passed' : 'Rejected'}</dd>
                </dl>
              )}
            </Panel>
        </div>
      </Section>

      <Section title="Activity" note="State changes, alerts and operator actions, newest first. Repeats are folded together.">
        <div className="panel"><EventFeed events={events} /></div>
      </Section>
    </>
  )
}
