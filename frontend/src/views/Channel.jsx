import { useEffect, useState } from 'react'
import { api, pct, rate, useLive } from '../api'
import { Legend, LineChart } from '../charts'
import { Button, Note, PageHead, Panel, useToast } from '../ui'

// Polarisation: straight basis (+) sends ↕ or ↔, diagonal basis (×) sends ⤢ or ⤡
const POL = [['↕', '↔'], ['⤢', '⤡']]
const BASIS = ['+', '×']
const FATE = { kept: 'kept for the key', sampled: 'disclosed to measure errors', discarded: 'bases differ, discarded' }

function Trace({ trace }) {
  if (!trace?.length) return <p className="empty">Run an exchange to see individual photons.</p>
  // A real table for assistive technology; display: contents keeps the visual grid intact.
  const row = (label, render) => (
    <div role="row" className="ph-row">
      <span className="lab" role="rowheader">{label}</span>
      {trace.map((p, i) => render(p, i))}
    </div>
  )
  return (
    <div className="photons" style={{ '--n': trace.length }} tabIndex={0} role="table" aria-label={`First ${trace.length} photons of the exchange`}>
      {row('Alice’s bit', (p, i) => <span key={i} role="cell" className="ph">{p.a_bit}</span>)}
      {row('Alice sends', (p, i) => <span key={i} role="cell" className="ph pol" title={`Basis ${BASIS[p.a_basis]}`} aria-label={`basis ${BASIS[p.a_basis]}, bit ${p.a_bit}`}>{POL[p.a_basis][p.a_bit]}</span>)}
      {row('Eve measures', (p, i) => <span key={i} role="cell" className={`ph ${p.eve != null ? 'eve' : ''}`} title={p.eve != null ? `Eve used basis ${BASIS[p.eve]}` : 'Not intercepted'} aria-label={p.eve != null ? `intercepted, basis ${BASIS[p.eve]}` : 'not intercepted'}>{p.eve != null ? BASIS[p.eve] : ''}</span>)}
      {row('Bob’s basis', (p, i) => <span key={i} role="cell" className="ph">{BASIS[p.b_basis]}</span>)}
      {row('Bob reads', (p, i) => <span key={i} role="cell" className={`ph ${p.fate} ${p.error ? 'err' : ''}`} title={`${FATE[p.fate]}${p.error ? ', bit error' : ''}`} aria-label={`${p.b_bit}, ${FATE[p.fate]}${p.error ? ', bit error' : ''}`}>{p.b_bit}</span>)}
    </div>
  )
}

function Funnel({ q }) {
  if (!q) return null
  const rows = [
    ['Photons detected', q.n_sent],
    ['Same basis (sifted)', q.sifted],
    ['Left after error sampling', q.sifted - q.sample],
    ['Secret after correction and hashing', q.final_bits],
  ]
  return (
    <div className="funnel">
      {rows.map(([label, v]) => (
        <div className="funnel-row" key={label}>
          <div className="top"><span>{label}</span><b>{v.toLocaleString()}</b></div>
          <div className="t"><i style={{ width: `${(v / q.n_sent) * 100}%` }} /></div>
        </div>
      ))}
    </div>
  )
}

export default function Channel() {
  const { snapshot, params } = useLive()
  const [run, setRun] = useState(null)
  const [busy, setBusy] = useState(false)
  const [sweep, setSweep] = useState(null)
  const [sweeping, setSweeping] = useState(false)
  const [toast, say] = useToast()

  const exchange = async () => {
    setBusy(true)
    try { setRun(await api.post('/api/qkd/run', {})) } catch (e) { say(e.message, true) }
    setBusy(false)
  }
  const doSweep = async () => {
    setSweeping(true)
    try { setSweep(await api.get(`/api/qkd/sweep?noise=${params.noise}&eve=${params.eve}`)) } catch (e) { say(e.message, true) }
    setSweeping(false)
  }
  useEffect(() => { exchange() }, [])   

  const q = run || snapshot?.qkd
  return (
    <>
      <PageHead title="Quantum channel" action={<Button className="primary" busy={busy} onClick={exchange}>Run a new exchange</Button>}>
        Alice sends single photons to Bob using BB84, simulated on real quantum circuits. Photons where they picked different bases are discarded, a sample reveals the error rate, and error correction plus hashing remove anything an eavesdropper could know.
      </PageHead>

      <div className="stack-lg">
        <Panel title="Photon by photon" note={q ? `The first ${q.trace?.length || 0} of ${q.n_sent?.toLocaleString()} photons sent over ${q.distance_km} km of fibre.` : ''}>
          <Trace trace={q?.trace} />
          <div className="key-legend">
            <span><span className="ph kept" />{FATE.kept}</span>
            <span><span className="ph sampled" />{FATE.sampled}</span>
            <span><span className="ph discarded" />{FATE.discarded}</span>
            <span><span className="ph eve" />intercepted by Eve</span>
            <span><span className="ph err" />bit error</span>
          </div>
        </Panel>

        <div className="grid g2">
          <Panel title="Where the bits go" note="From raw detections to a key that is provably secret.">
            <div className="stack-lg">
              <Funnel q={q} />
              {q?.aborted && <Note tone="danger">{q.reason}</Note>}
            </div>
          </Panel>
          <Panel title="Exchange details">
            {q && (
              <dl className="kv">
                <dt>Error rate (QBER)</dt><dd className={q.qber > 0.11 ? 'danger' : q.qber > 0.05 ? 'warn' : ''}>{pct(q.qber, 2)} <span className="faint">({q.sample_errors} of {q.sample} bits)</span></dd>
                <dt>Error rate, worst case at 95%</dt><dd>{pct(q.qber_upper, 2)}</dd>
                <dt>Photons with matching bases</dt><dd>{pct(q.sifting_efficiency, 1)}</dd>
                <dt>Bits revealed by error correction</dt><dd>{q.ec_leak}</dd>
                <dt>Errors left after correction</dt><dd>{q.residual_errors ?? '–'}</dd>
                <dt>Alice and Bob hold the same key</dt><dd className={q.ec_verified ? 'ok' : ''}>{q.ec_verified == null ? '–' : q.ec_verified ? 'Yes, verified' : 'No'}</dd>
                <dt>Bits Eve could have seen</dt><dd className={q.eve_info > 0 ? 'danger' : ''}>{pct(q.eve_info, 1)}</dd>
                <dt>Fibre loss</dt><dd>{q.loss_db?.toFixed(1)} dB</dd>
                <dt>Secure key rate</dt><dd>{rate(q.key_rate_bps)}</dd>
                <dt>Simulation time</dt><dd>{q.t_quantum_ms?.toFixed(0)} ms</dd>
              </dl>
            )}
          </Panel>
        </div>

        <Panel title="Key rate over distance" note="Ten real exchanges from 5 to 180 km at the current noise and interception settings."
          action={<Button busy={sweeping} onClick={doSweep}>{sweep ? 'Run again' : 'Run the sweep'}</Button>}>
          {!sweep ? <p className="empty">The sweep sends about 40,000 photons and takes a few seconds.</p> : (
            <div className="stack">
              <Legend items={[{ label: 'Secure key rate', color: 'var(--quantum)' }, { label: 'Error rate', color: 'var(--text-3)' }]} />
              <LineChart height={240} logY yTicks={[10, 1e3, 1e5, 1e7]} yFormat={(v) => rate(v)}
                rightTicks={[0, 0.1, 0.2, 0.3]} rightFormat={(v) => pct(v)}
                xLabels={sweep.map((p) => `${p.distance_km} km`)} ariaLabel="Secure key rate and error rate by fibre length"
                lines={[{ y: 0.11, label: 'Safety limit', color: 'var(--danger)', axis: 'right' }]}
                series={[
                  { key: 'rate', label: 'Key rate', color: 'var(--quantum)', width: 2, values: sweep.map((p) => Math.max(p.key_rate_bps, 10)) },
                  { key: 'qber', label: 'Error rate', color: 'var(--text-3)', axis: 'right', values: sweep.map((p) => p.qber) },
                ]} />
            </div>
          )}
        </Panel>
      </div>
      {toast}
    </>
  )
}
