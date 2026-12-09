import { useEffect, useState } from 'react'
import { api, pct, useLive } from '../api'
import { Legend, LineChart } from '../charts'
import { Button, Note, PageHead, Panel, Slider, Toggle } from '../ui'

const PHASE = { CLASSICAL: 'Classical', HYBRID: 'Hybrid', POST_QUANTUM: 'Post-quantum' }
const PHASE_TINT = { CLASSICAL: 'rgba(152, 162, 179, 0.08)', HYBRID: 'rgba(36, 89, 224, 0.05)', POST_QUANTUM: 'rgba(52, 64, 84, 0.06)' }

function phaseBands(rows) {
  const bands = []
  rows.forEach((r, i) => {
    const last = bands[bands.length - 1]
    if (last && last.phase === r.phase) return
    if (last) last.to = i
    bands.push({ phase: r.phase, from: i, to: rows.length - 1, color: PHASE_TINT[r.phase], label: PHASE[r.phase] })
  })
  return bands
}

export default function Migration() {
  const { params, setParams } = useLive()
  const [velocity, setVelocity] = useState(1)
  const [rollback, setRollback] = useState(false)
  const [d, setD] = useState(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    setBusy(true)
    const q = new URLSearchParams({ velocity })
    if (rollback) q.set('rollback_at', 14)
    api.get(`/api/mac?${q}`).then(setD).catch(() => {}).finally(() => setBusy(false))
  }, [velocity, rollback])

  const rows = d?.rows || []
  const s = d?.summary
  const month = params?.migration_month ?? 10
  const current = rows[Math.min(month, rows.length - 1)]
  const [rolled, setRolled] = useState(null)
  const rollbackLive = async () => {                   // FR-MAC-04: live rollback of one phase
    try { setRolled(await api.post('/api/mac/rollback')) } catch (e) { setRolled({ error: e.message }) }
  }
  const xLabels = rows.map((r) => (r.month % 6 === 0 ? `Month ${r.month}` : ''))

  return (
    <>
      <PageHead title="PQC migration">
        When an organisation moves from RSA to post-quantum encryption, a detector trained on RSA traffic flags every new handshake as suspicious. The false alarms pile up until someone switches it off. Migration-aware calibration keeps it accurate the whole way through.
      </PageHead>

      <div className="grid g-main">
        <div className="grid">
          <Panel title="False alarms over a 30-month migration" note="About 2,000 handshakes a month, 1% of them hostile. Shading shows the phase the system detected."
            action={<Legend items={[{ label: 'Standard detector', color: 'var(--danger)' }, { label: 'With calibration', color: 'var(--quantum)' }, { label: 'Share of PQC traffic', color: 'var(--text-3)', dash: true }]} />}>
            {rows.length > 0 && (
              <LineChart height={280} yTicks={[0, 0.1, 0.2, 0.3, 0.4]} yFormat={(v) => pct(v)} rightTicks={[0, 0.5, 1]} rightFormat={(v) => pct(v)}
                xLabels={xLabels} bands={phaseBands(rows)} ariaLabel="False alarm rate by month for both detectors"
                lines={[{ y: 0.1, label: 'Target: under 10%', color: 'var(--success)' }]}
                series={[
                  { key: 'naive', label: 'Standard', color: 'var(--danger)', values: rows.map((r) => (r.naive_enabled ? r.fp_naive : null)) },
                  { key: 'mac', label: 'Calibrated', color: 'var(--quantum)', width: 2.25, values: rows.map((r) => r.fp_mac) },
                  { key: 'ratio', label: 'PQC share', color: 'var(--text-3)', dash: '4 4', axis: 'right', values: rows.map((r) => r.observed_ratio) },
                ]} />
            )}
          </Panel>
          <Panel title="Attacks caught" note="Downgraded, oversized and disguised handshakes hidden in the traffic. The standard detector catches nothing once it is switched off.">
            {rows.length > 0 && (
              <LineChart height={180} yTicks={[0, 0.5, 1]} yFormat={(v) => pct(v)} xLabels={xLabels} ariaLabel="Share of attacks caught by month"
                series={[
                  { key: 'tn', label: 'Standard', color: 'var(--danger)', values: rows.map((r) => r.tpr_naive) },
                  { key: 'tm', label: 'Calibrated', color: 'var(--quantum)', width: 2.25, values: rows.map((r) => r.tpr_mac) },
                ]} />
            )}
          </Panel>
          <section className="panel flush" aria-labelledby="cal-title">
            <div className="panel-pad" style={{ paddingBottom: 16 }}>
              <div className="panel-head" style={{ marginBottom: 0 }}>
                <div><h2 id="cal-title" className="panel-title">Calibration log</h2><p>Every threshold the calibrated detector used, month by month, so an auditor can follow its reasoning.</p></div>
              </div>
            </div>
            <div className="scroll-x" tabIndex={0} role="region" aria-label="Calibration log table, scrollable" style={{ maxHeight: 360, overflowY: 'auto' }}>
              <table className="t compact">
                <thead><tr><th>Month</th><th>Phase</th><th>PQC share</th><th>λ</th><th>Tolerance</th><th>PQC size</th><th>False alarms</th><th>Caught</th></tr></thead>
                <tbody>
                  {rows.map((r) => (
                    <tr key={r.month} className={r.month === month ? 'current' : ''}>
                      <td>{r.month}</td><td>{PHASE[r.phase]}</td><td>{pct(r.observed_ratio)}</td><td>{r.lam.toFixed(2)}</td>
                      <td>{r.t_pqc.toFixed(2)}σ</td><td>{r.mu_pqc.toFixed(1)} KB</td><td>{pct(r.fp_mac, 1)}</td><td>{pct(r.tpr_mac)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>

        <div className="grid">
          <Panel title="Results">
            {s && (
              <div className="stack-lg">
                <div className="versus">
                  <div className="outcome bad"><div className="lbl">Standard detector</div><div className="big">{pct(s.peak_fp_naive)}</div><div className="small muted">false alarms at peak</div></div>
                  <div className="outcome good"><div className="lbl">With calibration</div><div className="big">{pct(s.peak_fp_mac)}</div><div className="small muted">false alarms at peak</div></div>
                </div>
                <dl className="kv">
                  <dt>Months the standard detector was off</dt><dd className="danger">{s.blind_months_naive}</dd>
                  <dt>False alarms during the hybrid phase</dt><dd>{pct(s.transition_fp_mac, 1)}</dd>
                  <dt>Phase detected correctly</dt><dd className="ok">{pct(s.phase_accuracy, 1)}</dd>
                  <dt>Attacks caught, standard</dt><dd>{pct(s.mean_tpr_naive)}</dd>
                  <dt>Attacks caught, calibrated</dt><dd>{pct(s.mean_tpr_mac)}</dd>
                </dl>
              </div>
            )}
          </Panel>
          <Panel title="Try a different migration">
            <div className="stack-lg">
              <Slider label="Migration speed" value={velocity} min={0.4} max={2.5} step={0.1} format={(v) => `${v.toFixed(1)}×`} onCommit={setVelocity} />
              <Toggle label="Roll back one phase at month 14" checked={rollback} onChange={setRollback} />
              {busy && <span className="caption" role="status">Simulating…</span>}
            </div>
          </Panel>
          <Panel title="Live system" note="Where the Overview page sits in the migration. The advisor uses this phase as one of its inputs.">
            <div className="stack-lg">
              <Slider label="Current month" value={month} min={0} max={30} format={(v) => `Month ${v}`} onCommit={(v) => setParams({ migration_month: v })} />
              {current && (
                <dl className="kv">
                  <dt>Detected phase</dt><dd>{PHASE[current.phase]}</dd>
                  <dt>Share of PQC traffic</dt><dd>{pct(current.observed_ratio)}</dd>
                  <dt>Current tolerance</dt><dd>{current.t_pqc.toFixed(2)}σ</dd>
                </dl>
              )}
              <Button className="small" onClick={() => setParams({ velocity })}>Apply this speed to the live system</Button>
              <div className="divider" />
              <div className="row between">
                <div><b>Roll back one phase</b><p className="caption">For a migration step that breaks something. Takes effect at once and is signed into the audit log.</p></div>
                <Button className="small danger" onClick={rollbackLive} disabled={current?.phase === 'CLASSICAL'}>Roll back</Button>
              </div>
              {rolled && <Note tone={rolled.error ? 'danger' : 'ok'}>{rolled.error || `Rolled back from ${PHASE[rolled.from_phase].toLowerCase()} (month ${rolled.from_month}) to ${PHASE[rolled.to_phase].toLowerCase()} (month ${rolled.to_month}) in ${rolled.ms < 1 ? 'under a millisecond' : `${rolled.ms.toFixed(0)} ms`}.`}</Note>}
            </div>
          </Panel>
        </div>
      </div>
    </>
  )
}
