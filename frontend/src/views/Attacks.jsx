import { useState } from 'react'
import { STATE_NAME, api, pct } from '../api'
import { Legend, LineChart } from '../charts'
import { Button, ClassChip, Note, PageHead, Panel, Slider, useToast } from '../ui'

function HBars({ rows }) {
  return (
    <div className="hbars">
      {rows.map((r) => (
        <div className="hbar" key={r.label}>
          <div className="top"><span>{r.label}</span><b>{pct(r.v, 1)}</b></div>
          <div className="t"><i style={{ width: `${Math.max(r.v * 100, 0.5)}%`, background: r.color }} /></div>
        </div>
      ))}
    </div>
  )
}

// Each experiment: what it does, its settings, one Run button, then the result.
function Lab({ title, note, children, run, busy, label = 'Run attack', hint, result }) {
  return (
    <Panel title={title} note={note}>
      <div className="stack-lg">
        {children}
        <div className="run-row">
          <Button className="primary" busy={busy} onClick={run}>{busy ? 'Running…' : label}</Button>
          {!result && hint && <span className="caption">{hint}</span>}
        </div>
        <div aria-live="polite">{result && <div className="lab-result">{result}</div>}</div>
      </div>
    </Panel>
  )
}

function useRun(say) {
  const [busy, setBusy] = useState(false)
  const [data, setData] = useState(null)
  const run = async (fn) => {
    setBusy(true)
    try { setData(await fn()) } catch (e) { say(e.message, true) }
    setBusy(false)
  }
  return [data, busy, run]
}

function Telemetry({ say }) {
  const [d, busy, run] = useRun(say)
  return (
    <Lab title="Faked sensor readings" note="Eve taps the fibre and sends the system a fake 1.5% error rate, hoping it keeps trusting the quantum key."
      busy={busy} run={() => run(() => api.post('/api/arv/telemetry'))} hint="Runs a real exchange with Eve intercepting every photon."
      result={d && (
        <div className="stack">
          <p className="small muted">The protocol measured <b className="danger">{pct(d.measured_qber, 1)}</b> errors while the sensor claimed <b>{pct(d.spoofed_qber, 1)}</b>. Eve saw {pct(d.eve_info)} of the bits.</p>
          <div className="versus">
            <div className={`outcome ${d.undefended.compromised ? 'bad' : 'good'}`}>
              <div className="lbl">Without physics checks</div>
              <div className="big">{d.undefended.eve_known_qkd_bits} bits</div>
              <div className="small muted" style={{ marginBottom: 12 }}>of quantum key known to Eve, so the quantum protection is fake</div>
              <ClassChip name={d.undefended.recommendation} />
            </div>
            <div className={`outcome ${d.defended.compromised ? 'bad' : 'good'}`}>
              <div className="lbl">With physics checks</div>
              <div className="big">{d.defended.eve_known_qkd_bits} bits</div>
              <div className="small muted" style={{ marginBottom: 12 }}>{d.defended.detected ? 'Fake reading caught' : 'Fake reading missed'}, {STATE_NAME[d.defended.state].toLowerCase()}</div>
              <ClassChip name={d.defended.recommendation} />
            </div>
          </div>
          {d.defended.findings.map((f) => <Note key={f} tone="info">{f}</Note>)}
        </div>
      )} />
  )
}

function Evasion({ say }) {
  const [d, busy, run] = useRun(say)
  const [eps, setEps] = useState(0.1)
  const [trials, setTrials] = useState(1000)
  return (
    <Lab title="Input manipulation" note="The attacker nudges every input they can fake, trying 40 variations per target, to push the advisor to classical encryption."
      busy={busy} run={() => run(() => api.post('/api/arv/evasion', { eps, trials }))} hint="A few seconds for 1,000 targets."
      result={d && (
          <>
            <HBars rows={[
              { label: 'Attacks that work on one model with no checks', v: d.success_undefended, color: 'var(--danger)' },
              { label: 'With model vote and physics checks, unsigned telemetry', v: d.success_defended, color: 'var(--warning)' },
              { label: 'With signed telemetry and downgrade protection', v: d.signed_telemetry.caused_by_attack, color: 'var(--success)' },
            ]} />
            <p className="small muted">
              {d.trials.toLocaleString()} high-value targets. With unsigned telemetry, the model vote stopped {d.caught_by.ensemble}, physics checks stopped {d.caught_by.qpcv} and the sensitive-data rule stopped {d.caught_by.guardrail}.
              With signed reports the attacker can only degrade the real channel ({d.signed_telemetry.attackable_inputs.map((x) => x.replace('_normalized', '').replace('_log', '').replaceAll('_', ' ')).join(', ')}),
              and downgrade protection refuses classical when that is the only cause. {d.signed_telemetry.forged_reports_rejected.toLocaleString()} of {d.signed_telemetry.forged_reports_checked.toLocaleString()} tampered reports failed ML-DSA verification.
              Separately, the model misjudges {pct(d.signed_telemetry.baseline_model_errors, 1)} of targets with no attack at all.
            </p>
          </>
      )}>
      <div className="grid g2" style={{ gap: 24 }}>
        <Slider label="Input budget" value={eps} min={0.02} max={0.3} step={0.02} format={(v) => `±${pct(v)}`} onChange={setEps} />
        <Slider label="Targets" value={trials} min={100} max={5000} step={100} format={(v) => v.toLocaleString()} onChange={setTrials} />
      </div>
    </Lab>
  )
}

function Poisoning({ say }) {
  const [d, busy, run] = useRun(say)
  const [rate, setRate] = useState(0.15)
  return (
    <Lab title="Poisoned training data" note="Before retraining, the attacker relabels sensitive records as safe for classical encryption."
      busy={busy} run={() => run(() => api.post('/api/arv/poisoning', { rate }))} label="Poison and retrain" hint="Trains three models; about 10 seconds."
      result={d && (
          <>
            <div className="stack">
              <p className="chart-label">Critical files sent to classical encryption</p>
              <HBars rows={[
                { label: 'Trained on clean data', v: d.downgrade_clean, color: 'var(--success)' },
                { label: 'Trained on poisoned data', v: d.downgrade_poisoned, color: 'var(--danger)' },
                { label: 'Poisoned, but labels screened first', v: d.downgrade_sanitised, color: 'var(--quantum)' },
              ]} />
            </div>
            <p className="small muted">The current model checked every new label before training and held back {d.removed.toLocaleString()} for review, catching {d.poison_removed.toLocaleString()} of the {d.poisoned_labels.toLocaleString()} poisoned ones.</p>
          </>
      )}>
      <Slider label="Sensitive labels poisoned" value={rate} min={0.05} max={0.4} step={0.05} format={(v) => pct(v)} onChange={setRate} />
    </Lab>
  )
}

function Robustness({ say }) {
  const [d, busy, run] = useRun(say)
  return (
    <Lab title="Stability under small changes" note="For 200 random situations: how much can a small nudge to the inputs change the advisor’s answer?"
      busy={busy} run={() => run(() => api.get('/api/arv/robustness'))} label="Measure" hint="Takes about half a second."
      result={d && (
        <div className="stack">
          <Legend items={[{ label: 'Typical change in confidence', color: 'var(--quantum)' }, { label: 'Worst 5%', color: 'var(--text-3)' }, { label: 'Answer flips', color: 'var(--danger)', dash: true }]} />
          <LineChart height={220} yTicks={[0, 0.25, 0.5, 0.75, 1]} yFormat={(v) => pct(v)} xLabels={d.map((r) => `±${pct(r.eps)}`)} ariaLabel="Change in output by size of input nudge"
            series={[
              { key: 'm', label: 'Typical', color: 'var(--quantum)', width: 2, values: d.map((r) => r.mean_delta) },
              { key: 'p', label: 'Worst 5%', color: 'var(--text-3)', values: d.map((r) => r.p95_delta) },
              { key: 'f', label: 'Flips', color: 'var(--danger)', dash: '4 3', values: d.map((r) => r.flip_rate) },
            ]} />
        </div>
      )} />
  )
}

export default function Attacks() {
  const [toast, say] = useToast()
  return (
    <>
      <PageHead title="Attack lab">
        Each experiment tries to trick X-QSO into weaker encryption, live against the real models and protocol, and compares the outcome with and without defences.
      </PageHead>
      <div className="grid g2">
        <Telemetry say={say} />
        <Evasion say={say} />
        <Poisoning say={say} />
        <Robustness say={say} />
      </div>
      {toast}
    </>
  )
}
