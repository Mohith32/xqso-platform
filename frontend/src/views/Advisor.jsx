import { useEffect, useRef, useState } from 'react'
import { CLASS_NAME, THREATS, api, clock, human, ms, pct, rate, useLive } from '../api'
import { Button, ClassChip, Note, PageHead, Panel, Probabilities, Section, Seg, Slider, Toggle, Waterfall, useToast } from '../ui'

const DEFAULTS = {
  qber_normalized: 0.08, key_rate_log: 5.8, channel_loss_db: 3, device_cpu_percent: 35,
  device_memory_percent: 45, file_size_mb: 5, data_sensitivity_level: 4, threat_level_encoded: 1,
  network_latency_ms: 20, migration_phase: 1, user_trust_level: 3, compliance_required: 1,
}
const KIND = { explanation: 'Live decision', file: 'File encrypted', decrypt: 'File decrypted' }

function Audit() {
  const [rows, setRows] = useState([])
  const [verify, setVerify] = useState(null)
  const [busy, setBusy] = useState(null)
  const [hash, setHash] = useState('')
  const [found, setFound] = useState(null)
  const [toast, say] = useToast()
  const load = () => api.get('/api/audit?limit=40').then(setRows).catch(() => {})
  useEffect(() => { load(); const t = setInterval(load, 6000); return () => clearInterval(t) }, [])

  const act = async (name, fn) => {
    setBusy(name)
    try { await fn() } catch (e) { say(e.message, true) }
    setBusy(null)
  }
  const check = () => act('verify', async () => setVerify(await api.get('/api/audit/verify')))
  const tamper = () => act('tamper', async () => { await api.post('/api/audit/tamper'); setVerify(await api.get('/api/audit/verify')); load() })
  const restore = () => act('restore', async () => { setVerify(await api.post('/api/audit/restore')); load() })
  const find = () => act('find', async () => setFound(await api.get(`/api/audit/${encodeURIComponent(hash.trim())}`)))

  return (
    <div className="panel flush">
      <div className="panel-pad">
        <div className="panel-head">
          <p className="small muted">Changing any record breaks every link after it, so tampering always shows.</p>
          <div className="row">
            <Button className="small" busy={busy === 'verify'} onClick={check}>Verify the log</Button>
            <Button className="small danger" busy={busy === 'tamper'} onClick={tamper}>Simulate an insider edit</Button>
            {verify && !verify.ok && <Button className="small" busy={busy === 'restore'} onClick={restore}>Undo the edit</Button>}
          </div>
        </div>
        <div className="stack">
          {verify && (verify.ok
            ? <Note tone="ok">All {verify.checked} records check out: fingerprints, links and signatures are intact.</Note>
            : <Note tone="danger">Record {verify.broken_at} has been changed: its {verify.failed} no longer matches. The log shows it was tampered with.</Note>)}
          <form className="row" style={{ flexWrap: 'nowrap' }} onSubmit={(e) => { e.preventDefault(); find() }}>
            <input type="text" value={hash} onChange={(e) => setHash(e.target.value)} placeholder="Paste a fingerprint to look up a record" aria-label="Record fingerprint" />
            <Button type="submit" busy={busy === 'find'} disabled={!hash.trim()}>Look up</Button>
          </form>
          {found && <pre className="code">{JSON.stringify(found.record, null, 2)}</pre>}
        </div>
      </div>
      <div className="scroll-x" tabIndex={0} role="region" aria-label="Audit records table, scrollable" style={{ borderTop: '1px solid var(--border)' }}>
        <table className="t">
          <thead><tr><th>#</th><th>Event</th><th>Decision</th><th>Fingerprint</th><th>Time</th></tr></thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.id}>
                <td className="faint">{r.id}</td>
                <td>{KIND[r.kind] || human(r.kind)}</td>
                <td>{r.record.recommendation ? <ClassChip name={r.record.config || r.record.recommendation} /> : <span className="muted">{r.record.name || '–'}</span>}</td>
                <td><button className="link" onClick={() => setHash(r.hash)} title="Use this fingerprint">{r.hash.slice(0, 16)}…</button></td>
                <td className="faint">{clock(r.ts)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {toast}
    </div>
  )
}

// REL-04 and FR-XAI-06: run without the AI, and retrain only through checks.
function AdvisorOps() {
  const [offline, setOffline] = useState(false)
  const [last, setLast] = useState(null)
  const [busy, setBusy] = useState(false)
  const [toast, say] = useToast()
  useEffect(() => { api.get('/api/state').then((s) => { setOffline(s.advisor_offline); setLast(s.retraining) }).catch(() => {}) }, [])
  const toggle = async (v) => {
    try { setOffline((await api.post('/api/xaisa/offline', { offline: v })).offline) } catch (e) { say(e.message, true) }
  }
  const retrain = async () => {
    setBusy(true)
    try {
      const r = await api.post('/api/xaisa/retrain')
      setLast(r); say(r.promoted ? 'The new model passed every check and is now live' : 'The new model failed a check; the live model stays', !r.promoted)
    } catch (e) { say(e.message, true) }
    setBusy(false)
  }
  return (
    <Panel title="Advisor operations" note="Encryption never waits on the AI, and a retrained model goes live only if it passes every check.">
      <div className="stack-lg">
        <Toggle label="Simulate an advisor outage" checked={offline} onChange={toggle} danger />
        {offline && <Note tone="danger">The advisor is offline. Files and the live cycle use the written policy from the same inputs, and every decision is marked for review.</Note>}
        <div className="divider" />
        <div className="row between">
          <div><b>Retrain and verify</b><p className="caption">Trains a new ensemble beside the live one, then checks accuracy, exact SHAP sums, restricted-data safety, agreement and consistency flags.</p></div>
          <Button busy={busy} onClick={retrain} disabled={offline}>{busy ? 'Training…' : 'Retrain'}</Button>
        </div>
        {last && (
          <div className="stack">
            <Note tone={last.promoted ? 'ok' : 'danger'}>
              {last.promoted ? `Promoted ${last.candidate_version}; the previous model is kept for rollback.` : `Rejected ${last.candidate_version}; ${last.live_version} stays live.`} Took {last.seconds} s.
            </Note>
            <ul className="verify-list">
              {last.checks.map((c) => <li key={c.label} className={c.ok ? 'ok' : 'danger'}><span aria-hidden>{c.ok ? '✓' : '✕'}</span><span>{c.label}<small>{c.value}</small></span></li>)}
            </ul>
          </div>
        )}
      </div>
      {toast}
    </Panel>
  )
}

// REL-03
function Backups() {
  const [b, setB] = useState(null)
  const [busy, setBusy] = useState(false)
  const [toast, say] = useToast()
  const load = () => api.get('/api/backups').then(setB).catch(() => {})
  useEffect(() => { load() }, [])
  const now = async () => {
    setBusy(true)
    try { const r = await api.post('/api/backups'); say(`Backup ${r.name} ${r.verified ? 'verified' : 'FAILED verification'}`, !r.verified); load() } catch (e) { say(e.message, true) }
    setBusy(false)
  }
  return (
    <Panel title="Backups" note={b ? `Every ${b.every_hours} hours, the last ${b.kept} kept. Each copy is re-verified: audit chain and signatures. Devices back up their own sealed keys.` : ''}
      action={<Button className="small" busy={busy} onClick={now}>Back up now</Button>}>
      {!b?.backups.length ? <p className="empty">The first backup runs a minute after start.</p> : (
        <table className="t compact">
          <thead><tr><th>Backup</th><th>Files</th><th>Audit records</th><th>Check</th></tr></thead>
          <tbody>
            {b.backups.slice(0, 5).map((x) => (
              <tr key={x.name}>
                <td><div>{x.ts ? clock(x.ts) : x.name}</div><div className="caption">{x.reason}</div></td>
                <td>{x.files ?? '–'}</td>
                <td>{x.audit_records ?? '–'}</td>
                <td className={x.verified ? 'ok' : 'danger'}>{x.verified ? 'Verified' : x.verified === false ? 'Failed' : '–'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {toast}
    </Panel>
  )
}

export default function Advisor() {
  const { snapshot, model } = useLive()
  const [f, setF] = useState(DEFAULTS)
  const [e, setE] = useState(null)
  const timer = useRef(null)

  useEffect(() => {
    clearTimeout(timer.current)
    timer.current = setTimeout(() => api.post('/api/xaisa/explain', f).then(setE).catch(() => {}), 120)
    return () => clearTimeout(timer.current)
  }, [f])

  const set = (k) => (v) => setF((x) => ({ ...x, [k]: v }))
  const live = () => snapshot && setF({ ...snapshot.advisor.features })

  return (
    <>
      <PageHead title="Advisor and audit" action={<Button onClick={live} disabled={!snapshot}>Use live values</Button>}>
        Describe any situation and see what the advisor would choose, and why. It is five XGBoost models trained on {model ? model.n_train.toLocaleString() : '22,000'} cases, {model ? model.n_adversarial.toLocaleString() : 'thousands'} of them adversarial. Every answer shows exactly how much each input mattered.
      </PageHead>

      <Section title="Ask the advisor" note="Set any situation on the left. The answer, its confidence and exactly what drove it update as you go.">
        <div className="grid g-side">
          <Panel title="Situation">
            <div className="stack-lg">
              <div className="stack">
                <h4>Quantum channel</h4>
                <Slider label="Error rate (QBER)" value={+(f.qber_normalized * 0.25).toFixed(3)} min={0} max={0.3} step={0.005} format={(v) => pct(v, 1)} onChange={(v) => set('qber_normalized')(Math.min(v / 0.25, 1))} />
                <Slider label="Secure key rate" value={f.key_rate_log} min={0} max={6.3} step={0.1} format={(v) => rate(10 ** v - 1)} onChange={set('key_rate_log')} />
                <Slider label="Fibre loss" value={f.channel_loss_db} min={0} max={50} step={0.5} format={(v) => `${v} dB`} onChange={set('channel_loss_db')} />
              </div>
              <div className="divider" />
              <div className="stack">
                <h4>Device and network</h4>
                <Slider label="CPU" value={Math.round(f.device_cpu_percent)} min={0} max={100} format={(v) => `${v}%`} onChange={set('device_cpu_percent')} />
                <Slider label="Memory" value={Math.round(f.device_memory_percent)} min={0} max={100} format={(v) => `${v}%`} onChange={set('device_memory_percent')} />
                <Slider label="Network latency" value={Math.round(f.network_latency_ms)} min={0} max={500} format={(v) => `${v} ms`} onChange={set('network_latency_ms')} />
              </div>
              <div className="divider" />
              <div className="stack">
                <h4>Data and context</h4>
                <Slider label="File size" value={+Math.log10(Math.max(f.file_size_mb, 0.01)).toFixed(2)} min={-2} max={3} step={0.05}
                  format={(v) => { const mb = 10 ** v; return mb < 1 ? `${Math.round(mb * 1000)} KB` : `${mb.toFixed(mb < 10 ? 1 : 0)} MB` }} onChange={(v) => set('file_size_mb')(10 ** v)} />
                <Seg label="Data sensitivity" value={f.data_sensitivity_level} onChange={set('data_sensitivity_level')} options={['Public', 'Internal', 'Conf.', 'Restricted', 'Critical'].map((l, i) => ({ value: i + 1, label: l }))} />
                <Seg label="Threat level" value={f.threat_level_encoded} onChange={set('threat_level_encoded')} options={THREATS.map((t, i) => ({ value: i, label: t }))} />
                <Seg label="Migration phase" value={f.migration_phase} onChange={set('migration_phase')} options={['Classical', 'Hybrid', 'Post-quantum'].map((l, i) => ({ value: i, label: l }))} />
                <Seg label="User trust" value={f.user_trust_level} onChange={set('user_trust_level')} options={[1, 2, 3, 4, 5].map((v) => ({ value: v, label: String(v) }))} />
                <Toggle label="Compliance rules apply" checked={!!f.compliance_required} onChange={(v) => set('compliance_required')(v ? 1 : 0)} />
              </div>
            </div>
          </Panel>

          <div className="grid">
            <Panel title="Recommendation" note={e ? `Answered in ${ms(e.latency_ms)}${e.signature ? `. Signed with ML-DSA-65, SHA3 ${e.signature.sha3.slice(0, 12)}…` : ''}` : ''}>
              {!e ? <p className="empty">Asking the advisor…</p> : (
                <div className="stack-lg">
                  <div className="row between">
                    <div className="row"><ClassChip name={e.recommendation} /><span className="small muted">{e.config}</span></div>
                    <span className={`chip ${e.escalate ? 'warn' : 'ok'}`}>{e.escalate ? 'Needs a person to review' : `${Math.round(e.ensemble.agreement * 5)} of 5 models agree`}</span>
                  </div>
                  <ol className="reasons">
                    {e.reasons.map((r) => <li key={r.feature}>{r.text[0].toUpperCase() + r.text.slice(1)}.</li>)}
                  </ol>
                  {e.consistency_flags.map((x) => <Note key={x} tone="danger">{x}</Note>)}
                  <div className="divider" />
                  <div className="stack">
                    <h4>Confidence in each option</h4>
                    <Probabilities probs={e.probabilities} />
                  </div>
                </div>
              )}
            </Panel>
            <Panel title="What drove it" note={e ? `From the model's base value to its score for ${CLASS_NAME[e.recommendation].toLowerCase()}, one input at a time, as exact Shapley values.` : ''}>
              {e && <Waterfall base={e.base_value} values={e.shap_values} />}
            </Panel>
          </div>
        </div>
      </Section>

      <Section title="Keep it running" note="How the advisor behaves when it fails or is retrained, and how the hub’s data is backed up.">
        <div className="grid g2">
          <AdvisorOps />
          <Backups />
        </div>
      </Section>

      <Section title="Audit log" note="Every decision is fingerprinted with SHA3-256, linked to the one before it and signed with ML-DSA-65.">
        <Audit />
      </Section>
    </>
  )
}
