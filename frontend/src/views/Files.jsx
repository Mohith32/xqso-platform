import { useEffect, useRef, useState } from 'react'
import { CLASS_NAME, api, bytes, clock, deviceFetch, ms, pct, useAgents, useSignedIn } from '../api'
import { Button, ClassChip, DeviceLock, LockButton, Note, PageHead, Panel, Section, ShapBars, useToast } from '../ui'

const CONFIGS = ['CLASSICAL', 'POST_QUANTUM', 'QUANTUM_HYBRID', 'MAXIMUM_QUANTUM']
const SENS = ['', 'Public', 'Internal', 'Confidential', 'Restricted', 'Critical']

function Pipeline({ steps }) {
  const max = Math.max(...steps.map((s) => s.ms), 1)
  return (
    <ol className="steps">
      {steps.map((s) => (
        <li key={s.label} className={s.detail?.startsWith('skipped') ? 'skip' : ''}>
          <span>{s.label}<span className="detail">{s.detail}</span></span>
          <span className="bar-cell" aria-hidden><span className="bar" style={{ width: `${(s.ms / max) * 100}%` }} /></span>
          <span className="ms">{ms(s.ms)}</span>
        </li>
      ))}
    </ol>
  )
}

export default function Files() {
  const [files, setFiles] = useState([])
  const [result, setResult] = useState(null)
  const [busy, setBusy] = useState(false)
  const [over, setOver] = useState(false)
  const [config, setConfig] = useState('')
  const [envelope, setEnvelope] = useState(null)
  const [checks, setChecks] = useState({})
  const input = useRef(null)
  const { current } = useAgents()
  const alice = current('alice'), vault = current('bob-vault')
  const aliceIn = useSignedIn(alice), vaultIn = useSignedIn(vault)
  const [toast, say] = useToast()

  const [proof, setProof] = useState(null)
  const load = () => {
    api.get('/api/files').then(setFiles).catch(() => {})
    api.get('/api/zk/proof').then(setProof).catch(() => {})
  }
  useEffect(() => { load() }, [])

  const upload = async (file) => {
    if (!file) return
    setBusy(true); setResult(null)
    try {
      const q = new URLSearchParams({ name: file.name })
      if (config) q.set('config', config)
      if (!alice) throw new Error('Alice’s device is offline')
      const r = await deviceFetch(alice, `/files/encrypt?${q}`, { method: 'POST', body: await file.arrayBuffer() })
      const j = await r.json()
      if (!r.ok) throw new Error(j.detail)
      setResult(j); load()
      say(`Encrypted ${file.name}`)
    } catch (e) { say(e.message, true) }
    setBusy(false)
  }

  const sample = () => {
    const text = 'Patient record 4471\nDiagnosis: confidential\nPrescribed: amoxicillin 500 mg\n'.repeat(200)
    upload(new File([text], 'patient_record_4471.txt', { type: 'text/plain' }))
  }

  const decrypt = async (f) => {
    try {
      if (!vault) throw new Error('Bob’s vault is offline')
      const r = await deviceFetch(vault, `/files/${f.id}/decrypt`, { method: 'POST' })
      if (!r.ok) throw new Error((await r.json()).detail)
      setChecks((c) => ({ ...c, [f.id]: JSON.parse(r.headers.get('X-Checks') || '[]') }))
      const a = document.createElement('a')
      a.href = URL.createObjectURL(await r.blob()); a.download = f.name; a.click()
      setTimeout(() => URL.revokeObjectURL(a.href), 2000)
      say(`Bob’s vault decrypted ${f.name}. Signature and integrity checks passed.`)
    } catch (e) { say(e.message, true) }
  }

  return (
    <>
      <PageHead title="Encrypt files">
        Drop in any file. The advisor picks a configuration from the live channel and the file’s contents, Alice’s device mixes fresh quantum and post-quantum keys into an AES-256 key and signs the result. The hub stores only ciphertext; only Bob’s vault holds the keys to open it.
      </PageHead>

      <Section title="Encrypt a file" note="Everything here runs on Alice’s phone. The hub only ever receives the encrypted result.">
        <div className="grid g-side">
          <div className="grid">
          <Panel title="Upload" note={aliceIn ? 'Encrypted on Alice’s phone.' : undefined}
            action={aliceIn && <LockButton device={alice} name="Alice’s phone" />}>
            {!aliceIn ? <DeviceLock device={alice} name="Alice’s phone" purpose="encrypt files" /> : (
            <div className="stack">
              <div
                className={`drop ${over ? 'over' : ''}`} role="button" tabIndex={0} aria-label="Choose a file to encrypt"
                onClick={() => input.current.click()} onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && input.current.click()}
                onDragOver={(e) => { e.preventDefault(); setOver(true) }} onDragLeave={() => setOver(false)}
                onDrop={(e) => { e.preventDefault(); setOver(false); upload(e.dataTransfer.files[0]) }}>
                <span className="icon" aria-hidden>
                  <svg width="20" height="20" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"><path d="M10 13V3M6 7l4-4 4 4M3 13v2.5A1.5 1.5 0 0 0 4.5 17h11a1.5 1.5 0 0 0 1.5-1.5V13" /></svg>
                </span>
                <strong>{busy ? 'Encrypting…' : 'Click to upload or drag a file here'}</strong>
                <span className="muted">Any file type, up to 256 MB. Large files stream in 4 MB chunks.</span>
                <input ref={input} type="file" hidden onChange={(e) => upload(e.target.files[0])} />
              </div>
              <label className="field">
                <div className="top"><span>Configuration</span></div>
                <select value={config} onChange={(e) => setConfig(e.target.value)}>
                  <option value="">Let the advisor decide (recommended)</option>
                  {CONFIGS.map((c) => <option key={c} value={c}>Always use {CLASS_NAME[c].toLowerCase()}</option>)}
                </select>
              </label>
              <Button busy={busy} onClick={sample}>Try with a sample patient record</Button>
            </div>
            )}
          </Panel>

          {result && (
            <Panel title="Decision" note={result.overridden ? 'You chose a different configuration. Both choices are kept in the audit log.' : 'The advisor’s recommendation was used.'}>
              <div className="stack">
                <div className="row"><ClassChip name={result.config} /><span className="small faint">{SENS[result.sensitivity]} data</span></div>
                <p className="narrative">{result.explanation.narrative}</p>
                <ShapBars values={result.explanation.shap_values} limit={5} />
                {result.failover && <Note tone="danger">{result.failover}</Note>}
                {result.explanation.source === 'policy' && <Note tone="danger">The AI advisor was offline, so the written policy chose this configuration.</Note>}
                <div className="divider" />
                <dl className="kv">
                  <dt>Key type</dt><dd>{result.n_qkd ? 'Full hybrid: 256-bit QKD + 256-bit ML-KEM' : 'ML-KEM only (256-bit)'}</dd>
                  <dt>Encrypted envelope</dt><dd>{bytes(result.envelope_bytes)}</dd>
                  <dt>Total time</dt><dd>{ms(result.total_ms)}</dd>
                  <dt>Audit record</dt><dd className="mono small">{result.audit.audit_hash.slice(9, 25)}…</dd>
                </dl>
              </div>
            </Panel>
          )}
          </div>
          <div className="grid">
          <Panel title="Pipeline" note={result ? `${result.name}, ${bytes(result.size)}. Run on Alice’s device.` : 'Each step and how long it took will appear here after an upload.'}>
            {result ? <Pipeline steps={result.steps} /> : <p className="empty">Nothing encrypted yet in this session.</p>}
          </Panel>

          </div>
        </div>
      </Section>

      <Section title="Stored files" note="The hub keeps these as ciphertext. Decrypting runs on Bob’s vault, which checks the sender’s signature first.">
        <div className="grid g-main">
          <div className="grid">
            <div className="panel flush">
              <div className="panel-pad table-tools">
                {vaultIn
                  ? <><span className="small muted">Bob’s vault is unlocked. Decrypted files download to this computer.</span><LockButton device={vault} name="Bob’s vault" /></>
                  : <div className="vault-lock"><DeviceLock device={vault} name="Bob’s vault" purpose="decrypt files" /></div>}
              </div>
            {!files.length ? <p className="empty" style={{ paddingBottom: 32 }}>Files you encrypt will be listed here.</p> : (
              <div className="scroll-x" tabIndex={0} role="region" aria-label="Stored files table, scrollable">
                <table className="t" aria-label="Stored encrypted files">
                  <thead><tr><th>File</th><th>Configuration</th><th>Key type</th><th><span className="sr-only">Actions</span></th></tr></thead>
                  <tbody>
                    {files.map((f) => (
                      <tr key={f.id}>
                        <td>
                          <div style={{ fontWeight: 500 }}>{f.name}</div>
                          <div className="caption">{bytes(f.size)}, added {clock(f.ts)}{f.meta.overridden ? ', advisor overridden' : ''}</div>
                          {checks[f.id] && <div className="caption ok">Verified: {checks[f.id].map((c) => c.label).join(', ')}</div>}
                        </td>
                        <td><ClassChip name={f.meta.config} /></td>
                        <td>{f.meta.n_qkd ? 'Full hybrid' : 'ML-KEM only'}</td>
                        <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                          <div className="row" style={{ justifyContent: 'flex-end', gap: 8, flexWrap: 'nowrap' }}>
                            <Button className="small ghost" aria-label={`Details of ${f.name}`} onClick={() => api.get(`/api/files/${f.id}/envelope`).then(setEnvelope)}>Details</Button>
                            <Button className="small" aria-label={`Decrypt ${f.name}`} onClick={() => decrypt(f)} disabled={!vaultIn} title={vaultIn ? undefined : 'Unlock Bob’s vault first'}>Decrypt</Button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            </div>
          {envelope && (
            <Panel title="Envelope" note="Exactly what is stored on disk. Neither key is in it: the quantum key went straight to Bob’s vault and only the vault can decapsulate ML-KEM."
              action={<Button className="small ghost" onClick={() => setEnvelope(null)}>Close</Button>}>
              <pre className="code">{JSON.stringify(envelope, null, 2)}</pre>
            </Panel>
          )}
          </div>
          <div className="grid">
          {proof && (
            <Panel title="What the hub holds" note="Checked live from the hub’s own state.">
              <dl className="kv">
                <dt>User private keys</dt><dd className={proof.user_private_keys_held ? 'danger' : 'ok'}>{proof.user_private_keys_held || 'None'}</dd>
                <dt>File decryption keys</dt><dd className={proof.file_decryption_keys_held.length ? 'danger' : 'ok'}>{proof.file_decryption_keys_held.length || 'None'}</dd>
                <dt>Quantum keys</dt><dd className={proof.qkd_keys_in_hub_keystore ? 'danger' : 'ok'}>{proof.qkd_keys_in_hub_keystore || 'None'}</dd>
                <dt>Public keys in directory</dt><dd>{proof.public_keys_in_directory}</dd>
                <dt>Encrypted files stored</dt><dd>{proof.files_stored}</dd>
              </dl>
            </Panel>
          )}

          </div>
        </div>
      </Section>
      {toast}
    </>
  )
}
