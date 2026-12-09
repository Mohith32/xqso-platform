import { useEffect, useRef, useState } from 'react'
import { agentUrl, api, clock, deviceFetch, ms, pct, useAgents, useSignedIn } from '../api'
import { Button, DeviceLock, LockButton, Note, PageHead, Panel, Toggle, useToast } from '../ui'

const PEOPLE = {
  alice: { name: 'Alice', device: 'Alice’s phone', color: 'var(--quantum)', role: 'Hospital records office' },
  bob: { name: 'Bob', device: 'Bob’s phone', color: 'var(--lattice)', role: 'Specialist clinic' },
}

const hex = (b64) => [...atob(b64)].slice(0, 160).map((c) => c.charCodeAt(0).toString(16).padStart(2, '0')).join('')

// Each pane is that person's own device: it shows what the device holds, once its owner unlocks it.
function Party({ who, device, messages, onSend, busy }) {
  const [text, setText] = useState('')
  const end = useRef(null)
  const signedIn = useSignedIn(device)
  useEffect(() => { end.current?.scrollIntoView({ block: 'nearest' }) }, [messages.length])
  const p = PEOPLE[who]
  const send = () => { if (text.trim()) { onSend(who, text); setText('') } }
  return (
    <section className="panel party" aria-label={p.device}>
      <div className="party-head">
        <span className="avatar" style={{ background: p.color }} aria-hidden>{p.name[0]}</span>
        <div>
          <b>{p.name}</b>
          <span className="caption">{p.role}</span>
          <span className="caption mono">{device ? device.device_id : 'Device offline'}</span>
        </div>
        {signedIn && <LockButton device={device} name={p.device} />}
      </div>
      {!signedIn ? (
        <div className="bubbles locked"><DeviceLock device={device} name={p.device} purpose="read and send messages" /></div>
      ) : (
        <div className="bubbles" aria-live="polite">
          {messages.length === 0 && <p className="empty">No messages yet. Say hello.</p>}
          {messages.map((m) => {
            if (m.direction === 'out') return m.origin === 'impostor' ? null : <div key={m.id} className="bubble me">{m.text}<small>Sent {clock(m.ts)}{m.corrupted ? ', corrupted in transit' : ''}</small></div>
            if (!m.ok) return <div key={m.id} className="bubble bad"><b>Message rejected</b><small>{m.error}</small></div>
            return <div key={m.id} className="bubble them">{m.text}<small>Verified {clock(m.ts)}</small></div>
          })}
          <div ref={end} />
        </div>
      )}
      <form className="compose" onSubmit={(e) => { e.preventDefault(); send() }}>
        <input type="text" value={text} onChange={(e) => setText(e.target.value)} placeholder={signedIn ? `Write as ${p.name}` : `Unlock ${p.device} to write`} aria-label={`Message from ${p.name}`} disabled={!signedIn} />
        <Button type="submit" className="primary" busy={busy === who} disabled={!signedIn}>Send</Button>
      </form>
    </section>
  )
}

export default function Messages() {
  const { current } = useAgents()
  const alice = current('alice'), bob = current('bob')
  const aliceIn = useSignedIn(alice), bobIn = useSignedIn(bob)
  const [inbox, setInbox] = useState({ alice: [], bob: [] })
  const [status, setStatus] = useState(null)
  const [wire, setWire] = useState(null)
  const [tamper, setTamper] = useState(false)
  const [busy, setBusy] = useState(null)
  const [toast, say] = useToast()
  const devices = { alice, bob }

  useEffect(() => {
    let alive = true
    const load = () => {
      // Session details are metadata, readable without signing in. Messages need the owner.
      if (alice) fetch(`${agentUrl(alice)}/status`).then((r) => r.json()).then((j) => alive && setStatus(j)).catch(() => {})
      for (const [who, d, signedIn] of [['alice', alice, aliceIn], ['bob', bob, bobIn]]) {
        if (!d || !signedIn) continue
        deviceFetch(d, '/inbox?limit=60').then((r) => (r.ok ? r.json() : null)).then((j) => {
          if (alive && j) setInbox((x) => ({ ...x, [who]: j.messages.filter((m) => m.origin !== 'chatter') }))
        }).catch(() => {})
      }
    }
    load()
    const t = setInterval(load, 1500)
    return () => { alive = false; clearInterval(t) }
  }, [alice?.port, bob?.port, aliceIn, bobIn])

  const send = async (who, text) => {
    setBusy(who)
    try {
      const t0 = performance.now()
      const r = await deviceFetch(devices[who], '/send', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ to: who === 'alice' ? 'bob' : 'alice', text, corrupt: tamper }),
      })
      const j = await r.json()
      if (!r.ok) throw new Error(j.detail)
      const w = await api.get(`/api/zk/tap/${j.id}`)
      setWire({ ...w, ms: performance.now() - t0, tampered: tamper, to: who === 'alice' ? 'bob' : 'alice' })
      if (who === 'alice') setStatus(j.status)
    } catch (e) { say(e.message, true) }
    setBusy(null)
  }
  const rotate = async () => {
    try {
      const r = await deviceFetch(alice, '/rekey', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ peer: 'bob' }) })
      const j = await r.json()
      if (!r.ok) throw new Error(j.detail)
      setStatus(j); say('New session keys are in place')
    } catch (e) { say(e.message, true) }
  }

  const session = status?.sessions.find((s) => s.id === status.current?.bob)
  const rot = status?.last_rotation
  // Did the receiving device accept or reject the wire shown in the middle?
  const verdict = wire && inbox[wire.to].find((m) => m.id === wire.id && m.direction === 'in')

  return (
    <>
      <PageHead title="Secure messages" action={<Button onClick={rotate} disabled={!aliceIn} title={aliceIn ? undefined : 'Unlock Alice’s phone first'}>Rotate session keys</Button>}>
        Alice’s and Bob’s devices agree on a key using BB84 and ML-KEM, then every message gets its own AES-256 key and an ML-DSA signature. The keys live only on the two devices, and each one opens only with its owner’s passcode; the hub relays ciphertext it cannot read.
      </PageHead>
      <div className="chat">
        <Party who="alice" device={alice} messages={inbox.alice} onSend={send} busy={busy} />
        <div className="grid wire-col">
          <Panel title="Session" note="Read from Alice’s device.">
            {!session ? <p className="empty">Send a message to start a session.</p> : (
              <dl className="kv">
                <dt>Session ID</dt><dd className="mono">{session.id}</dd>
                <dt>Key type</dt><dd>{session.n_qkd ? 'Full hybrid: 256-bit QKD + 256-bit ML-KEM' : 'ML-KEM only (256-bit)'}</dd>
                <dt>Error rate at setup</dt><dd>{pct(session.qber, 1)}</dd>
                <dt>Messages sent</dt><dd>{session.sent}</dd>
                {session.overdue
                  ? <><dt>Key rotation</dt><dd className="danger">Overdue by {session.sent - status.rotate_limit}</dd></>
                  : <><dt>New keys after</dt><dd>{status.rotate_limit - session.sent} more</dd></>}
                {rot && <><dt>Last rotation</dt><dd className={rot.ok ? 'ok' : 'danger'}>{rot.ok ? 'Confirmed' : rot.detail}</dd></>}
              </dl>
            )}
          </Panel>
          <Panel title="On the network" note="What the hub, or anyone watching the connection, sees.">
            <div className="stack">
              <Toggle label="Corrupt one bit in transit" checked={tamper} onChange={setTamper} danger />
              {wire ? (
                <>
                  <div className="hex" aria-label="Ciphertext in hexadecimal">{hex(wire.ct)}</div>
                  <dl className="kv">
                    <dt>Ciphertext</dt><dd>{atob(wire.ct).length} bytes</dd>
                    <dt>Signature</dt><dd>{atob(wire.sig).length.toLocaleString()} bytes</dd>
                    <dt>Round trip</dt><dd>{ms(wire.ms)}</dd>
                  </dl>
                  <div className="route">
                    <span className="caption">Route</span>
                    <span className="mono small">{wire.from_device}</span>
                    <span className="mono small">→ {wire.to_device}</span>
                  </div>
                  {wire.tampered && verdict && (verdict.ok
                    ? <Note>The corrupted message went through unnoticed.</Note>
                    : <Note tone="danger">Tampering caught on the receiving device: {verdict.error}.</Note>)}
                </>
              ) : <p className="empty">The encrypted bytes of the latest message appear here.</p>}
            </div>
          </Panel>
        </div>
        <Party who="bob" device={bob} messages={inbox.bob} onSend={send} busy={busy} />
      </div>
      {toast}
    </>
  )
}
