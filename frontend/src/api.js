import { createContext, useContext, useEffect, useRef, useState } from 'react'

async function json(r) {
  if (!r.ok) {
    let detail
    try { detail = (await r.json()).detail } catch { /* not json */ }
    throw new Error(detail || `${r.status} ${r.statusText}`)
  }
  return r.json()
}

export const api = {
  get: (p) => fetch(p).then(json),
  post: (p, body = {}) =>
    fetch(p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }).then(json),
  raw: (p, init) => fetch(p, init),
}

// Device agents hold the keys and run as separate processes on loopback ports. The dashboard
// talks to them directly, so plaintext never passes through the hub.
export const agentUrl = (a) => a.url || `http://127.0.0.1:${a.port}`

export function useAgents(every = 3000) {
  const [agents, setAgents] = useState([])
  useEffect(() => {
    let alive = true
    const load = () => api.get('/api/zk/agents').then((a) => alive && setAgents(a)).catch(() => {})
    load()
    const t = setInterval(load, every)
    return () => { alive = false; clearInterval(t) }
  }, [every])
  const current = (party) => agents.find((a) => a.party === party && a.current && !a.revoked)
  return { agents, current }
}

// Owner sign-in: each device has its own passcode. The session token lives in this tab only.
const tokenKey = (d) => `xqso-device-${d.device_id}`
const authChanged = () => window.dispatchEvent(new Event('xqso-device-auth'))
export function deviceToken(d) {
  try { return d ? sessionStorage.getItem(tokenKey(d)) : null } catch { return null }
}
export function rememberDevice(d, token) {
  try { sessionStorage.setItem(tokenKey(d), token) } catch { /* private mode: sign in again next time */ }
  authChanged()
}
export function forgetDevice(d) {
  try { sessionStorage.removeItem(tokenKey(d)) } catch { /* nothing stored */ }
  authChanged()
}
export async function deviceFetch(d, path, init = {}) {
  const t = deviceToken(d)
  const r = await fetch(`${agentUrl(d)}${path}`, { ...init, headers: { ...(init.headers || {}), ...(t ? { Authorization: `Bearer ${t}` } : {}) } })
  if (r.status === 401) forgetDevice(d)                  // expired or device restarted: ask again
  return r
}
export function useSignedIn(d) {
  const [, bump] = useState(0)
  useEffect(() => {
    const on = () => bump((n) => n + 1)
    window.addEventListener('xqso-device-auth', on)
    return () => window.removeEventListener('xqso-device-auth', on)
  }, [])
  return Boolean(deviceToken(d))
}

export const LiveContext = createContext(null)
export const useLive = () => useContext(LiveContext)

const MAX_HISTORY = 240

/** Initial REST snapshot, then a WebSocket that streams ticks and events. */
export function useLiveFeed() {
  const [state, setState] = useState({ snapshot: null, history: [], events: [], transitions: [], params: null, scenarios: {}, model: null })
  const [connected, setConnected] = useState(false)
  const retry = useRef(0)

  useEffect(() => {
    let ws, timer, closed = false
    api.get('/api/state').then((s) => setState((prev) => ({ ...prev, ...s }))).catch(() => {})

    const connect = () => {
      const proto = location.protocol === 'https:' ? 'wss' : 'ws'
      ws = new WebSocket(`${proto}://${location.host}/ws`)
      ws.onopen = () => { setConnected(true); retry.current = 0 }
      ws.onclose = () => {
        setConnected(false)
        if (!closed) timer = setTimeout(connect, Math.min(8000, 500 * 2 ** retry.current++))
      }
      ws.onmessage = (m) => {
        const msg = JSON.parse(m.data)
        if (msg.type === 'tick') {
          const s = msg.snapshot
          setState((prev) => {
            const last = prev.history[prev.history.length - 1]
            const point = { ts: s.ts, oqsi: s.oqsi.score, kbr: s.kbr.kbr, qber: s.qkd.qber, key_rate: s.qkd.key_rate_bps, state: s.kbr.state, cpu: s.device.cpu, rec: s.advisor.recommendation, aborted: s.qkd.aborted }
            const history = last && last.ts === s.ts ? prev.history : [...prev.history, point].slice(-MAX_HISTORY)
            let transitions = prev.transitions
            if (last && last.state !== s.kbr.state) transitions = [{ ts: s.ts, frm: last.state, to: s.kbr.state, kbr: s.kbr.kbr }, ...transitions].slice(0, 50)
            return { ...prev, snapshot: s, history, params: s.params, transitions }
          })
        } else if (msg.type === 'kbr') {           // SC-02: the blend changed between cycles
          setState((prev) => ({ ...prev, adaptation: msg.adaptation, snapshot: prev.snapshot && { ...prev.snapshot, kbr: msg.kbr } }))
        } else if (msg.type === 'event') {
          setState((prev) => ({ ...prev, events: [msg.event, ...prev.events].slice(0, 120) }))
        }
      }
    }
    connect()
    return () => { closed = true; clearTimeout(timer); ws && ws.close() }
  }, [])

  const setParams = async (patch) => {
    const params = await api.post('/api/params', patch)
    setState((prev) => ({ ...prev, params }))
  }
  const setScenario = async (name) => {
    const params = await api.post(`/api/scenario/${name}`)
    setState((prev) => ({ ...prev, params }))
  }
  return { ...state, connected, setParams, setScenario }
}

// ------------------------------------------------------------------ format
export const pct = (v, d = 0) => (v == null ? '–' : `${(v * 100).toFixed(d)}%`)
export const num = (v, d = 0) => (v == null ? '–' : Number(v).toLocaleString(undefined, { maximumFractionDigits: d, minimumFractionDigits: d }))
export function rate(bps) {
  if (bps == null) return '–'
  if (bps >= 1e6) return `${(bps / 1e6).toFixed(2)} Mbps`
  if (bps >= 1e3) return `${(bps / 1e3).toFixed(bps >= 1e5 ? 0 : 1)} kbps`
  return `${bps.toFixed(0)} bps`
}
export const ms = (v) => (v == null ? '–' : v < 1 ? `${v.toFixed(2)} ms` : v < 100 ? `${v.toFixed(1)} ms` : `${v.toFixed(0)} ms`)
export const bytes = (n) => (n >= 1e6 ? `${(n / 1e6).toFixed(1)} MB` : n >= 1e3 ? `${(n / 1e3).toFixed(1)} KB` : `${n} B`)
export const clock = (ts) => new Date(ts * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
const ACRONYMS = /\b(qkd|pqc|kbr|oqsi|mac|qber)\b/g
export const human = (s) => (s || '').replaceAll('_', ' ').toLowerCase().replace(/^\w/, (c) => c.toUpperCase()).replace(ACRONYMS, (m) => m.toUpperCase())

export const FEATURE_LABELS = {
  qber_normalized: 'QBER',
  key_rate_log: 'Key rate',
  channel_loss_db: 'Channel loss',
  device_cpu_percent: 'Device CPU',
  device_memory_percent: 'Device memory',
  file_size_mb: 'Payload size',
  data_sensitivity_level: 'Data sensitivity',
  threat_level_encoded: 'Threat level',
  network_latency_ms: 'Network latency',
  migration_phase: 'Migration phase',
  user_trust_level: 'User trust',
  compliance_required: 'Compliance',
}

export const CLASS_COLOR = {
  CLASSICAL: 'var(--classical)',
  POST_QUANTUM: 'var(--lattice)',
  QUANTUM_HYBRID: '#7d9cf0',
  MAXIMUM_QUANTUM: 'var(--quantum)',
}
export const CLASS_NAME = {
  CLASSICAL: 'Classical',
  POST_QUANTUM: 'Post-quantum',
  QUANTUM_HYBRID: 'Quantum hybrid',
  MAXIMUM_QUANTUM: 'Maximum quantum',
}
export const STATE_NAME = {
  NORMAL: 'Normal',
  DEGRADED_QKD: 'Degraded channel',
  CRITICAL_QKD: 'Critical channel',
  DEVICE_STRESSED: 'Device stressed',
  THREAT_ELEVATED: 'Threat elevated',
}
export const THREATS = ['Low', 'Guarded', 'Elevated', 'Critical']
