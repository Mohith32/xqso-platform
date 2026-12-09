import { useLayoutEffect, useRef, useState } from 'react'

function useWidth() {
  const ref = useRef(null)
  const [w, setW] = useState(0)
  useLayoutEffect(() => {
    if (!ref.current) return
    setW(ref.current.clientWidth)
    const ro = new ResizeObserver(([e]) => setW(e.contentRect.width))
    ro.observe(ref.current)
    return () => ro.disconnect()
  }, [])
  return [ref, w]
}

/**
 * Multi-series line chart in plain SVG.
 * series: [{ key, label, color, values, axis?: 'right', dash?, area?, width? }]
 * yTicks / rightTicks: explicit tick values (keeps axes round and readable)
 * bands:  [{ from, to, color, label }] in x-index units
 * lines:  [{ y, label, color, axis? }] horizontal reference lines
 */
export function LineChart({
  series, xLabels, height = 220, yTicks = [0, 0.25, 0.5, 0.75, 1], rightTicks, yFormat = (v) => v,
  rightFormat = (v) => v, bands = [], lines = [], logY = false, ariaLabel,
}) {
  const [ref, width] = useWidth()
  const [hover, setHover] = useState(null)
  const pad = { l: 48, r: rightTicks ? 56 : 16, t: 12, b: xLabels ? 28 : 12 }
  const n = Math.max(...series.map((s) => s.values.length), 2)
  const iw = Math.max(10, width - pad.l - pad.r)
  const ih = height - pad.t - pad.b
  const x = (i) => pad.l + (i / (n - 1)) * iw
  const scaler = (ticks) => {
    const t = logY && ticks === yTicks ? ticks.map(Math.log10) : ticks
    const lo = t[0], hi = t[t.length - 1]
    return (v) => {
      if (v == null || Number.isNaN(v)) return null
      const val = logY && ticks === yTicks ? Math.log10(Math.max(v, 10 ** lo)) : v
      const f = Math.min(1, Math.max(0, (val - lo) / (hi - lo)))
      return pad.t + ih * (1 - f)
    }
  }
  const yl = scaler(yTicks)
  const yr = rightTicks ? scaler(rightTicks) : yl
  const yOf = (s) => (s.axis === 'right' ? yr : yl)

  const path = (s) => {
    let d = ''
    let pen = false
    s.values.forEach((v, i) => {
      const py = yOf(s)(v)
      if (py == null) { pen = false; return }
      d += `${pen ? 'L' : 'M'}${x(i).toFixed(1)},${py.toFixed(1)}`
      pen = true
    })
    return d
  }

  const onMove = (e) => {
    const r = e.currentTarget.getBoundingClientRect()
    const i = Math.round(((e.clientX - r.left - pad.l) / iw) * (n - 1))
    setHover(i >= 0 && i < n ? i : null)
  }

  return (
    <div className="chart-box" ref={ref}>
      {width > 0 && (
        <svg className="chart" width={width} height={height} role="img" aria-label={ariaLabel}
          onMouseMove={onMove} onMouseLeave={() => setHover(null)}>
          {bands.map((b, i) => (
            <g key={i}>
              <rect x={x(b.from)} y={pad.t} width={Math.max(0, x(b.to) - x(b.from))} height={ih} fill={b.color} />
              {b.label && <text x={x(b.from) + 8} y={pad.t + 16}>{b.label}</text>}
            </g>
          ))}
          {yTicks.map((t) => (
            <g key={t}>
              <line className="grid-line" x1={pad.l} x2={pad.l + iw} y1={yl(t)} y2={yl(t)} />
              <text x={pad.l - 10} y={yl(t) + 4} textAnchor="end">{yFormat(t)}</text>
            </g>
          ))}
          {rightTicks?.map((t) => <text key={t} x={pad.l + iw + 10} y={yr(t) + 4}>{rightFormat(t)}</text>)}
          {lines.map((l, i) => {
            const y = (l.axis === 'right' ? yr : yl)(l.y)
            return (
              <g key={i}>
                <line x1={pad.l} x2={pad.l + iw} y1={y} y2={y} stroke={l.color} strokeDasharray="4 4" strokeWidth="1.25" />
                <text x={pad.l + iw - 6} y={y - 6} textAnchor="end" style={{ fill: l.color, fontWeight: 500 }}>{l.label}</text>
              </g>
            )
          })}
          {series.map((s) => s.area && s.values.length > 1 && (
            <path key={`${s.key}-a`} d={`${path(s)}L${x(s.values.length - 1)},${pad.t + ih}L${x(0)},${pad.t + ih}Z`} fill={s.color} opacity="0.07" />
          ))}
          {series.map((s) => (
            <path key={s.key} d={path(s)} fill="none" stroke={s.color} strokeWidth={s.width || 1.75} strokeDasharray={s.dash} strokeLinejoin="round" strokeLinecap="round" />
          ))}
          {xLabels?.map((l, i) => l ? <text key={i} x={x(i)} y={height - 8} textAnchor="middle">{l}</text> : null)}
          {hover != null && (
            <g>
              <line x1={x(hover)} x2={x(hover)} y1={pad.t} y2={pad.t + ih} stroke="var(--border-strong)" strokeWidth="1" />
              {series.map((s) => {
                const y = yOf(s)(s.values[hover])
                return y != null && <circle key={s.key} cx={x(hover)} cy={y} r="4" fill="var(--surface)" stroke={s.color} strokeWidth="2" />
              })}
            </g>
          )}
        </svg>
      )}
      {hover != null && (
        <div className="tip" style={{ left: x(hover), top: pad.t }}>
          {xLabels?.[hover] && <b>{xLabels[hover]}</b>}
          {series.map((s) => s.values[hover] != null && (
            <span key={s.key}><i style={{ background: s.color }} />{s.label}: {(s.axis === 'right' ? rightFormat : yFormat)(s.values[hover])}</span>
          ))}
        </div>
      )}
    </div>
  )
}

export function Legend({ items }) {
  return (
    <div className="legend">
      {items.map((i) => (
        <span key={i.label}><i className={i.dash ? 'dash' : ''} style={{ borderColor: i.color }} />{i.label}</span>
      ))}
    </div>
  )
}
