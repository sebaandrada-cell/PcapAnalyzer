import { useEffect, useMemo, useState } from 'react'
import {
  CartesianGrid, Line, LineChart, ReferenceArea, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts'
import { fetchTraffic, type PacketRow, type Severity, type TimeSeriesPoint } from '../api'
import type { ChartMark } from '../chartMarks'
import { formatNumber } from '../format'
import { useSettings } from '../settings'
import { formatBps } from '../streamGraph'
import {
  MIN_SPAN_S, busiest, clampRange, framesFilter, momentLabel, pointsFromRows, pointsFromSeries, pointsFromWindow,
  spanLabel, trafficSource, widthOf, zoomed, type TimeRange, type TrafficPoint,
} from '../trafficView'

// Theme-aware colours: CSS variables resolve in inline SVG, so the chart
// follows light/dark automatically.
const PACKETS_COLOR = 'var(--series-1)'
const RETRANS_COLOR = 'var(--series-6)'

const MARK_COLOR: Record<Severity, string> = {
  critical: 'var(--status-critical)',
  warning: 'var(--warning-fg)',
  info: 'var(--accent)',
}
const MAX_MARKS = 40
const METRICS = ['packets', 'speed', 'retransmissions'] as const
type Metric = (typeof METRICS)[number]

interface Props {
  series: TimeSeriesPoint[]
  duration: number
  marks?: ChartMark[]
  /** Packet list and whether it holds the whole capture. */
  rows?: PacketRow[]
  rowsComplete?: boolean
  sessionId?: string | null
  onShowPackets?: (filter: string) => void
}

const axisTick = { fill: 'var(--ink-muted)', fontSize: 12 }
const NO_ROWS: PacketRow[] = []

export default function TrafficChart({
  series, duration, marks = [], rows = NO_ROWS, rowsComplete = false, sessionId = null, onShowPackets,
}: Props) {
  const { t, lang } = useSettings()
  const full = useMemo<TimeRange>(() => [0, Math.max(duration, MIN_SPAN_S)], [duration])
  const [range, setRange] = useState<TimeRange>(full)
  const [metric, setMetric] = useState<Metric>('packets')
  const [drag, setDrag] = useState<{ from: number; to: number } | null>(null)
  const [remote, setRemote] = useState<{ range: TimeRange; points: TrafficPoint[]; truncated: boolean } | null>(null)
  const [failed, setFailed] = useState<{ range: TimeRange; message: string } | null>(null)
  const [seenFull, setSeenFull] = useState(full)

  // Another capture: start from the whole of it.
  if (seenFull !== full) {
    setSeenFull(full)
    setRange(full)
    setDrag(null)
  }

  const isFull = range[0] === full[0] && range[1] === full[1]
  // The whole capture never needs the server: the analysis already has it by seconds.
  const source = trafficSource(range, rowsComplete, sessionId !== null && !isFull)
  useEffect(() => {
    if (source !== 'server' || !sessionId) return
    const controller = new AbortController()
    // Several quick zooms ask the server once, for the last one.
    const timer = window.setTimeout(() => {
      fetchTraffic(sessionId, range[0], range[1], controller.signal)
        .then((found) => setRemote({ range, points: pointsFromWindow(found), truncated: found.truncated }))
        .catch((err: Error) => {
          if (err.name !== 'AbortError') setFailed({ range, message: err.message })
        })
    }, 250)
    return () => {
      window.clearTimeout(timer)
      controller.abort()
    }
  }, [source, sessionId, range])

  const ready = source === 'server' && remote?.range === range ? remote : null
  const loading = source === 'server' && !ready && failed?.range !== range
  const points = useMemo(() => {
    if (source === 'rows') return pointsFromRows(rows, range)
    // While the server answers, the per-second data keeps the shape on screen.
    return ready ? ready.points : pointsFromSeries(series, range)
  }, [source, rows, range, ready, series])
  const width = widthOf(points, range)
  const span = range[1] - range[0]
  const data = useMemo(() => points.map((p) => ({ ...p, speed: (p.bytes * 8) / width })), [points, width])
  const shownMarks = marks.filter((mark) => mark.t >= range[0] && mark.t <= range[1])
  const every = spanLabel(width)
  const moment = (value: number, stretch: number) => {
    const text = momentLabel(value, stretch)
    return lang === 'es' ? text.replace('.', ',') : text
  }
  const metricName = t(`chart.metric.${metric}`)

  const release = () => {
    if (!drag) return
    const [from, to] = drag.from <= drag.to ? [drag.from, drag.to] : [drag.to, drag.from]
    setDrag(null)
    if (to > from) {
      setRange(clampRange(from, to + width, full[1]))
      return
    }
    const point = points.find((p) => p.t === from)
    if (point && point.first > 0) onShowPackets?.(framesFilter(point))
  }
  const move = (share: number) => setRange(clampRange(range[0] + span * share, range[1] + span * share, full[1]))
  const at = (label: string | number | undefined) => (label === undefined ? null : Number(label))

  return (
    <div className="card" data-export="traffic" style={{ marginBottom: 20 }}>
      <h2 className="card-title">{t('chart.title')}</h2>
      <p className="chart-sub">{t('chart.sub')}</p>
      <div className="chart-tools">
        <div className="segmented" role="group" aria-label={t('chart.metricLabel')}>
          {METRICS.map((option) => (
            <button key={option} type="button" className={metric === option ? 'active' : undefined}
              aria-pressed={metric === option} onClick={() => setMetric(option)}>
              {t(`chart.metric.${option}`)}
            </button>
          ))}
        </div>
        <div className="chart-zoom" role="group" aria-label={t('chart.zoomLabel')}>
          <button type="button" className="chip small" disabled={loading || span <= MIN_SPAN_S * 1.001}
            onClick={() => setRange(zoomed(range, 0.25, busiest(points, range), full[1]))}>
            {t('chart.zoomIn')}
          </button>
          {!isFull && (<>
            <button type="button" className="chip small"
              onClick={() => setRange(span * 4 >= full[1] ? full : zoomed(range, 4, (range[0] + range[1]) / 2, full[1]))}>
              {t('chart.zoomOut')}
            </button>
            <button type="button" className="chip small" aria-label={t('chart.earlier')} disabled={range[0] <= 0}
              onClick={() => move(-0.5)}>◀</button>
            <button type="button" className="chip small" aria-label={t('chart.later')} disabled={range[1] >= full[1]}
              onClick={() => move(0.5)}>▶</button>
            <button type="button" className="chip small" onClick={() => setRange(full)}>{t('chart.zoomReset')}</button>
          </>)}
        </div>
      </div>
      <div className="legend" aria-live="polite">
        <span>
          <span className="chip" style={{ background: metric === 'retransmissions' ? RETRANS_COLOR : PACKETS_COLOR }} />
          {metric === 'speed' ? t('chart.speedEvery', { every }) : t('chart.countEvery', { metric: metricName, every })}
        </span>
        {metric === 'packets' && (
          <span>
            <span className="chip" style={{ background: RETRANS_COLOR }} />
            {t('chart.metric.retransmissions')}
          </span>
        )}
        {shownMarks.length > 0 && (
          <span>
            <span className="chip chart-mark-key" />
            {t('chart.marks', { count: shownMarks.length })}
          </span>
        )}
        {!isFull && <span>{t('chart.showing', { from: moment(range[0], span), to: moment(range[1], span) })}</span>}
        {loading && <span>{t('chart.loading')}</span>}
      </div>
      <div className="traffic-plot">
        <ResponsiveContainer width="100%" height={240}>
          <LineChart data={data} margin={{ top: 4, right: 12, bottom: 0, left: 0 }}
            onMouseDown={(state) => {
              const x = at(state?.activeLabel)
              if (x !== null) setDrag({ from: x, to: x })
            }}
            onMouseMove={(state) => {
              const x = at(state?.activeLabel)
              if (drag && x !== null && x !== drag.to) setDrag({ from: drag.from, to: x })
            }}
            onMouseUp={release}
            onMouseLeave={() => setDrag(null)}>
            <CartesianGrid stroke="var(--grid)" vertical={false} />
            <XAxis dataKey="t" type="number" domain={[range[0], range[1]]} allowDataOverflow
              tickFormatter={(tick: number) => moment(tick, span)} tick={axisTick} tickLine={false}
              axisLine={{ stroke: 'var(--axis)' }} tickCount={6} minTickGap={20} />
            <YAxis allowDecimals={false} tick={axisTick} tickLine={false} axisLine={false}
              width={metric === 'speed' ? 84 : 52}
              tickFormatter={(value: number) => (metric === 'speed' ? formatBps(value, lang) : formatNumber(value))} />
            <Tooltip
              isAnimationActive={false}
              labelFormatter={(label) => t('chart.at', { from: moment(Number(label), width * 5), every })}
              formatter={(value, name) => [
                name === 'speed' ? formatBps(Number(value), lang) : formatNumber(Number(value)),
                t(`chart.metric.${String(name)}`),
              ]}
              contentStyle={{
                borderRadius: 8, border: '1px solid var(--border)', background: 'var(--surface)', color: 'var(--ink)', fontSize: 13,
              }}
            />
            {shownMarks.slice(0, MAX_MARKS).map((mark, index) => (
              <ReferenceLine key={`${mark.t}-${index}`} x={mark.t} stroke={MARK_COLOR[mark.severity]}
                strokeDasharray="3 3" strokeWidth={1.5}
                label={{ value: '▲', position: 'insideBottom', fill: MARK_COLOR[mark.severity], fontSize: 10 }} />
            ))}
            {drag && drag.from !== drag.to && (
              <ReferenceArea x1={Math.min(drag.from, drag.to)} x2={Math.max(drag.from, drag.to)} fill="var(--accent)" fillOpacity={0.15} />
            )}
            <Line type="linear" dataKey={metric} stroke={metric === 'retransmissions' ? RETRANS_COLOR : PACKETS_COLOR}
              strokeWidth={2} dot={false} activeDot={{ r: 4 }} isAnimationActive={false} />
            {metric === 'packets' && (
              <Line type="linear" dataKey="retransmissions" stroke={RETRANS_COLOR} strokeWidth={2} dot={false}
                activeDot={{ r: 4 }} isAnimationActive={false} />
            )}
          </LineChart>
        </ResponsiveContainer>
      </div>
      {onShowPackets && <p className="responses-hint">{t('chart.hint')}</p>}
      {failed?.range === range && <p className="responses-hint" role="alert">{t('chart.failed', { error: failed.message })}</p>}
      {ready?.truncated && <p className="responses-hint">{t('chart.truncated')}</p>}
      {source === 'series' && !isFull && width > span / 20 && <p className="responses-hint">{t('chart.demoLimit')}</p>}
    </div>
  )
}
