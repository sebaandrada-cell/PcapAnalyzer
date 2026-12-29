import { useMemo, useState } from 'react'
import { CartesianGrid, ResponsiveContainer, Scatter, ScatterChart, Tooltip, XAxis, YAxis } from 'recharts'
import type { ResponseTimes as Times } from '../api'
import { formatDecimal, formatMs, formatNumber, formatTick } from '../format'
import { answerFilter, serviceLabel, servicePoints, waitTicks, type ChartPoint } from '../responseTimes'
import { useSettings } from '../settings'

interface Props {
  times?: Times
  duration: number
  onShowPackets: (filter: string) => void
}

const axisTick = { fill: 'var(--ink-muted)', fontSize: 12 }
const wholeMs = (ms: number) => (ms >= 1000 ? `${ms / 1000} s` : `${ms} ms`)

// How long each TCP service takes to start answering, one dot per answer.
export default function ResponseTimes({ times, duration, onShowPackets }: Props) {
  const { t } = useSettings()
  const [selected, setSelected] = useState(0)
  const points = useMemo(() => servicePoints(times?.points ?? [], selected), [times, selected])
  const ticks = useMemo(() => waitTicks(points), [points])
  if (!times || times.services.length === 0) return null
  const service = times.services[selected] ?? times.services[0]

  return (
    <div className="card" data-export="responses" style={{ marginBottom: 20 }}>
      <h2 className="card-title">{t('responses.title')}</h2>
      <p className="chart-sub">{t('responses.sub')}</p>
      <p className="responses-current">
        <strong className="mono">{serviceLabel(service)}</strong>{' '}
        {t('responses.current', { median: formatMs(service.median_ms), p95: formatMs(service.p95_ms) })}
      </p>
      <ResponsiveContainer width="100%" height={230}>
        <ScatterChart margin={{ top: 4, right: 12, bottom: 0, left: 0 }}>
          <CartesianGrid stroke="var(--grid)" vertical={false} />
          <XAxis type="number" dataKey="t" domain={[0, Math.max(duration, 0.001)]}
            tickFormatter={(tick: number) => formatTick(Math.round(tick * 100) / 100, duration)}
            tick={axisTick} tickLine={false} axisLine={{ stroke: 'var(--axis)' }} />
          <YAxis type="number" dataKey="wait" scale="log" domain={[ticks[0], ticks[ticks.length - 1]]}
            ticks={ticks} tickFormatter={wholeMs} tick={axisTick} tickLine={false} axisLine={false} width={62} />
          <Tooltip cursor={false} isAnimationActive={false} content={({ active, payload }) => {
            const point = payload?.[0]?.payload as ChartPoint | undefined
            if (!active || !point) return null
            return (
              <div className="chart-tip">
                <strong>{formatMs(point.waitMs)}</strong>
                <span>{t('responses.tip', { t: formatDecimal(point.t, 3), frame: point.frame })}</span>
              </div>
            )
          }} />
          <Scatter data={points} fill="var(--series-1)" isAnimationActive={false}
            shape={(props: { cx?: number; cy?: number }) => (
              <g>
                <circle cx={props.cx} cy={props.cy} r={11} fill="transparent" />
                <circle cx={props.cx} cy={props.cy} r={4} fill="var(--series-1)" stroke="var(--surface)" strokeWidth={1.5} />
              </g>
            )}
            style={{ cursor: 'pointer' }}
            onClick={(entry: unknown) => {
              const point = (entry as { payload?: ChartPoint }).payload
              if (point) onShowPackets(answerFilter(point.stream, point.frame))
            }} />
        </ScatterChart>
      </ResponsiveContainer>
      <p className="responses-hint">
        {t('responses.hint')}
        {times.points.length < times.total_points
          && ` ${t('responses.sampled', { shown: formatNumber(times.points.length), total: formatNumber(times.total_points) })}`}
      </p>
      <div className="table-scroll">
        <table className="data-table">
          <thead>
            <tr>
              <th>{t('responses.colService')}</th>
              <th>{t('responses.colAnswers')}</th>
              <th>{t('responses.colNetwork')}</th>
              <th>{t('responses.colMedian')}</th>
              <th>{t('responses.colP95')}</th>
              <th>{t('responses.colMax')}</th>
            </tr>
          </thead>
          <tbody>
            {times.services.map((row, index) => (
              <tr key={`${row.server}:${row.port}`} className={index === selected ? 'row-selected' : undefined}>
                <td>
                  <button type="button" className="link mono" aria-pressed={index === selected}
                    title={row.name ? `${row.server}:${row.port}` : undefined} onClick={() => setSelected(index)}>
                    {serviceLabel(row)}
                  </button>
                  {row.encrypted && <span className="netapp-samples"> · {t('responses.encrypted')}</span>}
                </td>
                <td>{formatNumber(row.responses)}</td>
                <td>{row.network_ms != null ? formatMs(row.network_ms) : '—'}</td>
                <td>{formatMs(row.median_ms)}</td>
                <td>{formatMs(row.p95_ms)}</td>
                <td>{formatMs(row.max_ms)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}
