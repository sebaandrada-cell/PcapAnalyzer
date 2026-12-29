import { useEffect, useMemo, useState } from 'react'
import type { Issue } from '../api'
import { formatDecimal, formatNumber } from '../format'
import { FIRST_ROWS, buildHeatmap, busiestColumn, cellFilter, shade } from '../heatmap'
import { useSettings } from '../settings'

interface Props {
  issues: readonly Issue[]
  onShowPackets: (filter: string) => void
}

const MAX_NAMES = 4
// Cells stay big enough to be tapped: fewer, longer columns on small screens.
const mergeFor = (width: number) => (width >= 1100 ? 1 : width >= 700 ? 2 : 3)

/** "12,3 s" or "1:02:05", from the start of the capture. */
function moment(seconds: number, step: number): string {
  if (seconds < 120) return `${formatDecimal(seconds, step >= 10 ? 0 : step >= 0.2 ? 1 : 3)} s`
  const whole = Math.round(seconds)
  const two = (n: number) => String(n).padStart(2, '0')
  const h = Math.floor(whole / 3600)
  const m = Math.floor((whole % 3600) / 60)
  return h > 0 ? `${h}:${two(m)}:${two(whole % 60)}` : `${m}:${two(whole % 60)}`
}

// Kinds of issue in rows, time in columns: what failed at the same time.
export default function HeatmapCard({ issues, onShowPackets }: Props) {
  const { t, lang } = useSettings()
  const [all, setAll] = useState(false)
  const [merge, setMerge] = useState(() => mergeFor(window.innerWidth))
  useEffect(() => {
    const update = () => setMerge(mergeFor(window.innerWidth))
    window.addEventListener('resize', update)
    return () => window.removeEventListener('resize', update)
  }, [])
  const map = useMemo(() => buildHeatmap(issues, merge, lang), [issues, merge, lang])
  if (!map) return null
  const busiest = busiestColumn(map)
  const names = busiest && busiest.rows.slice(0, MAX_NAMES).map((row) => row.title).join('; ')
    + (busiest.rows.length > MAX_NAMES ? '…' : '.')
  const rows = all ? map.rows : map.rows.slice(0, FIRST_ROWS)
  const span = (column: number) => ({ from: moment(column * map.step, map.step), to: moment((column + 1) * map.step, map.step) })
  const ticks = [0, 0.25, 0.5, 0.75, 1].map((part) => moment(part * map.columns * map.step, map.step))

  return (
    <div className="card" data-export="heatmap" style={{ marginBottom: 20 }}>
      <h2 className="card-title">{t('heatmap.title')}</h2>
      <p className="chart-sub">{t('heatmap.sub')}</p>
      <p className="responses-current">
        {busiest
          ? `${t('heatmap.together', { ...span(busiest.column), n: busiest.rows.length, total: map.rows.length })} ${names}`
          : t('heatmap.apart')}
      </p>
      <div className="heat" style={{ '--heat-columns': map.columns } as React.CSSProperties}>
        {rows.map((row) => (
          <div className="heat-row" key={row.type} role="group" aria-label={row.title}>
            <span className="heat-name">
              <i className={`heat-severity sev-${row.severity}`} title={t(`issues.${row.severity}`)} />
              <span>{row.title}{row.issues.length > 1 && <small> ×{formatNumber(row.issues.length)}</small>}</span>
            </span>
            <span className="heat-cells">
              {row.cells.map((n, column) => {
                if (n === 0) return <span key={column} className="heat-cell" />
                const text = t(n === 1 ? 'heatmap.cellOne' : 'heatmap.cell', { ...span(column), n: formatNumber(n) })
                return (
                  <button key={column} type="button" className={`heat-cell heat-${shade(n, row.max)}`} title={text}
                    aria-label={`${row.title}: ${text}`} onClick={() => onShowPackets(cellFilter(row, column, map.step, merge))} />
                )
              })}
            </span>
          </div>
        ))}
        <div className="heat-row heat-axis" aria-hidden="true">
          <span />
          <span className="heat-ticks">{ticks.map((tick, i) => <span key={i}>{tick}</span>)}</span>
        </div>
      </div>
      {map.rows.length > FIRST_ROWS && (
        <button type="button" className="link" aria-expanded={all} onClick={() => setAll(!all)}>
          {all ? t('heatmap.less') : t('heatmap.more', { n: map.rows.length })}
        </button>
      )}
      <p className="heat-legend" aria-hidden="true">
        {t('heatmap.few')} {[1, 2, 3, 4].map((level) => <i key={level} className={`heat-cell heat-${level}`} />)} {t('heatmap.many')}
      </p>
      <p className="responses-hint">
        {t('heatmap.hint')}
        {map.untimed > 0 && ` ${t(map.untimed === 1 ? 'heatmap.untimedOne' : 'heatmap.untimed', { n: map.untimed })}`}
      </p>
    </div>
  )
}
