import { useState } from 'react'
import type { Waterfall as Data } from '../api'
import { formatDecimal, formatMs, formatNumber } from '../format'
import { useSettings } from '../settings'
import { FIRST_ROWS, PHASES, connectionFilter, connectionLabel, longestPhase, phaseMs, segments } from '../waterfall'

interface Props {
  data?: Data
  onShowPackets: (filter: string) => void
}

// One bar per connection: name lookup, connecting, TLS, waiting and receiving.
export default function Waterfall({ data, onShowPackets }: Props) {
  const { t } = useSettings()
  const [all, setAll] = useState(false)
  if (!data || data.connections.length === 0) return null
  const slowest = data.connections[0]
  const scale = slowest.total_ms
  if (scale <= 0) return null
  const rows = all ? data.connections : data.connections.slice(0, FIRST_ROWS)
  const phase = longestPhase(slowest)
  const used = PHASES.filter((p) => data.connections.some((row) => (phaseMs(row, p) ?? 0) > 0))
  const figure = (ms: number | null) => (ms !== null ? formatMs(ms) : '—')

  return (
    <div className="card" data-export="waterfall" style={{ marginBottom: 20 }}>
      <h2 className="card-title">{t('waterfall.title')}</h2>
      <p className="chart-sub">{t('waterfall.sub')}</p>
      <p className="responses-current">
        {t('waterfall.slowest')} <strong className="mono">{connectionLabel(slowest)}</strong>
        {': '}
        {t(`waterfall.mostly.${phase}`, { total: formatMs(scale), ms: formatMs(phaseMs(slowest, phase) ?? 0) })}
        {slowest.outcome !== 'ok' && ` ${t(`waterfall.outcomeLong.${slowest.outcome}`)}`}
      </p>
      <ul className="waterfall-legend">
        {used.map((p) => (
          <li key={p}><i className={`waterfall-swatch phase-${p}`} aria-hidden="true" />{t(`waterfall.phase.${p}`)}</li>
        ))}
      </ul>
      <ol className="waterfall">
        {rows.map((row) => {
          const parts = segments(row, scale)
          const spoken = parts.map((s) => `${t(`waterfall.phase.${s.phase}`)} ${formatMs(s.ms)}`).join(', ')
          return (
            <li key={row.stream_id}>
              <button type="button" className="waterfall-row" onClick={() => onShowPackets(connectionFilter(row))}
                aria-label={`${connectionLabel(row)}, ${formatMs(row.total_ms)}: ${spoken}${row.outcome !== 'ok' ? `. ${t(`waterfall.outcome.${row.outcome}`)}` : ''}`}>
                <span className="waterfall-name">
                  <span className="mono">{connectionLabel(row)}</span>
                  <small>
                    {t('waterfall.start', { client: row.client, t: formatDecimal(row.start_s, 1) })}
                    {row.outcome !== 'ok' && <b> · {t(`waterfall.outcome.${row.outcome}`)}</b>}
                  </small>
                </span>
                <span className="waterfall-bar">
                  {parts.map((s) => (
                    <span key={s.phase} className={`phase-${s.phase}`} style={{ width: `${s.width}%` }}
                      title={`${t(`waterfall.phase.${s.phase}`)}: ${formatMs(s.ms)}`} />
                  ))}
                </span>
                <span className="waterfall-total">{formatMs(row.total_ms)}</span>
              </button>
            </li>
          )
        })}
      </ol>
      {data.connections.length > FIRST_ROWS && (
        <button type="button" className="link" aria-expanded={all} onClick={() => setAll(!all)}>
          {all ? t('waterfall.less') : t('waterfall.more', { n: formatNumber(data.connections.length) })}
        </button>
      )}
      <p className="responses-hint">
        {t('waterfall.hint')}
        {data.connections.length < data.total
          && ` ${t('waterfall.limited', { shown: formatNumber(data.connections.length), total: formatNumber(data.total) })}`}
      </p>
      <details>
        <summary>{t('waterfall.figures')}</summary>
        <div className="table-scroll">
          <table className="data-table">
            <thead>
              <tr>
                <th>{t('waterfall.connection')}</th>
                {PHASES.map((p) => <th key={p}>{t(`waterfall.phase.${p}`)}</th>)}
                <th>{t('waterfall.total')}</th>
                <th>{t('waterfall.answers')}</th>
              </tr>
            </thead>
            <tbody>
              {data.connections.map((row) => (
                <tr key={row.stream_id}>
                  <td className="mono">{connectionLabel(row)}</td>
                  {PHASES.map((p) => <td key={p}>{figure(phaseMs(row, p))}</td>)}
                  <td>{formatMs(row.total_ms)}</td>
                  <td>{formatNumber(row.answers)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </div>
  )
}
