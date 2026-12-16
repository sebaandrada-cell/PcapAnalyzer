import { useMemo, useState } from 'react'
import type { AnalysisResult } from '../api'
import type { LogEntry } from '../firewallLogs'
import { useSettings } from '../settings'
import { buildTimeline, localOffsetHours, type TimelineEvent } from '../timeline'

interface Props {
  result: AnalysisResult
  /** Lines of the firewall log loaded in the dashboard, if any. */
  entries: readonly LogEntry[]
  onSelectStream: (streamId: number) => void
}

const WIDTH = 1000
const LANE = { capture: 34, firewall: 74 }
const MAX_ROWS = 300
const OFFSETS = Array.from({ length: 27 }, (_, i) => i - 12)

/** Capture findings and firewall log lines on one time axis. */
export default function TimelinePanel({ result, entries, onSelectStream }: Props) {
  const { t, lang } = useSettings()
  const [offset, setOffset] = useState(() => localOffsetHours())
  const [focus, setFocus] = useState<number | null>(null)
  const timeline = useMemo(() => buildTimeline(result, entries, offset, lang), [result, entries, offset, lang])
  if (timeline.captureStart === null) return null

  const span = timeline.axisEnd - timeline.axisStart || 1
  const x = (time: number) => 20 + ((time - timeline.axisStart) / span) * (WIDTH - 40)
  const clock = (time: number) =>
    new Date(time * 1000).toLocaleTimeString(lang, { hour: '2-digit', minute: '2-digit', second: '2-digit' })
  const day = new Date(timeline.axisStart * 1000).toLocaleDateString(lang)
  const firewallCount = timeline.events.filter((e) => e.source === 'firewall').length
  const label = (event: TimelineEvent) => `${clock(event.t)} · ${event.label}${event.flow ? ` · ${event.flow}` : ''}`

  return (
    <section className="card timeline-card" aria-labelledby="timeline-title">
      <h2 id="timeline-title" className="card-title">{t('timeline.title')}</h2>
      <p className="card-sub">{t('timeline.intro')}</p>
      {entries.length === 0 && <p className="case-meta">{t('timeline.noLog')}</p>}
      {timeline.unzoned > 0 && (
        <label className="case-field timeline-offset">
          {t('timeline.offset', { count: timeline.unzoned })}
          <select value={offset} onChange={(event) => setOffset(Number(event.target.value))}>
            {OFFSETS.map((hours) => (
              <option key={hours} value={hours}>UTC{hours >= 0 ? '+' : '−'}{Math.abs(hours)}</option>
            ))}
          </select>
        </label>
      )}
      <svg className="timeline-svg" viewBox={`0 0 ${WIDTH} 100`} role="img"
        aria-label={t('timeline.aria', { capture: timeline.events.length - firewallCount, firewall: firewallCount })}>
        <rect className="timeline-window" x={x(timeline.captureStart)} y={14}
          width={Math.max(2, x(timeline.captureEnd ?? timeline.captureStart) - x(timeline.captureStart))} height={74} />
        <line className="timeline-lane" x1={20} x2={WIDTH - 20} y1={LANE.capture} y2={LANE.capture} />
        <line className="timeline-lane" x1={20} x2={WIDTH - 20} y1={LANE.firewall} y2={LANE.firewall} />
        <text className="timeline-lane-label" x={22} y={LANE.capture - 8}>{t('timeline.laneCapture')}</text>
        <text className="timeline-lane-label" x={22} y={LANE.firewall - 8}>{t('timeline.laneFirewall')}</text>
        {timeline.events.map((event, index) => (
          <circle
            key={index}
            className={`timeline-dot sev-${event.severity}${focus === index ? ' focus' : ''}`}
            cx={x(event.t)}
            cy={LANE[event.source]}
            r={focus === index ? 7 : 5}
            onMouseEnter={() => setFocus(index)}
            onMouseLeave={() => setFocus(null)}
          >
            <title>{label(event)}</title>
          </circle>
        ))}
        <text className="timeline-axis" x={20} y={98}>{clock(timeline.axisStart)}</text>
        <text className="timeline-axis" x={WIDTH - 20} y={98} textAnchor="end">{clock(timeline.axisEnd)}</text>
      </svg>
      <p className="case-meta">
        {t('timeline.legend', { day })}
        {timeline.untimed > 0 && <> {t('timeline.untimed', { count: timeline.untimed })}</>}
        {timeline.outside > 0 && <> {t('timeline.outside', { count: timeline.outside })}</>}
        {timeline.dropped > 0 && <> {t('timeline.dropped', { count: timeline.dropped })}</>}
      </p>
      {timeline.events.length > 0 && (
        <details className="timeline-list" open={timeline.events.length <= 12}>
          <summary>{t('timeline.list', { count: timeline.events.length })}</summary>
          <table className="data-table">
            <thead>
              <tr>
                <th>{t('timeline.colTime')}</th>
                <th>{t('timeline.colSource')}</th>
                <th>{t('timeline.colEvent')}</th>
                <th>{t('timeline.colFlow')}</th>
              </tr>
            </thead>
            <tbody>
              {timeline.events.slice(0, MAX_ROWS).map((event, index) => (
                <tr key={index} className={focus === index ? 'focus' : undefined}
                  onMouseEnter={() => setFocus(index)} onMouseLeave={() => setFocus(null)}>
                  <td className="mono">{clock(event.t)}</td>
                  <td><span className={`badge ${event.severity}`}>{t(`timeline.source.${event.source}`)}</span></td>
                  <td>{event.label}</td>
                  <td className="mono">
                    {event.flow}
                    {event.streamId !== null && (
                      <>
                        {' '}
                        <button type="button" className="link" onClick={() => onSelectStream(event.streamId as number)}>
                          {t('timeline.view')}
                        </button>
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </details>
      )}
    </section>
  )
}
