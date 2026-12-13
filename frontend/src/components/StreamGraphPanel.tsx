import { useEffect, useRef, useState } from 'react'
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { fetchStreamGraph, type StreamGraph } from '../api'
import { formatBytes, formatDecimal, formatTick } from '../format'
import { useSettings } from '../settings'
import { downloadPng, downloadText, NO_EXPORT_CLASS } from '../exportDom'
import { exportFileName, recordsToCsv } from '../exportData'
import { chartRows, directionStats, formatBps, mainDirection } from '../streamGraph'

const SENT_COLOR = 'var(--series-1)'
const BACK_COLOR = 'var(--series-3)'
const FLIGHT_COLOR = 'var(--series-5)'
const WINDOW_COLOR = 'var(--series-6)'

const tooltipStyle = {
  borderRadius: 8,
  border: '1px solid var(--border)',
  background: 'var(--surface)',
  color: 'var(--ink)',
  fontSize: 13,
}
const tick = { fill: 'var(--ink-muted)', fontSize: 12 }

/** Bucket times carry microseconds; axis labels do not need them. */
function roundTick(value: number, end: number): number {
  const digits = end < 1 ? 3 : end < 10 ? 2 : end < 100 ? 1 : 0
  return Number(value.toFixed(digits))
}

// Wireshark's TCP Stream Graphs, reduced to the two that tell what limits a
// transfer. Computed on demand over the whole capture kept in the session.
export default function StreamGraphPanel({ sessionId, stream }: { sessionId: string; stream: number }) {
  const { t, lang } = useSettings()
  const [graph, setGraph] = useState<StreamGraph | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)
  const abort = useRef<AbortController | null>(null)
  const box = useRef<HTMLDivElement>(null)
  const [exporting, setExporting] = useState(false)

  useEffect(() => () => abort.current?.abort(), [])

  const load = () => {
    abort.current?.abort()
    const controller = new AbortController()
    abort.current = controller
    setLoading(true)
    setError(null)
    fetchStreamGraph(sessionId, stream, controller.signal)
      .then(setGraph)
      .catch((err: Error) => {
        if (err.name !== 'AbortError') setError(err.message)
      })
      .finally(() => setLoading(false))
  }

  if (!graph) {
    return (
      <div className="tcp-graph">
        <div className="section-label">{t('tcpGraph.title')}</div>
        <p className="chart-sub">{t('tcpGraph.intro')}</p>
        <button type="button" className="chip small" onClick={load} disabled={loading}>
          {loading ? t('tcpGraph.loading') : t('tcpGraph.show')}
        </button>
        {error && <p className="upload-error">{error}</p>}
      </div>
    )
  }

  const dir = mainDirection(graph)
  const stats = directionStats(graph, dir)
  const [sender, receiver] = dir === 'ab' ? [graph.a, graph.b] : [graph.b, graph.a]
  const rows = chartRows(graph, dir)
  const end = graph.start + graph.duration
  const xAxis = (
    <XAxis
      dataKey="t"
      type="number"
      domain={['dataMin', 'dataMax']}
      tickFormatter={(value: number) => formatTick(roundTick(value, end), end)}
      tick={tick}
      tickLine={false}
      axisLine={{ stroke: 'var(--axis)' }}
    />
  )

  const fileBase = `${t('tcpGraph.title')}-stream-${stream}`
  const exportPng = () => {
    if (!box.current) return
    setExporting(true)
    downloadPng(box.current, exportFileName(fileBase, '', 'png'))
      .catch(() => undefined)
      .finally(() => setExporting(false))
  }

  return (
    <div className="tcp-graph" ref={box}>
      <div className="tcp-graph-head">
        <div className="section-label">{t('tcpGraph.title')}</div>
        <span className={`export-quick ${NO_EXPORT_CLASS}`}>
          <button type="button" className="chip small" onClick={() => downloadText(recordsToCsv(rows), exportFileName(fileBase, '', 'csv'))}
            aria-label={t('exportMenu.csvOf', { section: t('tcpGraph.title') })}>
            CSV
          </button>
          <button type="button" className="chip small" onClick={exportPng} disabled={exporting}
            aria-label={t('exportMenu.pngOf', { section: t('tcpGraph.title') })}>
            {exporting ? t('exportMenu.working') : 'PNG'}
          </button>
        </span>
      </div>
      <p className={`tcp-graph-verdict verdict-${stats.verdict}`}>
        {t(`tcpGraph.verdict.${stats.verdict}`, {
          sender,
          receiver,
          loss: formatDecimal(stats.loss_pct, 1),
          full: formatDecimal(stats.window_full_pct, 0),
          zero: stats.zero_window,
        })}
      </p>
      <p className="chart-sub">
        {t('tcpGraph.summary', {
          sender,
          receiver,
          bytes: formatBytes(stats.bytes),
          rate: formatBps(stats.avg_bps, lang),
          flight: formatBytes(stats.max_in_flight),
          retrans: stats.retransmissions,
        })}
      </p>

      <div className="legend">
        <span>
          <span className="chip" style={{ background: SENT_COLOR }} />
          {t('tcpGraph.sent', { sender })}
        </span>
        <span>
          <span className="chip" style={{ background: BACK_COLOR }} />
          {t('tcpGraph.back', { receiver })}
        </span>
      </div>
      <ResponsiveContainer width="100%" height={170}>
        <LineChart data={rows} margin={{ top: 4, right: 8, bottom: 0, left: 8 }}>
          <CartesianGrid stroke="var(--grid)" vertical={false} />
          {xAxis}
          <YAxis tickFormatter={(v: number) => formatBps(v, lang)} tick={tick} tickLine={false} axisLine={false} width={78} />
          <Tooltip
            contentStyle={tooltipStyle}
            labelFormatter={(label) => `t = ${formatTick(roundTick(Number(label), end), end)}`}
            formatter={(value, name) => [formatBps(Number(value), lang), name === 'sent' ? t('tcpGraph.sentShort') : t('tcpGraph.backShort')]}
          />
          <Line type="stepAfter" dataKey="sent" stroke={SENT_COLOR} strokeWidth={2} dot={false} isAnimationActive={false} />
          <Line type="stepAfter" dataKey="back" stroke={BACK_COLOR} strokeWidth={1.5} dot={false} isAnimationActive={false} />
        </LineChart>
      </ResponsiveContainer>

      <div className="legend">
        <span>
          <span className="chip" style={{ background: FLIGHT_COLOR }} />
          {t('tcpGraph.inFlight')}
        </span>
        <span>
          <span className="chip" style={{ background: WINDOW_COLOR }} />
          {t('tcpGraph.window', { receiver })}
        </span>
      </div>
      <ResponsiveContainer width="100%" height={170}>
        <LineChart data={rows} margin={{ top: 4, right: 8, bottom: 0, left: 8 }}>
          <CartesianGrid stroke="var(--grid)" vertical={false} />
          {xAxis}
          <YAxis tickFormatter={(v: number) => formatBytes(v)} tick={tick} tickLine={false} axisLine={false} width={78} />
          <Tooltip
            contentStyle={tooltipStyle}
            labelFormatter={(label) => `t = ${formatTick(roundTick(Number(label), end), end)}`}
            formatter={(value, name) => [formatBytes(Number(value)), name === 'inFlight' ? t('tcpGraph.inFlight') : t('tcpGraph.windowShort')]}
          />
          <Line type="stepAfter" dataKey="inFlight" stroke={FLIGHT_COLOR} strokeWidth={3} strokeOpacity={0.55} dot={false} connectNulls isAnimationActive={false} />
          <Line type="stepAfter" dataKey="window" stroke={WINDOW_COLOR} strokeWidth={2} strokeDasharray="4 3" dot={false} connectNulls isAnimationActive={false} />
        </LineChart>
      </ResponsiveContainer>
      {graph.window_scaling_unknown && <p className="chart-sub">{t('tcpGraph.scalingUnknown')}</p>}
      {graph.truncated && <p className="chart-sub">{t('tcpGraph.truncated')}</p>}
    </div>
  )
}
