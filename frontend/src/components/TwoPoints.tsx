import { useRef, useState } from 'react'
import { comparePoints, type TwoPointDirection, type TwoPointOnlyFlow, type TwoPointResult } from '../api'
import { formatDecimal } from '../format'
import { useSettings } from '../settings'

const fmtMs = (value: number | null): string => (value === null ? '—' : value < 10 ? formatDecimal(value, 1) : String(Math.round(value)))

function Direction({ d }: { d: TwoPointDirection | null }) {
  const { t } = useSettings()
  if (!d || d.sent === 0) return <span className="muted">—</span>
  return (
    <span className={d.lost > 0 ? 'two-points-lost' : undefined}>
      {t('twoPoints.dir', { sent: d.sent, received: d.received, lost: d.lost })}
    </span>
  )
}

function OnlyList({ rows, title }: { rows: TwoPointOnlyFlow[]; title: string }) {
  const { t } = useSettings()
  if (rows.length === 0) return null
  return (
    <div className="fw-trace">
      <div className="fw-finding-title">{title}</div>
      <ul className="fw-matches">
        {rows.map((row) => (
          <li key={row.label}>
            <code>{row.label}</code> · {t('twoPoints.packets', { n: row.packets })}
            {row.syn_only && <> · {t('twoPoints.synOnly')}</>}
          </li>
        ))}
      </ul>
    </div>
  )
}

function Unreadable({ result }: { result: TwoPointResult }) {
  const { t } = useSettings()
  return (
    <>
      {(['A', 'B'] as const).map((point) => {
        const frames = (point === 'A' ? result.point_a : result.point_b).unreadable_frames
        return frames.length > 0 && (
          <p key={point} className="capture-guide-invalid">
            {t('twoPoints.unreadable', { point, frames: frames.join(', ') })}
          </p>
        )
      })}
    </>
  )
}

function Result({ result }: { result: TwoPointResult }) {
  const { t } = useSettings()
  if (result.offset_method === 'none') {
    return <p className="capture-guide-invalid">{t('twoPoints.noMatch')}</p>
  }
  const lost = result.lost_a_to_b + result.lost_b_to_a
  const offset = result.clock_offset_s ?? 0
  return (
    <div className="fw-result">
      <div className={`fw-finding sev-${lost > 0 || result.only_a.length + result.only_b.length > 0 ? 'critical' : 'info'}`}>
        <div className="fw-finding-title">
          {lost > 0
            ? t('twoPoints.verdictLost', { ab: result.lost_a_to_b, ba: result.lost_b_to_a })
            : t('twoPoints.verdictClean')}
        </div>
        <p>
          {t('twoPoints.summary', {
            matched: result.matched_packets,
            overlap: Math.round(result.overlap_s),
            delay: fmtMs(result.delay_ms),
          })}
        </p>
        <p className="fw-via">
          {Math.abs(offset) < 0.001
            ? t('twoPoints.clockSame')
            : t(offset > 0 ? 'twoPoints.clockAhead' : 'twoPoints.clockBehind', { s: formatDecimal(Math.abs(offset), 3) })}
          {result.offset_method === 'one_direction' && <> {t('twoPoints.oneDirection')}</>}
        </p>
        {result.truncated && <p className="fw-via">{t('twoPoints.truncated')}</p>}
      </div>

      {result.flows.length > 0 && (
        <div className="table-scroll">
          <table className="two-points-table">
            <thead>
              <tr>
                <th>{t('twoPoints.colConv')}</th>
                <th>{t('twoPoints.colAB')}</th>
                <th>{t('twoPoints.colBA')}</th>
                <th>{t('twoPoints.colDelay')}</th>
                <th>{t('twoPoints.colChanges')}</th>
              </tr>
            </thead>
            <tbody>
              {result.flows.map((flow) => (
                <tr key={flow.label}>
                  <td>
                    <code>{flow.label}</code>
                    {flow.translated && (
                      <div className="fw-via">{t('twoPoints.translated', { label: flow.translated })}</div>
                    )}
                  </td>
                  <td><Direction d={flow.a_to_b} /></td>
                  <td><Direction d={flow.b_to_a} /></td>
                  <td>{fmtMs(flow.a_to_b?.delay_ms ?? flow.b_to_a?.delay_ms ?? null)}</td>
                  <td>
                    {[
                      ...flow.changes.map((change) => t(`twoPoints.change.${change}`)),
                      ...(flow.hops ? [t('twoPoints.hops', { n: flow.hops })] : []),
                    ].join(' · ') || '—'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <OnlyList rows={result.only_a} title={t('twoPoints.onlyA')} />
      <OnlyList rows={result.only_b} title={t('twoPoints.onlyB')} />
    </div>
  )
}

/** Second capture of the same problem at another point; the analysed one is point A. */
export default function TwoPoints({ currentFile }: { currentFile: File | null }) {
  const { t } = useSettings()
  const inputRef = useRef<HTMLInputElement>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<TwoPointResult | null>(null)

  const run = (other: File) => {
    if (!currentFile) return
    setBusy(true)
    setError(null)
    setResult(null)
    comparePoints(currentFile, other)
      .then(setResult)
      .catch((err: Error) => setError(err.message))
      .finally(() => setBusy(false))
  }

  return (
    <details className="capture-guide fw-output" id="two-points">
      <summary>{t('twoPoints.summaryTitle')}</summary>
      <p className="capture-guide-intro">{t('twoPoints.intro')}</p>
      {currentFile ? (
        <div className="decode-as-row">
          <button type="button" className="chip small" disabled={busy} onClick={() => inputRef.current?.click()}>
            {busy ? t('twoPoints.working') : t('twoPoints.choose')}
          </button>
          <span className="fw-via">{t('twoPoints.pointA', { name: currentFile.name })}</span>
          <input
            ref={inputRef}
            type="file"
            accept=".pcap,.pcapng,.cap,.gz,.zst"
            hidden
            onChange={(event) => {
              const file = event.target.files?.[0]
              event.target.value = ''
              if (file) run(file)
            }}
          />
        </div>
      ) : (
        <p className="capture-guide-intro">{t('twoPoints.unavailable')}</p>
      )}
      <p className="capture-guide-intro">{t('twoPoints.tips')}</p>
      {error && <p className="capture-guide-invalid" role="alert">{error}</p>}
      {result && <Unreadable result={result} />}
      {result && <Result result={result} />}
    </details>
  )
}
