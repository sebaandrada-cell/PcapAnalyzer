import type { ResponseSplit as Row } from '../api'
import { formatMs } from '../format'
import { useSettings } from '../settings'

const VERDICT_CLASS: Record<string, string> = {
  server: 'critical',
  network: 'warning',
  both: 'warning',
  fast: 'ok',
  unknown: '',
}

// "Network or server?": each server's response time next to the network RTT.
export default function ResponseSplit({ rows }: { rows?: Row[] }) {
  const { t } = useSettings()
  if (!rows || rows.length === 0) return null
  const top = rows.find((r) => r.network_ms != null && r.verdict !== 'fast')
  return (
    <div className="card" style={{ marginBottom: 20 }}>
      <h2 className="card-title">{t('netapp.title')}</h2>
      <p className="chart-sub">{t('netapp.sub')}</p>
      {top && top.network_ms != null && (
        <p className="netapp-lead">
          {t('netapp.lead', {
            server: top.server,
            network: formatMs(top.network_ms),
            response: formatMs(top.server_ms),
          })}{' '}
          {t(`netapp.leadVerdict.${top.verdict}`)}
        </p>
      )}
      <div className="table-scroll">
        <table className="data-table">
          <thead>
            <tr>
              <th>{t('netapp.colServer')}</th>
              <th>{t('netapp.colProtocols')}</th>
              <th>{t('netapp.colNetwork')}</th>
              <th>{t('netapp.colResponse')}</th>
              <th>{t('netapp.colP95')}</th>
              <th>{t('netapp.colVerdict')}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.server}>
                <td className="mono">{row.server}</td>
                <td>{row.protocols.join(', ')}</td>
                <td>{row.network_ms != null ? formatMs(row.network_ms) : '—'}</td>
                <td>
                  {formatMs(row.server_ms)}
                  <span className="netapp-samples"> · {t('netapp.samples', { n: row.samples })}</span>
                </td>
                <td>{formatMs(row.server_p95_ms)}</td>
                <td>
                  {row.verdict === 'unknown' ? (
                    <span className="netapp-samples">{t('netapp.verdict.unknown')}</span>
                  ) : (
                    <span className={`badge ${VERDICT_CLASS[row.verdict] ?? ''}`}>{t(`netapp.verdict.${row.verdict}`)}</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}
