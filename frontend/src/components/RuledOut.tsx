import type { RuledOutCheck } from '../api'
import { formatDecimal, formatMs, formatNumber } from '../format'
import { useSettings } from '../settings'

// Where not to look: what the capture shows to be fine and, apart, what it
// cannot tell because that traffic is not in it.
export default function RuledOut({ checks }: { checks?: RuledOutCheck[] }) {
  const { t } = useSettings()
  if (!checks || checks.length === 0) return null
  const fine = checks.filter((c) => c.status === 'ok')
  const oneWay = checks.filter((c) => c.status === 'one_way')
  const missing = checks.filter((c) => c.status === 'no_data')
  const names = (list: RuledOutCheck[]) => list.map((c) => t(`ruledOut.name.${c.code}`)).join(', ')
  const figure = (c: RuledOutCheck) => ({
    seen: formatNumber(c.seen),
    value: c.value == null ? '—' : c.code === 'loss' ? formatDecimal(c.value, 2) : formatMs(c.value),
  })

  return (
    <section className="card ruled-out" aria-labelledby="ruled-out-title">
      <h2 className="card-title" id="ruled-out-title">{t('ruledOut.title')}</h2>
      <p className="chart-sub">{t('ruledOut.sub')}</p>
      {fine.length > 0 ? (
        <ul>
          {fine.map((c) => (
            <li key={c.code}>
              <span className="ruled-out-mark" aria-hidden="true">✓</span>
              <span><strong>{t(`ruledOut.name.${c.code}`)}.</strong> {t(`ruledOut.ok.${c.code}`, figure(c))}</span>
            </li>
          ))}
        </ul>
      ) : <p>{t('ruledOut.none')}</p>}
      {oneWay.length > 0 && <p className="ruled-out-unknown">{t('ruledOut.oneWay', { list: names(oneWay) })}</p>}
      {missing.length > 0 && <p className="ruled-out-unknown">{t('ruledOut.noData', { list: names(missing) })}</p>}
    </section>
  )
}
