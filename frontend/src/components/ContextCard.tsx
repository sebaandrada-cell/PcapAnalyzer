import { answered, momentFilter, type CaptureContext, type Moment } from '../captureContext'
import { useSettings } from '../settings'
import ContextQuestions from './ContextQuestions'

interface Props {
  context: CaptureContext
  moment: Moment
  /** Start and end of the capture, seconds since 1970. */
  span: [number, number] | null
  /** Times of the findings, in seconds of the capture. */
  issueTimes: number[]
  onChange: (context: CaptureContext) => void
  onShowPackets: (filter: string) => void
}

/** The three questions on the report, and what their answers change. */
export default function ContextCard({ context, moment, span, issueTimes, onChange, onShowPackets }: Props) {
  const { t, lang } = useSettings()
  const clock = (time: number) =>
    new Date(time * 1000).toLocaleString(lang, { day: 'numeric', month: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' })
  const count = answered(context)
  const timed = context.when === 'time' && context.time !== ''
  return (
    <section className="card context-card" aria-label={t('context.title')}>
      {(count > 0 || timed) && (
        <ul className="context-notes">
          {timed && moment.status === 'missed' && span && (
            <li className="context-missed">{t('context.missed', { time: context.time, from: clock(span[0]), to: clock(span[1]) })}</li>
          )}
          {timed && moment.status === 'unknown' && <li>{t('context.unknownDate')}</li>}
          {moment.status === 'covered' && (moment.whole
            ? <li>{t('context.coveredWhole', { time: context.time })}</li>
            : (
              <li>
                {t('context.covered', {
                  time: context.time,
                  count: issueTimes.filter((time) => time >= moment.from && time <= moment.to).length,
                })}{' '}
                <button type="button" className="chip small" onClick={() => onShowPackets(momentFilter(moment.from, moment.to))}>
                  {t('context.show')}
                </button>
              </li>
            ))}
          {context.when === 'before' && <li className="context-missed">{t('context.beforeNote')}</li>}
          {context.who && <li>{t(`context.whoNote.${context.who}`)}</li>}
          {context.where && <li>{t(`context.whereNote.${context.where}`)}</li>}
        </ul>
      )}
      <details>
        <summary>{count > 0 ? t('context.change') : t('context.title')}</summary>
        <ContextQuestions id="report-context" context={context} onChange={onChange} />
      </details>
    </section>
  )
}
