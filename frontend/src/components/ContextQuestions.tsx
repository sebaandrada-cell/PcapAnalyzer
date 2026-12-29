import type { ReactNode } from 'react'
import { WHEN, WHERE, WHO, type CaptureContext } from '../captureContext'
import { useSettings } from '../settings'

interface Props {
  /** Prefix of the element ids: the questions are on two screens. */
  id: string
  context: CaptureContext
  disabled?: boolean
  onChange: (context: CaptureContext) => void
}

/** Who, when and where: three optional questions answered with buttons. */
export default function ContextQuestions({ id, context, disabled, onChange }: Props) {
  const { t } = useSettings()
  const question = <K extends 'who' | 'when' | 'where'>(key: K, options: readonly NonNullable<CaptureContext[K]>[], extra?: ReactNode) => (
    <div className="context-question">
      <span id={`${id}-${key}`} className="context-label">{t(`context.${key}Title`)}</span>
      <div className="context-options" role="group" aria-labelledby={`${id}-${key}`}>
        {options.map((option) => (
          <button key={option} type="button" aria-pressed={context[key] === option} disabled={disabled}
            className={`chip small${context[key] === option ? ' active' : ''}`}
            onClick={() => onChange({ ...context, [key]: context[key] === option ? null : option })}>
            {t(`context.${key}.${option}`)}
          </button>
        ))}
        {extra}
      </div>
    </div>
  )
  return (
    <div className="context-questions">
      {question('who', WHO)}
      {question('when', WHEN, context.when === 'time' && (
        <input type="time" aria-label={t('context.timeLabel')} value={context.time} disabled={disabled} autoFocus
          onChange={(event) => onChange({ ...context, time: event.target.value })} />
      ))}
      {question('where', WHERE)}
    </div>
  )
}
