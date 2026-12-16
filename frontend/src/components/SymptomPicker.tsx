import { SYMPTOMS, type Symptom } from '../symptoms'
import { useSettings } from '../settings'

interface Props {
  symptom: Symptom | null
  disabled?: boolean
  onChange: (symptom: Symptom | null) => void
}

/** "What is the user complaining about?" on the upload screen. */
export default function SymptomPicker({ symptom, disabled, onChange }: Props) {
  const { t } = useSettings()
  return (
    <section className="symptom-picker" aria-labelledby="symptom-title">
      <h2 id="symptom-title" className="symptom-title">{t('symptoms.title')}</h2>
      <p className="symptom-hint">{t('symptoms.hint')}</p>
      <div className="capture-guide-platforms" role="radiogroup" aria-labelledby="symptom-title">
        {SYMPTOMS.map((option) => (
          <button
            key={option}
            type="button"
            role="radio"
            aria-checked={symptom === option}
            className={`chip small${symptom === option ? ' active' : ''}`}
            disabled={disabled}
            onClick={() => onChange(symptom === option ? null : option)}
          >
            {t(`symptoms.${option}.label`)}
          </button>
        ))}
        {symptom && (
          <button type="button" className="link" disabled={disabled} onClick={() => onChange(null)}>
            {t('symptoms.clear')}
          </button>
        )}
      </div>
      {symptom && (
        <dl className="symptom-tips">
          <dt>{t('symptoms.whereTitle')}</dt>
          <dd>{t(`symptoms.${symptom}.where`)}</dd>
          <dt>{t('symptoms.whatTitle')}</dt>
          <dd>{t(`symptoms.${symptom}.what`)}</dd>
        </dl>
      )}
    </section>
  )
}
