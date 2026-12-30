import type { EvidenceCheck } from '../evidence'
import { useSettings } from '../settings'

// Under each AI answer: how many of the packets and filters it cites hold when
// run on the capture. The heading talks about the citations, never about the
// diagnosis: a wrong conclusion can cite packets that do exist.
export default function EvidenceCheckNote({ check }: { check: EvidenceCheck }) {
  const { t } = useSettings()
  const confirmed = check.marks.filter((mark) => mark.status === 'ok').length
  return (
    <div className={`evidence-check ${check.confidence}`}>
      <p>
        <strong>{t(`investigation.check.confidence.${check.confidence}`)}</strong>{' '}
        {check.marks.length > 0 && t('investigation.check.confirmed', { ok: confirmed, total: check.marks.length })}
      </p>
      {check.reasons.length > 0 && (
        <ul>
          {check.reasons.map((reason) => (
            <li key={reason.code}>{t(`investigation.check.reason.${reason.code}`, { n: reason.n })}</li>
          ))}
        </ul>
      )}
      <p className="evidence-check-scope">{t('investigation.check.scope')}</p>
    </div>
  )
}
