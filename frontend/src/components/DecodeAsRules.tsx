import { DECODE_AS_PROTOCOLS, EMPTY_DRAFT, MAX_DECODE_AS_RULES, protocolLabel, type DecodeLayer, type DecodeRuleDraft } from '../decodeAs'
import { useSettings } from '../settings'

interface Props {
  drafts: DecodeRuleDraft[]
  problems: ('port' | 'duplicate' | null)[]
  disabled: boolean
  onChange: (drafts: DecodeRuleDraft[]) => void
}

// "Decode As" before uploading: a service on a port Wireshark does not know.
export default function DecodeAsRules({ drafts, problems, disabled, onChange }: Props) {
  const { t } = useSettings()
  const update = (index: number, patch: Partial<DecodeRuleDraft>) =>
    onChange(
      drafts.map((draft, i) => {
        if (i !== index) return draft
        const next = { ...draft, ...patch }
        // Keep a protocol that exists over the chosen transport.
        if (!DECODE_AS_PROTOCOLS[next.layer].includes(next.proto)) next.proto = DECODE_AS_PROTOCOLS[next.layer][0]
        return next
      }),
    )
  const typed = drafts.filter((d) => d.port.trim()).length
  const active = drafts.filter((d, i) => d.port.trim() && !problems[i]).length

  return (
    <details className="capture-guide decode-as" open={typed > 0 || undefined}>
      <summary>{active === 0 ? t('decodeAs.summary') : active === 1 ? t('decodeAs.summaryActiveOne') : t('decodeAs.summaryActive', { count: active })}</summary>
      <p className="capture-guide-intro">{t('decodeAs.intro')}</p>
      {drafts.map((draft, i) => (
        <div className="decode-as-row" key={i}>
          <select
            aria-label={t('decodeAs.transport')}
            value={draft.layer}
            disabled={disabled}
            onChange={(e) => update(i, { layer: e.target.value as DecodeLayer })}
          >
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
          </select>
          <input
            aria-label={t('decodeAs.port')}
            placeholder={t('decodeAs.port')}
            value={draft.port}
            disabled={disabled}
            inputMode="numeric"
            autoComplete="off"
            onChange={(e) => update(i, { port: e.target.value })}
          />
          <span aria-hidden="true">→</span>
          <select
            aria-label={t('decodeAs.protocol')}
            value={draft.proto}
            disabled={disabled}
            onChange={(e) => update(i, { proto: e.target.value })}
          >
            {DECODE_AS_PROTOCOLS[draft.layer].map((proto) => (
              <option key={proto} value={proto}>
                {protocolLabel(proto)}
              </option>
            ))}
          </select>
          <button
            type="button"
            className="chip small"
            disabled={disabled}
            aria-label={t('decodeAs.remove')}
            onClick={() => onChange(drafts.length > 1 ? drafts.filter((_, k) => k !== i) : [{ ...EMPTY_DRAFT }])}
          >
            ×
          </button>
          {problems[i] && <span className="capture-guide-invalid">{t(`decodeAs.problem.${problems[i]}`)}</span>}
        </div>
      ))}
      {drafts.length < MAX_DECODE_AS_RULES && (
        <button type="button" className="chip small" disabled={disabled} onClick={() => onChange([...drafts, { ...EMPTY_DRAFT }])}>
          {t('decodeAs.add')}
        </button>
      )}
      <p className="capture-guide-intro">{t('decodeAs.note')}</p>
    </details>
  )
}
