import { useEffect, useState } from 'react'
import { fetchAiVisibility, type AiVisibility } from '../api'
import { useSettings } from '../settings'

const ALWAYS = ['summary', 'digests', 'headers', 'names', 'paths', 'pseudonyms']
const NEVER = ['streams', 'queries', 'secrets', 'commands', 'wifi', 'comments', 'people', 'oracle']
const WITH_CONTENT = ['streams', 'fields', 'masked']

function Codes({ items }: { items: string[] }) {
  return (
    <p className="ai-visibility-codes">
      {items.map((item) => (
        <code key={item}>{item}</code>
      ))}
    </p>
  )
}

// "What does the AI see?": the plain-words promise, then the exact lists the
// backend enforces (fetched, so the page cannot drift from the code).
export default function AiVisibilityPanel({ contentAllowed, demo }: { contentAllowed: boolean; demo: boolean }) {
  const { t } = useSettings()
  const [lists, setLists] = useState<AiVisibility | null>(null)
  const [open, setOpen] = useState(false)

  useEffect(() => {
    if (!open || demo || lists) return
    const controller = new AbortController()
    fetchAiVisibility(controller.signal).then(setLists).catch(() => undefined)
    return () => controller.abort()
  }, [open, demo, lists])

  return (
    <details className="capture-guide ai-visibility" onToggle={(e) => setOpen((e.target as HTMLDetailsElement).open)}>
      <summary>{t('aiVisibility.summary')}</summary>
      <p className="capture-guide-intro">{t('aiVisibility.intro')}</p>
      <p className="ai-visibility-state">
        {contentAllowed ? t('aiVisibility.stateOn') : t('aiVisibility.stateOff')}
      </p>

      <h3>{t('aiVisibility.alwaysTitle')}</h3>
      <ul className="capture-guide-tips">
        {ALWAYS.map((key) => (
          <li key={key}>{t(`aiVisibility.always.${key}`)}</li>
        ))}
      </ul>

      <h3>{t('aiVisibility.neverTitle')}</h3>
      <ul className="capture-guide-tips">
        {NEVER.map((key) => (
          <li key={key}>{t(`aiVisibility.never.${key}`)}</li>
        ))}
      </ul>

      <h3>{t('aiVisibility.withContentTitle')}</h3>
      <ul className="capture-guide-tips">
        {WITH_CONTENT.map((key) => (
          <li key={key}>{t(`aiVisibility.withContent.${key}`)}</li>
        ))}
      </ul>

      <p className="capture-guide-intro">{t('aiVisibility.where')}</p>

      {lists && (
        <details className="ai-visibility-lists">
          <summary>{t('aiVisibility.exactTitle')}</summary>
          <h3>{t('aiVisibility.exact.headers')}</h3>
          <Codes items={lists.header_prefixes} />
          <h3>{t('aiVisibility.exact.filters')}</h3>
          <Codes items={lists.filter_prefixes} />
          <h3>{t('aiVisibility.exact.content')}</h3>
          <Codes items={lists.content_fields} />
          {lists.field_by_field_protocols && lists.field_by_field_protocols.length > 0 && (
            <>
              <h3>{t('aiVisibility.exact.fieldByField')}</h3>
              <Codes items={lists.field_by_field_protocols} />
            </>
          )}
          <h3>{t('aiVisibility.exact.queries')}</h3>
          <Codes items={lists.query_hidden_fields} />
          {lists.info_protocols && lists.info_protocols.length > 0 && (
            <>
              <h3>{t('aiVisibility.exact.infoShown')}</h3>
              <Codes items={lists.info_protocols} />
            </>
          )}
          <h3>{t('aiVisibility.exact.info')}</h3>
          <Codes items={[...lists.hidden_info_protocols, ...(lists.hidden_info_values ?? []).map((v) => `${v}=`)]} />
          <h3>{t('aiVisibility.exact.masked')}</h3>
          <Codes items={[...lists.masked_headers, ...lists.masked_parameters.map((p) => `${p}=`), ...lists.masked_schemes]} />
        </details>
      )}
    </details>
  )
}
