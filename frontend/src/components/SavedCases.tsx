import { useCallback, useEffect, useRef, useState } from 'react'
import type { AnalysisResult } from '../api'
import {
  MAX_IMPORT_CHARS, baselineStore, caseFileName, caseStore, exportCase, importCase, storageAvailable, withoutItem,
  type BaselineRecord, type CaseRecord,
} from '../cases'
import { downloadText } from '../exportDom'
import { useSettings } from '../settings'

interface Props {
  /** Open a saved analysis in the dashboard. */
  onOpen: (analysis: AnalysisResult) => void
}

/** Cases and baselines kept in this browser, on the upload screen. */
export default function SavedCases({ onOpen }: Props) {
  const { t, lang } = useSettings()
  const [cases, setCases] = useState<CaseRecord[]>([])
  const [baselines, setBaselines] = useState<BaselineRecord[]>([])
  const [confirm, setConfirm] = useState<string | null>(null)
  const [message, setMessage] = useState<string | null>(null)
  const fileRef = useRef<HTMLInputElement>(null)
  const available = storageAvailable()

  const reload = useCallback(async () => {
    try {
      const [loadedCases, loadedBaselines] = await Promise.all([caseStore.list(), baselineStore.list()])
      setCases(loadedCases)
      setBaselines(loadedBaselines)
    } catch {
      setMessage(t('cases.storageError'))
    }
  }, [t])

  useEffect(() => {
    if (available) void reload()
  }, [available, reload])

  if (!available) return null
  const fmt = (epoch: number) => new Date(epoch).toLocaleString(lang)

  const remove = async (id: string) => {
    if (confirm !== id) {
      setConfirm(id)
      return
    }
    setConfirm(null)
    await caseStore.remove(id).catch(() => setMessage(t('cases.saveError')))
    await reload()
  }

  return (
    <details className="capture-guide saved-cases" id="saved-cases" open>
      <summary>{t('cases.savedSummary', { count: cases.length })}</summary>
      <p className="capture-guide-intro">{t('cases.savedIntro')}</p>
      <div className="decode-as-row">
        <button type="button" className="chip small" onClick={() => fileRef.current?.click()}>
          {t('cases.import')}
        </button>
        <input
          ref={fileRef}
          type="file"
          accept=".json,application/json"
          hidden
          onChange={async (event) => {
            const file = event.target.files?.[0]
            event.target.value = ''
            if (!file) return
            if (file.size > MAX_IMPORT_CHARS) {
              setMessage(t('cases.importBad'))
              return
            }
            const record = importCase(await file.text(), Date.now())
            if (!record) {
              setMessage(t('cases.importBad'))
              return
            }
            try {
              await caseStore.put(record)
              setMessage(t('cases.imported', { name: record.name }))
              await reload()
            } catch {
              setMessage(t('cases.saveError'))
            }
          }}
        />
      </div>
      {message && <p className="case-status" role="status">{message}</p>}
      {cases.length === 0 && <p className="capture-guide-intro">{t('cases.none')}</p>}
      {cases.map((record) => (
        <details key={record.id} className="saved-case">
          <summary>
            <strong>{record.client ? `${record.client} · ${record.name}` : record.name}</strong>{' '}
            <span className="case-meta">{t('cases.meta', { count: record.items.length, updated: fmt(record.updatedAt) })}</span>
          </summary>
          {record.notes && <p className="saved-case-notes">{record.notes}</p>}
          <ul className="saved-case-items">
            {record.items.map((item) => (
              <li key={item.id}>
                {item.kind === 'analysis' ? (
                  <>
                    <span className="issue-family">{t('cases.kindAnalysis')}</span>
                    {item.label} · {fmt(item.savedAt)} ·{' '}
                    {t('cases.issueCount', { count: item.analysis.issues.length })}{' '}
                    <button type="button" className="link" onClick={() => onOpen(item.analysis)}>
                      {t('cases.open')}
                    </button>
                  </>
                ) : (
                  <details>
                    <summary>
                      <span className="issue-family">{t('cases.kindText')}</span>
                      {item.label} · {fmt(item.savedAt)}
                    </summary>
                    <pre className="saved-case-text">{item.text}</pre>
                  </details>
                )}{' '}
                <button
                  type="button"
                  className="link"
                  onClick={async () => {
                    await caseStore.put(withoutItem(record, item.id, Date.now())).catch(() => setMessage(t('cases.saveError')))
                    await reload()
                  }}
                >
                  {t('cases.removeItem')}
                </button>
              </li>
            ))}
          </ul>
          <div className="case-buttons">
            <button type="button" className="chip small"
              onClick={() => downloadText(exportCase(record), caseFileName(record), 'application/json')}>
              {t('cases.export')}
            </button>
            <button type="button" className={`chip small${confirm === record.id ? ' danger' : ''}`} onClick={() => void remove(record.id)}>
              {confirm === record.id ? t('cases.deleteConfirm') : t('cases.delete')}
            </button>
          </div>
        </details>
      ))}
      {baselines.length > 0 && (
        <>
          <h3 className="case-sub">{t('cases.baselinesTitle')}</h3>
          <ul className="saved-case-items">
            {baselines.map((baseline) => (
              <li key={baseline.key}>
                <strong>{baseline.client}</strong> · {baseline.label} · {fmt(baseline.savedAt)}{' '}
                <button type="button" className="link" onClick={() => onOpen(baseline.analysis)}>
                  {t('cases.open')}
                </button>{' '}
                <button
                  type="button"
                  className="link"
                  onClick={async () => {
                    const id = `baseline:${baseline.key}`
                    if (confirm !== id) {
                      setConfirm(id)
                      return
                    }
                    setConfirm(null)
                    await baselineStore.remove(baseline.key).catch(() => setMessage(t('cases.saveError')))
                    await reload()
                  }}
                >
                  {confirm === `baseline:${baseline.key}` ? t('cases.deleteConfirm') : t('cases.removeItem')}
                </button>
              </li>
            ))}
          </ul>
        </>
      )}
    </details>
  )
}
