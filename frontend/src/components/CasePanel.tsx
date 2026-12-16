import { useCallback, useEffect, useState } from 'react'
import type { AnalysisResult } from '../api'
import {
  baselineStore, caseStore, clientKey, newBaseline, newCase, storageAvailable, withAnalysis, withNotes, withText,
  type BaselineRecord, type CaseRecord,
} from '../cases'
import { useSettings } from '../settings'

interface Props {
  result: AnalysisResult
  /** Compare the current analysis against a saved baseline. */
  onCompareBaseline: (baseline: AnalysisResult) => void
}

const CURRENT_KEY = 'pcap.currentCase'

function rememberedCase(): string {
  try {
    return sessionStorage.getItem(CURRENT_KEY) ?? ''
  } catch {
    return ''
  }
}

/** Save the analysis to a case or as a client's baseline, in this browser. */
export default function CasePanel({ result, onCompareBaseline }: Props) {
  const { t, lang } = useSettings()
  const [cases, setCases] = useState<CaseRecord[]>([])
  const [baselines, setBaselines] = useState<BaselineRecord[]>([])
  const [caseId, setCaseId] = useState<string>(rememberedCase)
  const [newName, setNewName] = useState('')
  const [newClient, setNewClient] = useState('')
  const [textLabel, setTextLabel] = useState('')
  const [textBody, setTextBody] = useState('')
  const [notes, setNotes] = useState<string | null>(null)
  const [baselineClient, setBaselineClient] = useState('')
  const [status, setStatus] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const available = storageAvailable()

  const reload = useCallback(async () => {
    try {
      const [loadedCases, loadedBaselines] = await Promise.all([caseStore.list(), baselineStore.list()])
      setCases(loadedCases)
      setBaselines(loadedBaselines)
    } catch {
      setError(t('cases.storageError'))
    }
  }, [t])

  useEffect(() => {
    if (available) void reload()
  }, [available, reload])

  const current = cases.find((c) => c.id === caseId) ?? null
  useEffect(() => {
    setNotes(null)
    try {
      sessionStorage.setItem(CURRENT_KEY, caseId)
    } catch {
      /* storage blocked */
    }
  }, [caseId])
  useEffect(() => {
    if (current && !baselineClient) setBaselineClient(current.client)
  }, [current, baselineClient])

  const save = async (record: CaseRecord, message: string) => {
    setError(null)
    try {
      await caseStore.put(record)
      setCaseId(record.id)
      setStatus(message)
      await reload()
    } catch {
      setError(t('cases.saveError'))
    }
  }

  if (!available) {
    return (
      <section className="card case-card" aria-labelledby="case-title">
        <h2 id="case-title" className="card-title">{t('cases.title')}</h2>
        <p className="card-sub">{t('cases.unavailable')}</p>
      </section>
    )
  }

  const create = () => {
    const record = newCase(newName, newClient, Date.now())
    setNewName('')
    setNewClient('')
    void save(withAnalysis(record, result, Date.now()), t('cases.savedAnalysis', { name: record.name }))
  }

  const fmt = (epoch: number) => new Date(epoch).toLocaleString(lang)
  const matchingBaseline = baselines.find((b) => b.key === clientKey(baselineClient)) ?? null

  return (
    <section className="card case-card" aria-labelledby="case-title">
      <h2 id="case-title" className="card-title">{t('cases.title')}</h2>
      <p className="card-sub">{t('cases.intro')}</p>

      <div className="case-grid">
        <div>
          <h3 className="case-sub">{t('cases.caseHeading')}</h3>
          <label className="case-field">
            {t('cases.pick')}
            <select value={current ? current.id : ''} onChange={(event) => setCaseId(event.target.value)}>
              <option value="">{t('cases.pickNew')}</option>
              {cases.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.client ? `${c.client} · ${c.name}` : c.name}
                </option>
              ))}
            </select>
          </label>
          {!current ? (
            <div className="case-new">
              <input value={newName} onChange={(e) => setNewName(e.target.value)} placeholder={t('cases.namePlaceholder')}
                aria-label={t('cases.name')} maxLength={120} />
              <input value={newClient} onChange={(e) => setNewClient(e.target.value)} placeholder={t('cases.clientPlaceholder')}
                aria-label={t('cases.client')} maxLength={120} />
              <button type="button" className="chip small" disabled={!newName.trim()} onClick={create}>
                {t('cases.create')}
              </button>
            </div>
          ) : (
            <>
              <p className="case-meta">
                {t('cases.meta', { count: current.items.length, updated: fmt(current.updatedAt) })}
              </p>
              <button
                type="button"
                className="chip small"
                onClick={() => void save(withAnalysis(current, result, Date.now()), t('cases.savedAnalysis', { name: current.name }))}
              >
                {t('cases.addAnalysis')}
              </button>
              <label className="case-field">
                {t('cases.notes')}
                <textarea
                  rows={3}
                  value={notes ?? current.notes}
                  onChange={(e) => setNotes(e.target.value)}
                  onBlur={() => {
                    if (notes !== null && notes !== current.notes) {
                      void save(withNotes(current, notes, Date.now()), t('cases.savedNotes'))
                    }
                  }}
                  placeholder={t('cases.notesPlaceholder')}
                />
              </label>
              <details className="case-text">
                <summary>{t('cases.addText')}</summary>
                <div className="case-text-body">
                <input value={textLabel} onChange={(e) => setTextLabel(e.target.value)}
                  placeholder={t('cases.textLabelPlaceholder')} aria-label={t('cases.textLabel')} maxLength={120} />
                <textarea rows={4} value={textBody} onChange={(e) => setTextBody(e.target.value)}
                  placeholder={t('cases.textPlaceholder')} spellCheck={false} />
                <button
                  type="button"
                  className="chip small"
                  disabled={!textBody.trim()}
                  onClick={() => {
                    const record = withText(current, textLabel || t('cases.textDefault'), textBody, Date.now())
                    setTextLabel('')
                    setTextBody('')
                    void save(record, t('cases.savedText'))
                  }}
                >
                  {t('cases.saveText')}
                </button>
                </div>
              </details>
            </>
          )}
        </div>

        <div>
          <h3 className="case-sub">{t('cases.baselineHeading')}</h3>
          <p className="case-meta">{t('cases.baselineIntro')}</p>
          <label className="case-field">
            {t('cases.client')}
            <input list="baseline-clients" value={baselineClient} onChange={(e) => setBaselineClient(e.target.value)}
              placeholder={t('cases.clientPlaceholder')} maxLength={120} />
            <datalist id="baseline-clients">
              {baselines.map((b) => <option key={b.key} value={b.client} />)}
            </datalist>
          </label>
          {matchingBaseline && (
            <p className="case-meta">
              {t('cases.baselineFound', { label: matchingBaseline.label, saved: fmt(matchingBaseline.savedAt) })}
            </p>
          )}
          <div className="case-buttons">
            <button
              type="button"
              className="chip small"
              disabled={!matchingBaseline}
              onClick={() => matchingBaseline && onCompareBaseline(matchingBaseline.analysis)}
            >
              {t('cases.compareBaseline')}
            </button>
            <button
              type="button"
              className="chip small"
              disabled={!baselineClient.trim()}
              onClick={async () => {
                setError(null)
                try {
                  const baseline = newBaseline(baselineClient, result, Date.now())
                  await baselineStore.put(baseline)
                  setStatus(t(matchingBaseline ? 'cases.baselineReplaced' : 'cases.baselineSaved', { client: baseline.client }))
                  await reload()
                } catch {
                  setError(t('cases.saveError'))
                }
              }}
            >
              {t(matchingBaseline ? 'cases.replaceBaseline' : 'cases.saveBaseline')}
            </button>
          </div>
        </div>
      </div>
      {status && <p className="case-status" role="status">{status}</p>}
      {error && <p className="export-error" role="alert">{error}</p>}
    </section>
  )
}
