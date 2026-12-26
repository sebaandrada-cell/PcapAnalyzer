import { useState } from 'react'
import { anonymizeCapture } from '../api'
import { downloadBlob } from '../exportDom'
import { useSettings } from '../settings'

interface Props {
  /** The analysed capture; null for a saved analysis, which has no file behind it. */
  file: File | null
  demo: boolean
}

// First block of the export menu: a copy of the capture itself that can be shared.
export default function AnonymizedExport({ file, demo }: Props) {
  const { t, lang } = useSettings()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [done, setDone] = useState<string | null>(null)

  const download = async () => {
    if (!file) return
    setBusy(true)
    setError(null)
    setDone(null)
    try {
      const copy = await anonymizeCapture(file)
      // The original name is left out on purpose: it often names the customer.
      downloadBlob(copy.blob, `${t('exportMenu.anonFile')}.pcapng`)
      const count = (n: number) => n.toLocaleString(lang === 'en' ? 'en-US' : 'es-ES')
      setDone([
        t('exportMenu.anonDone', { packets: count(copy.packets) }),
        copy.blanked > 0 ? t('exportMenu.anonBlanked', { count: count(copy.blanked) }) : '',
      ].join(' ').trim())
    } catch (err) {
      setError(t('exportMenu.failed', { error: err instanceof Error ? err.message : String(err) }))
    } finally {
      setBusy(false)
    }
  }

  return (
    <section className="export-anon" aria-labelledby="export-anon-title">
      <h3 id="export-anon-title">{t('exportMenu.anonTitle')}</h3>
      <p>{t('exportMenu.anonIntro')}</p>
      {file ? (
        <>
          <p>{t('exportMenu.anonVisible')}</p>
          <button type="button" className="chip small" onClick={download} disabled={busy}>
            {busy ? t('exportMenu.working') : t('exportMenu.anonButton')}
          </button>
        </>
      ) : (
        <p className="export-hint">{t(demo ? 'exportMenu.anonDemo' : 'exportMenu.anonNoFile')}</p>
      )}
      <p role="status" className="export-hint">{done}</p>
      {error && <p className="export-error" role="alert">{error}</p>}
    </section>
  )
}
