import { useRef, useState } from 'react'
import type { AnalysisResult } from '../api'
import { exportReport } from '../api'
import { formatBytes, formatDuration } from '../format'
import { useSettings } from '../settings'

interface Props {
  result: AnalysisResult
  diagnosis: string | null
  onReset: () => void
  /** Public demo: there is no backend to export from or capture to replace. */
  demo?: boolean
  /** Analyze another capture as the reference to compare this one with. */
  onCompare?: (file: File) => void
  comparing?: boolean
  /** Presentation mode: a clean view for a meeting or a shared screen. */
  presenting?: boolean
  onTogglePresent?: () => void
}

export default function Header({ result, diagnosis, onReset, demo = false, onCompare, comparing = false, presenting = false, onTogglePresent }: Props) {
  const { t } = useSettings()
  const { file, summary, meta } = result
  const [exporting, setExporting] = useState(false)
  const [exportError, setExportError] = useState<string | null>(null)
  const compareInput = useRef<HTMLInputElement>(null)

  const handleExport = () => {
    setExporting(true)
    setExportError(null)
    exportReport(result, diagnosis)
      .catch((err: Error) => setExportError(err.message))
      .finally(() => setExporting(false))
  }

  return (
    <div className="header">
      <div>
        <h1>{file.name}</h1>
        <div className="meta">
          {t('header.meta', {
            bytes: formatBytes(file.size_bytes),
            dur: formatDuration(summary.duration_seconds),
            ms: meta.analysis_duration_ms,
            tshark: meta.tshark_version.split('(')[0].trim(),
          })}
          {exportError && <span className="export-error"> · {exportError}</span>}
        </div>
      </div>
      <div className="actions">
        {onTogglePresent && (
          <button onClick={onTogglePresent} aria-pressed={presenting} title={t('present.hint')}>
            {t(presenting ? 'present.exit' : 'present.enter')}
          </button>
        )}
        {/* In the public demo the banner above already carries the purchase link. */}
        {!demo && !presenting && (
          <>
            <button onClick={onReset}>{t('header.analyzeAnother')}</button>
            {onCompare && (
              <>
                <button
                  onClick={() => compareInput.current?.click()}
                  disabled={comparing}
                  title={t('header.compareTitle')}
                >
                  {comparing ? t('header.comparing') : t('header.compare')}
                </button>
                <input
                  ref={compareInput}
                  type="file"
                  accept=".pcap,.pcapng,.cap,.gz,.zst"
                  hidden
                  onChange={(event) => {
                    const picked = event.target.files?.[0]
                    if (picked) onCompare(picked)
                    event.target.value = ''
                  }}
                />
              </>
            )}
            <button onClick={handleExport} disabled={exporting} title={t('header.exportTitle')}>
              {exporting ? t('header.exporting') : t('header.export')}
            </button>
          </>
        )}
      </div>
    </div>
  )
}
