import { useEffect, useState } from 'react'
import { fetchUpdateStatus } from '../api'
import { useSettings } from '../settings'
import { releaseToAnnounce, SKIPPED_KEY, type UpdateStatus } from '../updateNotice'

function readSkipped(): string | null {
  try {
    return localStorage.getItem(SKIPPED_KEY)
  } catch {
    return null
  }
}

// Says that a newer release exists and how to install it. It never installs
// anything: the app runs in a read-only container without access to Docker.
export default function UpdateNotice() {
  const { t } = useSettings()
  const [status, setStatus] = useState<UpdateStatus | null>(null)
  const [skipped, setSkipped] = useState(readSkipped)

  useEffect(() => {
    const abort = new AbortController()
    // Without internet, or with an older backend, there is just no notice.
    fetchUpdateStatus(abort.signal).then(setStatus).catch(() => undefined)
    return () => abort.abort()
  }, [])

  const release = releaseToAnnounce(status, skipped)
  if (!release) return null

  const skip = () => {
    try {
      localStorage.setItem(SKIPPED_KEY, release.version)
    } catch {
      /* storage blocked: hidden until the page is loaded again */
    }
    setSkipped(release.version)
  }

  return (
    <div className="update-notice" role="status">
      <div className="update-line">
        <span>
          <strong>{t('update.title', { version: release.version })}</strong>{' '}
          {t('update.current', { current: status?.current ?? '' })}
        </span>
        <span className="update-actions">
          <a href={release.url} target="_blank" rel="noopener noreferrer">{t('update.get')}</a>
          <button type="button" onClick={skip}>{t('update.skip')}</button>
        </span>
      </div>
      <details>
        <summary>{t('update.how')}</summary>
        <ol>
          <li>{t('update.stop')}</li>
          <li>{t('update.unpack')}</li>
          <li>{t('update.env')}</li>
          <li>{t('update.start')}</li>
        </ol>
        <p>{t('update.git')}</p>
        <p>{t('update.kept')}</p>
        <p>{t('update.off')}</p>
      </details>
    </div>
  )
}
