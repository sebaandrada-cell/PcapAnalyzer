import { useRef } from 'react'
import { useSettings } from '../settings'

interface Props {
  keylog: File | null
  disabled: boolean
  onChange: (file: File | null) => void
}

// Optional SSLKEYLOGFILE: tshark decrypts the HTTPS sessions it covers, here.
export default function TlsKeylogPicker({ keylog, disabled, onChange }: Props) {
  const { t } = useSettings()
  const inputRef = useRef<HTMLInputElement>(null)
  return (
    <details className="capture-guide tls-keylog" open={keylog ? true : undefined}>
      <summary>{keylog ? t('tlsKeylog.summaryActive', { name: keylog.name }) : t('tlsKeylog.summary')}</summary>
      <p className="capture-guide-intro">{t('tlsKeylog.intro')}</p>
      <div className="decode-as-row">
        <button type="button" className="chip small" disabled={disabled} onClick={() => inputRef.current?.click()}>
          {keylog ? t('tlsKeylog.change') : t('tlsKeylog.choose')}
        </button>
        {keylog && (
          <>
            <span>{keylog.name}</span>
            <button type="button" className="chip small" disabled={disabled} onClick={() => onChange(null)}>
              {t('tlsKeylog.remove')}
            </button>
          </>
        )}
        <input
          ref={inputRef}
          type="file"
          accept=".log,.txt,.keys,text/plain"
          hidden
          disabled={disabled}
          onChange={(event) => {
            onChange(event.target.files?.[0] ?? null)
            event.target.value = ''
          }}
        />
      </div>
      <p className="capture-guide-intro">{t('tlsKeylog.howto')}</p>
      <p className="capture-guide-intro">{t('tlsKeylog.privacy')}</p>
    </details>
  )
}
