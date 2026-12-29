import { useMemo, useState } from 'react'
import { buildCapturePlan, CAPTURE_PLATFORMS, type CapturePlatform } from '../captureGuide'
import { useSettings } from '../settings'

const TIPS = ['before', 'both', 'short', 'time', 'sensitive']

function guessPlatform(): CapturePlatform {
  const ua = typeof navigator === 'undefined' ? '' : navigator.userAgent
  if (/Windows/i.test(ua)) return 'windows'
  if (/Mac OS X|Macintosh/i.test(ua)) return 'macos'
  return 'linux'
}

/** Shown by the "how to capture" button of the upload screen; hidden, it keeps what was typed. */
export default function CaptureGuide({ id, open }: { id: string; open: boolean }) {
  const { t } = useSettings()
  const [platform, setPlatform] = useState<CapturePlatform>(guessPlatform)
  const [iface, setIface] = useState('')
  const [host, setHost] = useState('')
  const [port, setPort] = useState('')
  const [copied, setCopied] = useState<number | null>(null)

  const plan = useMemo(() => buildCapturePlan({ platform, iface, host, port }), [platform, iface, host, port])

  const copy = async (index: number, text: string) => {
    try {
      await navigator.clipboard.writeText(text)
      setCopied(index)
      window.setTimeout(() => setCopied((c) => (c === index ? null : c)), 1500)
    } catch {
      /* clipboard blocked: the command stays selectable */
    }
  }

  return (
    <section className="capture-guide" id={id} hidden={!open} aria-labelledby={`${id}-title`}>
      <h2 id={`${id}-title`}>{t('captureGuide.summary')}</h2>
      <p className="capture-guide-intro">{t('captureGuide.intro')}</p>

      <div className="capture-guide-platforms" role="radiogroup" aria-label={t('captureGuide.platformLabel')}>
        {CAPTURE_PLATFORMS.map((p) => (
          <button
            key={p}
            type="button"
            role="radio"
            aria-checked={platform === p}
            className={`chip small${platform === p ? ' active' : ''}`}
            onClick={() => setPlatform(p)}
          >
            {t(`captureGuide.platform.${p}`)}
          </button>
        ))}
      </div>

      <div className="capture-guide-fields">
        {platform !== 'windows' && (
          <label>
            {t('captureGuide.iface')}
            <input
              value={iface}
              onChange={(e) => setIface(e.target.value)}
              placeholder={t('captureGuide.ifaceDefault', { iface: plan.iface })}
              spellCheck={false}
              autoComplete="off"
            />
          </label>
        )}
        <label>
          {t('captureGuide.host')}
          <input
            value={host}
            onChange={(e) => setHost(e.target.value)}
            placeholder={t('captureGuide.optional')}
            spellCheck={false}
            autoComplete="off"
          />
        </label>
        <label>
          {t('captureGuide.port')}
          <input
            value={port}
            onChange={(e) => setPort(e.target.value)}
            placeholder={t('captureGuide.optional')}
            inputMode="numeric"
            autoComplete="off"
          />
        </label>
      </div>

      {plan.invalid.length > 0 && (
        <p className="capture-guide-invalid">
          {t('captureGuide.invalid', {
            fields: plan.invalid.map((f) => t(`captureGuide.field.${f}`)).join(', '),
          })}
        </p>
      )}

      <ol className="capture-guide-steps">
        {plan.steps.map((step, i) => (
          <li key={`${platform}-${step.label}`}>
            <span>{t(`captureGuide.step.${step.label}`)}</span>
            {step.command && (
              <div className="capture-guide-cmd">
                <code>{step.command}</code>
                <button type="button" className="chip small" onClick={() => copy(i, step.command)}>
                  {copied === i ? t('captureGuide.copied') : t('captureGuide.copy')}
                </button>
              </div>
            )}
          </li>
        ))}
      </ol>

      <h3>{t('captureGuide.tipsTitle')}</h3>
      <ul className="capture-guide-tips">
        {TIPS.map((tip) => (
          <li key={tip}>{t(`captureGuide.tips.${tip}`)}</li>
        ))}
      </ul>
    </section>
  )
}
