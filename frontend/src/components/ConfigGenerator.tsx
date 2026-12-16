import { useMemo, useState } from 'react'
import { fetchConfigIntent } from '../api'
import {
  CIPHERS,
  DH_GROUPS,
  TEMPLATES,
  configNames,
  fieldsFor,
  generate,
  type FieldSpec,
  type Template,
  type Values,
} from '../configGen'
import { cleanIntent, readRequest } from '../configIntent'
import type { ConfigModel, ConfigVendor } from '../configReview'
import { useSettings } from '../settings'

interface Props {
  /** The config pasted above, if any: its interface and zone names fill the suggestions. */
  model: ConfigModel | null
}

function CopyBlock({ title, lines }: { title: string; lines: string[] }) {
  const { t } = useSettings()
  const [copied, setCopied] = useState(false)
  const text = lines.join('\n')
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1500)
    } catch {
      /* clipboard blocked: the text stays selectable */
    }
  }
  return (
    <div className="cmd-block">
      <div className="cmd-block-head">
        <span>{title}</span>
        <button type="button" className="chip small" onClick={copy}>
          {copied ? t('configReview.copied') : t('configReview.copy')}
        </button>
      </div>
      <pre className="fw-commands">{text}</pre>
    </div>
  )
}

const CHOICES: Partial<Record<FieldSpec['kind'], readonly string[]>> = {
  proto: ['tcp', 'udp'],
  protoAny: ['tcp', 'udp', 'any'],
  action: ['accept', 'deny'],
  cipher: CIPHERS,
}

/** Guided generator of FortiGate / Palo Alto configuration. Nothing is applied: it only writes text. */
export default function ConfigGenerator({ model }: Props) {
  const { t } = useSettings()
  const [vendor, setVendor] = useState<ConfigVendor>(model?.vendor ?? 'fortios')
  const [template, setTemplate] = useState<Template>('publish')
  const [values, setValues] = useState<Values>({})
  const [request, setRequest] = useState('')
  const [reading, setReading] = useState(false)
  const [readNote, setReadNote] = useState<string | null>(null)
  const names = useMemo(() => configNames(model && model.vendor === vendor ? model : null), [model, vendor])
  const fields = fieldsFor(template, vendor)
  const result = useMemo(() => generate(template, vendor, values, model), [template, vendor, values, model])
  const touched = fields.some((f) => (values[f.key] ?? '').trim() !== '')

  const readText = async () => {
    const text = request.trim()
    if (text.length < 3) return
    setReading(true)
    setReadNote(null)
    let intent = null
    try {
      const answer = await fetchConfigIntent(text, vendor, names)
      const clean = cleanIntent(answer)
      if (clean.template) {
        intent = clean
        setReadNote(t('configGen.readAi'))
      }
    } catch {
      /* no AI here: fall back to the local reader */
    }
    if (!intent) {
      intent = readRequest(text)
      setReadNote(t(intent.template ? 'configGen.readLocal' : 'configGen.readNone'))
    }
    if (intent.template) {
      setTemplate(intent.template)
      setValues(intent.values)
    }
    setReading(false)
  }

  const errorFor = (key: string) => result.errors.find((e) => e.field === key)
  const warningFor = (key: string) => result.warnings.find((w) => w.field === key)

  return (
    <details className="issue-more config-gen" id="config-generator">
      <summary>{t('configGen.title')}</summary>
      <p className="capture-guide-intro">{t('configGen.intro')}</p>

      <div className="decode-as-row" role="group" aria-label={t('configGen.vendorLabel')}>
        {(['fortios', 'panos'] as const).map((v) => (
          <button key={v} type="button" className={`chip small${vendor === v ? ' active' : ''}`} aria-pressed={vendor === v}
            onClick={() => setVendor(v)}>
            {t(`configReview.vendor.${v}`)}
          </button>
        ))}
      </div>
      {model && model.vendor === vendor && (
        <p className="fw-via">{t('configGen.usingNames', { interfaces: names.interfaces.length, zones: names.zones.length })}</p>
      )}

      <label className="config-gen-request">
        <span>{t('configGen.requestLabel')}</span>
        <textarea className="fw-textarea" rows={2} value={request} maxLength={1000}
          placeholder={t('configGen.requestPlaceholder')} onChange={(e) => setRequest(e.target.value)} />
      </label>
      <div className="decode-as-row">
        <button type="button" className="chip small" onClick={readText} disabled={reading || request.trim().length < 3}>
          {reading ? t('configGen.reading') : t('configGen.read')}
        </button>
        {readNote && <span className="fw-via">{readNote}</span>}
      </div>

      <div className="decode-as-row" role="group" aria-label={t('configGen.templateLabel')}>
        {TEMPLATES.map((tpl) => (
          <button key={tpl} type="button" className={`chip small${template === tpl ? ' active' : ''}`} aria-pressed={template === tpl}
            onClick={() => setTemplate(tpl)}>
            {t(`configGen.template.${tpl}`)}
          </button>
        ))}
      </div>

      <div className="config-gen-form">
        {fields.map((f) => {
          const id = `cg-${template}-${f.key}`
          const error = touched ? errorFor(f.key) : undefined
          const warning = warningFor(f.key)
          const list = f.kind === 'iface' ? names.interfaces : f.kind === 'zone' ? names.zones : null
          const choices = f.key === 'dh' ? DH_GROUPS : CHOICES[f.kind]
          return (
            <div key={id} className={`config-gen-field${error ? ' invalid' : ''}`}>
              <label htmlFor={id}>
                {t(`configGen.field.${f.key}`)}
                {!f.required && <span className="fw-via"> ({t('configGen.optional')})</span>}
              </label>
              {choices ? (
                <select id={id} value={values[f.key] ?? f.default ?? ''}
                  onChange={(e) => setValues({ ...values, [f.key]: e.target.value })}>
                  {choices.map((c) => <option key={c} value={c}>{c}</option>)}
                </select>
              ) : (
                <input id={id} type="text" spellCheck={false} autoComplete="off" value={values[f.key] ?? ''}
                  placeholder={f.default ?? t(`configGen.hint.${f.kind}`)} list={list && list.length ? `${id}-list` : undefined}
                  onChange={(e) => setValues({ ...values, [f.key]: e.target.value })} />
              )}
              {list && list.length > 0 && (
                <datalist id={`${id}-list`}>{list.map((n) => <option key={n} value={n} />)}</datalist>
              )}
              {error && <span className="config-gen-error">{t(`configGen.error.${error.code}`)}</span>}
              {warning && <span className="config-gen-warning">{t(`configGen.error.${warning.code}`)}</span>}
            </div>
          )
        })}
      </div>

      {touched && (
        <div className="fw-result" aria-live="polite">
          {result.errors.length > 0 && <p className="capture-guide-invalid">{t('configGen.incomplete')}</p>}
          {result.review.map((code) => <p key={code} className="fw-via">{t(`configGen.review.${code}`)}</p>)}
          {result.unknown.length > 0 && <p className="capture-guide-invalid">{t('configGen.grammar', { count: result.unknown.length })}</p>}
          <CopyBlock title={t('configGen.apply')} lines={result.apply} />
          <CopyBlock title={t('configGen.undo')} lines={result.undo} />
          <p className="capture-guide-intro">{t('configGen.never')}</p>
        </div>
      )}
    </details>
  )
}
