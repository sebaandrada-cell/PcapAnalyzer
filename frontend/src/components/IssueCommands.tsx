import { useMemo, useState } from 'react'
import type { Issue } from '../api'
import { commandVendors, issueCommands, type CmdVendor } from '../issueCommands'
import { useSettings } from '../settings'

const VENDOR_KEY = 'pcap.cmdVendor'

function storedVendor(): CmdVendor | null {
  try {
    return (localStorage.getItem(VENDOR_KEY) as CmdVendor | null) ?? null
  } catch {
    return null
  }
}

function Block({ label, lines }: { label: string; lines: string[] }) {
  const { t } = useSettings()
  const [copied, setCopied] = useState(false)
  if (lines.length === 0) return null
  const text = lines.map((line) => (line === '# reproduce' ? `# ${t('fwOutput.reproduce')}` : line)).join('\n')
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
        <span>{label}</span>
        <button type="button" className="chip small" onClick={copy}>
          {copied ? t('issueCommands.copied') : t('issueCommands.copy')}
        </button>
      </div>
      <pre className="fw-commands">{text}</pre>
    </div>
  )
}

/** Vendor CLI for an issue (apply / check / undo); nothing when there is no recipe. */
export default function IssueCommands({ issue, open }: { issue: Issue; open: boolean }) {
  const { t } = useSettings()
  const commands = useMemo(() => issueCommands(issue), [issue])
  const vendors = useMemo(() => (commands ? commandVendors(commands) : []), [commands])
  const [chosen, setChosen] = useState<CmdVendor | null>(storedVendor)
  if (!commands || vendors.length === 0) return null
  const vendor = chosen && vendors.includes(chosen) ? chosen : vendors[0]
  const set = commands.byVendor[vendor]!

  const choose = (next: CmdVendor) => {
    setChosen(next)
    try {
      localStorage.setItem(VENDOR_KEY, next)
    } catch {
      /* storage blocked: the choice lasts for this page only */
    }
  }

  return (
    <details className="issue-more" open={open}>
      <summary>{t('issueCommands.title')}</summary>
      <p className="issue-why">{t(`issueCommands.recipe.${commands.recipe}`)}</p>
      <div className="capture-guide-platforms" role="radiogroup" aria-label={t('issueCommands.title')}>
        {vendors.map((v) => (
          <button
            key={v}
            type="button"
            role="radio"
            aria-checked={vendor === v}
            className={`chip small${vendor === v ? ' active' : ''}`}
            onClick={() => choose(v)}
          >
            {t(`issueCommands.vendor.${v}`)}
          </button>
        ))}
      </div>
      <p className="capture-guide-intro">
        {set.apply.length === 0 ? t('issueCommands.onlyVerify') : t('issueCommands.intro')}
      </p>
      <Block label={t('issueCommands.verify')} lines={set.verify} />
      <Block label={t('issueCommands.apply')} lines={set.apply} />
      <Block label={t('issueCommands.undo')} lines={set.undo} />
    </details>
  )
}
