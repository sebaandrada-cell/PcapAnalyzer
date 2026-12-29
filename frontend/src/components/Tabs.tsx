import type { KeyboardEvent, ReactNode } from 'react'
import { nextTab, panelId, tabId } from '../tabs'

export interface TabItem<K extends string> {
  key: K
  label: ReactNode
  /** Full name when the visible label carries a bare count. */
  ariaLabel?: string
}

interface Props<K extends string> {
  /** Prefix of the DOM ids that tie each tab to its panel. */
  id: string
  label: string
  tabs: readonly TabItem<K>[]
  value: K
  onChange: (key: K) => void
}

/** A row of tabs (WAI-ARIA tabs pattern: one Tab stop, arrows move and select). */
export default function Tabs<K extends string>({ id, label, tabs, value, onChange }: Props<K>) {
  const onKeyDown = (event: KeyboardEvent) => {
    const next = nextTab(event.key, tabs.map((tab) => tab.key), value)
    if (next === null) return
    event.preventDefault()
    onChange(next)
    document.getElementById(tabId(id, next))?.focus()
  }
  return (
    <div className="tab-list" role="tablist" aria-label={label} onKeyDown={onKeyDown}>
      {tabs.map((tab) => (
        <button
          key={tab.key}
          type="button"
          role="tab"
          id={tabId(id, tab.key)}
          aria-controls={panelId(id, tab.key)}
          aria-selected={tab.key === value}
          aria-label={tab.ariaLabel}
          tabIndex={tab.key === value ? 0 : -1}
          className="tab"
          onClick={() => onChange(tab.key)}
        >
          {tab.label}
        </button>
      ))}
    </div>
  )
}

/** Panel of one tab. Hidden, not unmounted: what was typed or loaded there stays. */
export function TabPanel({ id, tab, active, children }: { id: string; tab: string; active: boolean; children: ReactNode }) {
  return (
    <div role="tabpanel" id={panelId(id, tab)} aria-labelledby={tabId(id, tab)} hidden={!active} className="tab-panel">
      {children}
    </div>
  )
}
