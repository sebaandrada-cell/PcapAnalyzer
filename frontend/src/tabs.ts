// Ids and keyboard of the tab rows. Pure module: `node --test src/tabs.test.ts`.

export const tabId = (prefix: string, key: string): string => `${prefix}-tab-${key}`
export const panelId = (prefix: string, key: string): string => `${prefix}-panel-${key}`

/** The tab a key press leads to, or null when the key is not for the tabs. */
export function nextTab<K extends string>(key: string, tabs: readonly K[], current: K): K | null {
  if (tabs.length === 0) return null
  const at = tabs.indexOf(current)
  switch (key) {
    case 'ArrowRight': return tabs[(at + 1) % tabs.length]
    case 'ArrowLeft': return tabs[(at - 1 + tabs.length) % tabs.length]
    case 'Home': return tabs[0]
    case 'End': return tabs[tabs.length - 1]
    default: return null
  }
}
