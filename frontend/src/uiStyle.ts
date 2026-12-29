// The two looks of the interface. The minimalist one shows the same report with
// no boxes and with the secondary sections folded into one line each: nothing is
// left out, only closed. Pure module: `node --test src/uiStyle.test.ts`.

export const UI_STYLES = ['full', 'minimal'] as const
export type UiStyle = (typeof UI_STYLES)[number]

/** The stored choice, or the full look when there is none. */
export function pickUiStyle(stored: string | null): UiStyle {
  return stored === 'minimal' ? 'minimal' : 'full'
}

/** Which folds are open: every one or none, except the ones changed by hand. */
export interface FoldState {
  all: boolean
  changed: ReadonlySet<string>
}

export const ALL_CLOSED: FoldState = { all: false, changed: new Set() }
export const ALL_OPEN: FoldState = { all: true, changed: new Set() }

export function isOpen(state: FoldState, id: string): boolean {
  return state.all !== state.changed.has(id)
}

export function toggled(state: FoldState, id: string): FoldState {
  const changed = new Set(state.changed)
  if (!changed.delete(id)) changed.add(id)
  return { ...state, changed }
}

/** Open these, whatever they were; the rest stay as they are. */
export function opened(state: FoldState, ids: readonly string[]): FoldState {
  return ids.reduce((next, id) => (isOpen(next, id) ? next : toggled(next, id)), state)
}
