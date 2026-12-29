// When the packets of each kind of issue were seen. Pure module: `node --test src/heatmap.test.ts`.
import type { Issue, Severity } from './api.ts'
import { commonTitle, groupIssues } from './issueGuide.ts'

/** Rows shown before asking for the rest. */
export const FIRST_ROWS = 10
/** Filters joined when a cell is opened, so the expression stays usable. */
const MAX_FILTERS = 8

export interface HeatRow {
  type: string
  severity: Severity
  title: string
  /** Issues of this type that can be placed in time. */
  issues: Issue[]
  /** Packets per column. */
  cells: number[]
  /** Highest cell: the shade is relative to its own row. */
  max: number
}

export interface Heatmap {
  rows: HeatRow[]
  columns: number
  /** Seconds per column. */
  step: number
  /** Issues without a packet filter: there is nothing to place. */
  untimed: number
}

const titleOf = (issue: Issue, lang: 'es' | 'en') => (lang === 'en' && issue.title_en) || issue.title

/** `merge` backend slices become one column (narrow screens). Null when there is nothing to compare. */
export function buildHeatmap(issues: readonly Issue[], merge: number, lang: 'es' | 'en'): Heatmap | null {
  const timed = issues.filter((i) => (i.proof?.slots?.length ?? 0) > 0 && i.proof?.slot_s)
  if (!timed.length) return null
  const slices = Math.max(...timed.map((i) => i.proof?.slots?.length ?? 0))
  const columns = Math.ceil(slices / merge)
  const rows = groupIssues(timed).map((group): HeatRow => {
    const cells = new Array<number>(columns).fill(0)
    for (const issue of group.issues) issue.proof?.slots?.forEach((n, i) => { cells[Math.floor(i / merge)] += n })
    const titles = group.issues.map((issue) => titleOf(issue, lang))
    return { type: group.type, severity: group.severity, issues: group.issues, cells, max: Math.max(...cells),
      title: commonTitle(titles) ?? titles[0] }
  })
  // Everything in one instant (or a single column): the list says it better.
  const busy = new Set(rows.flatMap((row) => row.cells.flatMap((n, i) => (n > 0 ? [i] : []))))
  if (busy.size < 2) return null
  return { rows, columns, step: (timed[0].proof?.slot_s ?? 0) * merge, untimed: issues.length - timed.length }
}

/** Shade 0 (nothing) to 4 (as many as its row ever has). */
export const shade = (n: number, max: number): number => (n <= 0 || max <= 0 ? 0 : Math.max(1, Math.ceil((n / max) * 4)))

/** The column where most kinds of issue have packets, if at least two do. */
export function busiestColumn(map: Heatmap): { column: number; rows: HeatRow[] } | null {
  let best: { column: number; rows: HeatRow[] } | null = null
  for (let column = 0; column < map.columns; column++) {
    const rows = map.rows.filter((row) => row.cells[column] > 0)
    if (rows.length > (best?.rows.length ?? 1)) best = { column, rows }
  }
  return best
}

/** The packets counted in one cell. */
export function cellFilter(row: HeatRow, column: number, step: number, merge: number): string {
  const inside = row.issues.filter((issue) =>
    issue.proof?.slots?.slice(column * merge, (column + 1) * merge).some((n) => n > 0))
  const filters = [...new Set(inside.map((issue) => issue.proof?.filter ?? ''))].slice(0, MAX_FILTERS)
  const what = filters.map((f) => `(${f})`).join(' || ')
  const from = (column * step).toFixed(6)
  const to = ((column + 1) * step).toFixed(6)
  return `(${what}) && frame.time_relative >= ${from} && frame.time_relative < ${to}`
}
