import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { Issue, Severity } from './api.ts'
import { buildHeatmap, busiestColumn, cellFilter, shade } from './heatmap.ts'

const issue = (type: string, slots: number[], severity: Severity = 'warning', filter = `f.${type}`): Issue => ({
  id: `${type}-${slots}`, type, severity, title: `Aviso ${type}`, title_en: `Issue ${type}`, detail: '', conversation: null, evidence: {},
  proof: { filter, frames: 1, first_frame: 1, last_frame: 1, partial: false, command: '', slots, slot_s: 2 },
})

test('one row per type, packets added up', () => {
  const map = buildHeatmap([issue('a', [1, 0, 0, 2]), issue('b', [0, 0, 0, 5]), issue('a', [3, 0, 0, 0], 'critical')], 1, 'en')
  assert.ok(map)
  assert.deepEqual(map.rows.map((r) => [r.title, r.severity, r.cells, r.max]),
    [['Issue a', 'critical', [4, 0, 0, 2], 4], ['Issue b', 'warning', [0, 0, 0, 5], 5]])
  assert.deepEqual([map.columns, map.step, map.untimed], [4, 2, 0])
})

test('slices merge on narrow screens', () => {
  const map = buildHeatmap([issue('a', [1, 2, 0, 0, 4])], 2, 'es')
  assert.deepEqual(map?.rows[0].cells, [3, 0, 4])
  assert.equal(map?.step, 4)
})

test('nothing to draw without times or with a single busy column', () => {
  const bare = { ...issue('a', []), proof: null }
  assert.equal(buildHeatmap([bare], 1, 'es'), null)
  assert.equal(buildHeatmap([issue('a', [0, 3]), issue('b', [0, 1])], 1, 'es'), null)
  assert.equal(buildHeatmap([bare, issue('a', [1, 3])], 1, 'es')?.untimed, 1)
})

test('shade is relative to the row and any packet shows', () => {
  assert.deepEqual([0, 1, 30, 100].map((n) => shade(n, 100)), [0, 1, 2, 4])
})

test('where most kinds coincide', () => {
  const map = buildHeatmap([issue('a', [1, 0, 1]), issue('b', [0, 0, 1]), issue('c', [0, 1, 0])], 1, 'es')
  assert.ok(map)
  assert.deepEqual([busiestColumn(map)?.column, busiestColumn(map)?.rows.length], [2, 2])
  const apart = buildHeatmap([issue('a', [1, 0]), issue('b', [0, 1])], 1, 'es')
  assert.ok(apart)
  assert.equal(busiestColumn(apart), null)
})

test('a cell opens only its own packets', () => {
  const map = buildHeatmap([issue('a', [1, 0], 'info', 'x || y'), issue('a', [1, 1], 'info', 'z')], 1, 'es')
  assert.ok(map)
  assert.equal(cellFilter(map.rows[0], 1, map.step, 1), '((z)) && frame.time_relative >= 2.000000 && frame.time_relative < 4.000000')
  assert.match(cellFilter(map.rows[0], 0, map.step, 1), /^\(\(x \|\| y\) \|\| \(z\)\) && /)
})
