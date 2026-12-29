import assert from 'node:assert/strict'
import { test } from 'node:test'
import { entryDepth, entryScroll, entryTab, isReportEntry, pageTitle, reportEntry } from './reportHistory.ts'

test('only our own entries count as a report', () => {
  const entry = structuredClone(reportEntry('packets', 3))
  assert.deepEqual([isReportEntry(entry), entryTab(entry), entryDepth(entry)], [true, 'packets', 3])
  for (const state of [null, undefined, 'x', {}, { pcapReport: 1 }, { pcapReport: true }, { pcapReport: true, tab: 'a', depth: 'b' }]) {
    assert.deepEqual([isReportEntry(state), entryTab(state), entryDepth(state)], [false, null, 0])
  }
})

test('an entry keeps the position of the page when there is one', () => {
  assert.equal(entryScroll(reportEntry('issues', 2, 1200)), 1200)
  assert.equal(entryScroll(reportEntry('issues', 2)), null)
  assert.equal(entryScroll(null), null)
})

test('the tab carries the name of the capture', () => {
  assert.equal(pageTitle('office.pcap'), 'office.pcap · PcapAnalyzer')
  assert.equal(pageTitle(null), 'PcapAnalyzer')
  assert.equal(pageTitle('  '), 'PcapAnalyzer')
})

test('a long name keeps its beginning and its end', () => {
  const title = pageTitle(`${'site-madrid-'.repeat(10)}after-change.pcapng`)
  assert.ok(title.length <= 60 + ' · PcapAnalyzer'.length)
  assert.match(title, /^site-madrid-.*…after-change\.pcapng · |…[^ ]*after-change\.pcapng · /)
})

test('hidden characters of an untrusted name are dropped', () => {
  assert.equal(pageTitle('a\u202Egnp.pcap\n'), 'agnp.pcap · PcapAnalyzer')
})
