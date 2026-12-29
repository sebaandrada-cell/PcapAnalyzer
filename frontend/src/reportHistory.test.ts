import assert from 'node:assert/strict'
import { test } from 'node:test'
import { REPORT_ENTRY, isReportEntry, pageTitle } from './reportHistory.ts'

test('only our own entries count as a report', () => {
  assert.equal(isReportEntry(REPORT_ENTRY), true)
  assert.equal(isReportEntry(structuredClone(REPORT_ENTRY)), true)
  for (const state of [null, undefined, 'x', {}, { pcapReport: 1 }]) assert.equal(isReportEntry(state), false)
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
