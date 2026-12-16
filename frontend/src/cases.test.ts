import { test } from 'node:test'
import assert from 'node:assert/strict'
import type { AnalysisResult } from './api.ts'
import {
  caseFileName, clientKey, cleanName, exportCase, importCase, newBaseline, newCase, sortCases, storableAnalysis,
  withAnalysis, withNotes, withText, withoutItem, MAX_NOTES,
} from './cases.ts'

const analysis = {
  file: { name: 'oficina.pcapng', size_bytes: 10 },
  summary: { packets: 3 },
  conversations: { tcp: [], udp: [], top_talkers: [] },
  issues: [{ id: 'a', type: 'tcp_syn_rst', severity: 'critical', title: 't', detail: 'd', conversation: null, evidence: {} }],
  packet_list: { rows: [{ number: 1 }], total: 1, truncated: false },
  meta: { engine_version: '1.7.1' },
  session: { id: 'secret-session', expires_at: 1, ttl_minutes: 1, content_allowed: false },
} as unknown as AnalysisResult

test('names are cleaned and client keys ignore case, accents and spaces', () => {
  assert.equal(cleanName('  Ana\n\u0007  López  '), 'Ana López')
  assert.equal(clientKey('  Clínica  NORTE '), clientKey('clinica norte'))
})

test('stored analyses drop the packet rows and the session', () => {
  const stored = storableAnalysis(analysis)
  assert.equal(stored.session, null)
  assert.deepEqual(stored.packet_list.rows, [])
  assert.equal(stored.issues.length, 1)
  assert.equal(analysis.packet_list.rows.length, 1, 'the original is not touched')
})

test('a case collects analyses, texts and notes', () => {
  let record = newCase(' INC-1234 ', 'Clínica Norte', 100, 'c1')
  record = withAnalysis(record, analysis, 200, 'i1')
  record = withText(record, 'debug flow', 'id=20085 trace_id=1 msg="Denied by forward policy check"', 300, 'i2')
  record = withNotes(record, 'x'.repeat(MAX_NOTES + 5), 400)
  assert.equal(record.name, 'INC-1234')
  assert.equal(record.items.length, 2)
  assert.equal(record.notes.length, MAX_NOTES)
  assert.equal(record.updatedAt, 400)
  const item = record.items[0]
  assert.ok(item.kind === 'analysis' && item.analysis.session === null)
  record = withoutItem(record, 'i1', 500)
  assert.deepEqual(record.items.map((i) => i.id), ['i2'])
  assert.deepEqual(sortCases([newCase('a', '', 1, 'a'), newCase('b', '', 5, 'b')]).map((c) => c.id), ['b', 'a'])
})

test('export and import round-trip with a new id, and reject other files', () => {
  const record = withText(withAnalysis(newCase('INC-1', 'Cliente', 1, 'c1'), analysis, 2, 'i1'), 'nota', 'hola', 3, 'i2')
  const back = importCase(exportCase(record), 10, 'c2')
  assert.ok(back)
  assert.equal(back.id, 'c2')
  assert.equal(back.items.length, 2)
  assert.equal(back.client, 'Cliente')
  assert.equal(importCase('{"kind":"other"}', 1), null)
  assert.equal(importCase('not json', 1), null)
  // Items of the wrong shape are dropped, names are cleaned.
  const odd = JSON.stringify({
    kind: 'pcapanalyzer-case', version: 1,
    case: { name: 'A\nB', items: [{ kind: 'analysis', analysis: { file: 1 } }, { kind: 'text', text: 'ok', label: 7 }, 5] },
  })
  const parsed = importCase(odd, 1, 'c3')
  assert.ok(parsed)
  assert.equal(parsed.name, 'A B')
  assert.deepEqual(parsed.items.map((i) => i.kind), ['text'])
  assert.equal(parsed.items[0].label, '—')
})

test('baselines are keyed by client and file names are safe', () => {
  const baseline = newBaseline(' Clínica Norte ', analysis, 5)
  assert.equal(baseline.key, 'clinica norte')
  assert.equal(baseline.client, 'Clínica Norte')
  assert.equal(baseline.analysis.session, null)
  assert.equal(caseFileName(newCase('INC/12 «urgente»', 'Clínica', 1)), 'expediente-clinica-inc-12-urgente.json')
})
