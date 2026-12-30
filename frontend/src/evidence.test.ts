import assert from 'node:assert/strict'
import { test } from 'node:test'
import { type EvidenceCheck, filterApplicability, markCheck, parseBlocks, parseInline } from './evidence.ts'
import { translate } from './i18n.ts'

test('parses evidence marks and keeps malformed ones literal', () => {
  assert.deepEqual(parseInline('RST a los 5 ms [[pkt: 11]] y [[pkt: 10-11]] [[filter: tcp.stream eq 1]].'), [
    { kind: 'text', text: 'RST a los 5 ms ' },
    { kind: 'pkt', from: 11, to: 11 },
    { kind: 'text', text: ' y ' },
    { kind: 'pkt', from: 10, to: 11 },
    { kind: 'text', text: ' ' },
    { kind: 'filter', filter: 'tcp.stream eq 1' },
    { kind: 'text', text: '.' },
  ])
  assert.deepEqual(parseInline('[[pkt: abc]] [[filter: ]] [[pkt: 3'), [
    { kind: 'text', text: '[[pkt: abc]] [[filter: ]] [[pkt: 3' },
  ])
  assert.deepEqual(parseInline('ver **esto** y `tcp.port == 80`'), [
    { kind: 'text', text: 'ver ' },
    { kind: 'bold', text: 'esto' },
    { kind: 'text', text: ' y ' },
    { kind: 'code', text: 'tcp.port == 80' },
  ])
})

test('html stays text', () => {
  assert.deepEqual(parseInline('<img src=x onerror=alert(1)>'), [
    { kind: 'text', text: '<img src=x onerror=alert(1)>' },
  ])
})

test('blocks: headings, bullets, paragraphs, fences', () => {
  const blocks = parseBlocks('## Veredicto\nTodo bien.\n\n- uno [[pkt: 1]]\n- dos\n\n```\ntcp.stream eq 1\n```')
  assert.deepEqual(blocks.map((b) => b.kind), ['heading', 'paragraph', 'bullet', 'bullet', 'code'])
  assert.equal((blocks[0] as { level: number }).level, 2)
  assert.deepEqual((blocks[2] as { inlines: unknown[] }).inlines[1], { kind: 'pkt', from: 1, to: 1 })
  assert.equal((blocks[4] as { text: string }).text, 'tcp.stream eq 1')
})

test('filter applicability uses the local engine', () => {
  assert.equal(filterApplicability('tcp.stream eq 1', new Set()), 'local')
  assert.equal(filterApplicability('tls.handshake.type == 1', new Set()), 'copy-only')
  assert.equal(filterApplicability('tcp.port ==== 1', new Set()), 'copy-only')
})

test('a _(note)_ is emphasis, and other underscores stay as text', () => {
  assert.deepEqual(parseInline('_(demo mode: set ANTHROPIC_API_KEY)_ then'), [
    { kind: 'em', text: '(demo mode: set ANTHROPIC_API_KEY)' },
    { kind: 'text', text: ' then' },
  ])
  assert.deepEqual(parseInline('host_a and _b_ and f_(x)'), [{ kind: 'text', text: 'host_a and _b_ and f_(x)' }])
})

test('each mark finds the outcome of its own run', () => {
  const check: EvidenceCheck = {
    marks: [
      { kind: 'pkt', value: '10-11', status: 'ok', frames: null },
      { kind: 'filter', value: 'arp', status: 'failed', frames: 0 },
      { kind: 'none', value: 'arp', status: 'ok', frames: 0 },
    ],
    findings: 0, unbacked: 0, no_fault: false, confidence: 'medium', reasons: [],
  }
  const marks = parseInline('[[pkt: 11-10]][[filter: arp]][[none: arp]][[pkt: 3]]')
  assert.deepEqual(marks.map((m) => markCheck(check, m)?.status), ['ok', 'failed', 'ok', undefined])
  assert.equal(markCheck(undefined, marks[0]), undefined)
})

test('the heading of the check talks about the citations, not about the diagnosis', () => {
  for (const lang of ['es', 'en'] as const) {
    for (const level of ['high', 'medium', 'low']) {
      const heading = translate(lang, `investigation.check.confidence.${level}`)
      assert.doesNotMatch(heading, /investigation\.|confianza|confidence/i)
    }
  }
})
