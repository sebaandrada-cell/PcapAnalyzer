import { test } from 'node:test'
import assert from 'node:assert/strict'
import { EMPTY_CONTEXT, WHEN, WHERE, WHO, answered, momentFilter, momentOf, parseTime, type CaptureContext } from './captureContext.ts'
import { translate } from './i18n.ts'

const epoch = (day: number, h: number, m: number, s = 0) => new Date(2026, 10, day, h, m, s).getTime() / 1000
const span = (start: number, end: number) => ({ start_time_epoch: start, end_time_epoch: end, duration_seconds: end - start })
const at = (time: string): CaptureContext => ({ ...EMPTY_CONTEXT, when: 'time', time })

test('only complete answers count', () => {
  assert.equal(answered(EMPTY_CONTEXT), 0)
  assert.equal(answered(at('')), 0)
  assert.equal(answered({ who: 'one', when: 'time', time: '10:32', where: 'client' }), 3)
  assert.deepEqual(parseTime('09:05'), [9, 5])
  assert.equal(parseTime('25:00'), null)
})

test('the time of the failure is found in the capture, with a margin', () => {
  const hour = span(epoch(17, 10, 0), epoch(17, 11, 0))
  assert.deepEqual(momentOf(at('10:30'), hour), { status: 'covered', from: 1680, to: 1980, whole: false })
  assert.deepEqual(momentOf(at('10:00'), hour), { status: 'covered', from: 0, to: 180, whole: false })
  assert.deepEqual(momentOf(at('11:01'), hour), { status: 'covered', from: 3540, to: 3600, whole: false })
  assert.deepEqual(momentOf(at('11:30'), hour), { status: 'missed' })
  assert.deepEqual(momentOf(at('10:00'), span(epoch(17, 10, 0, 5), epoch(17, 10, 0, 19))),
    { status: 'covered', from: 0, to: 14, whole: true })
})

test('captures that cross midnight or last days', () => {
  assert.equal(momentOf(at('00:05'), span(epoch(17, 23, 50), epoch(18, 0, 10))).status, 'covered')
  assert.equal(momentOf(at('23:59'), span(epoch(18, 0, 0, 30), epoch(18, 0, 10))).status, 'covered')
  assert.deepEqual(momentOf(at('10:00'), span(epoch(17, 9, 0), epoch(18, 12, 0))),
    { status: 'covered', from: 25 * 3600 - 120, to: 25 * 3600 + 180, whole: false })
})

test('without a time or a date nothing is claimed', () => {
  assert.equal(momentOf(EMPTY_CONTEXT, span(epoch(17, 10, 0), epoch(17, 11, 0))).status, 'unknown')
  assert.equal(momentOf(at('10:00'), span(5, 60)).status, 'unknown')
  assert.equal(momentOf(at('10:00'), { start_time_epoch: null, end_time_epoch: null, duration_seconds: 5 }).status, 'unknown')
  assert.equal(momentOf({ ...EMPTY_CONTEXT, when: 'before' }, span(5, 60)).status, 'missed')
})

test('the filter covers the moment', () => {
  assert.equal(momentFilter(0, 180.25), 'frame.time_relative >= 0.000 && frame.time_relative <= 180.250')
})

test('every answer has its texts in both languages', () => {
  const keys = [...WHO.flatMap((k) => [`context.who.${k}`, `context.whoNote.${k}`]), ...WHEN.map((k) => `context.when.${k}`),
    ...WHERE.flatMap((k) => [`context.where.${k}`, `context.whereNote.${k}`]), 'context.title', 'context.missed', 'context.beforeNote',
    'context.covered', 'context.coveredWhole', 'context.show', 'context.unknownDate', 'verdict.why.moment']
  for (const lang of ['es', 'en'] as const) for (const key of keys) assert.notEqual(translate(lang, key), key, `${lang} ${key}`)
})
