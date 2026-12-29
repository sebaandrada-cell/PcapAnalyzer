import assert from 'node:assert/strict'
import { afterEach, test } from 'node:test'
import { formatDecimal, formatPlain, setFormatLang } from './format.ts'

afterEach(() => setFormatLang('en'))

test('the decimal mark follows the language', () => {
  assert.deepEqual([formatDecimal(1.25, 2), formatPlain(0.5), formatPlain(20)], ['1.25', '0.5', '20'])
  setFormatLang('es')
  assert.deepEqual([formatDecimal(1.25, 2), formatPlain(0.5), formatPlain(20)], ['1,25', '0,5', '20'])
})
