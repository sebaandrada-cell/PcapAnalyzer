import { test } from 'node:test'
import assert from 'node:assert/strict'
import { collectRules, DECODE_AS_PROTOCOLS, describeRule, ruleFromDraft } from './decodeAs.ts'

test('a complete draft becomes a tshark rule', () => {
  assert.equal(ruleFromDraft({ layer: 'tcp', port: ' 8081 ', proto: 'http' }), 'tcp.port==8081,http')
  assert.equal(ruleFromDraft({ layer: 'udp', port: '11812', proto: 'radius' }), 'udp.port==11812,radius')
})

test('invalid ports and protocols of the other transport are refused', () => {
  for (const port of ['0', '65536', '80a', '8080-8090', '-1', '1e3']) {
    assert.equal(ruleFromDraft({ layer: 'tcp', port, proto: 'http' }), null, port)
  }
  assert.equal(ruleFromDraft({ layer: 'tcp', port: '1812', proto: 'radius' }), null)
  assert.equal(ruleFromDraft({ layer: 'udp', port: '53', proto: 'http,-o' }), null)
})

test('empty rows are ignored, duplicates flagged', () => {
  const { rules, problems } = collectRules([
    { layer: 'tcp', port: '', proto: 'http' },
    { layer: 'tcp', port: '8081', proto: 'http' },
    { layer: 'tcp', port: '8081', proto: 'tls' },
    { layer: 'udp', port: '8081', proto: 'dns' },
    { layer: 'tcp', port: '99999', proto: 'http' },
  ])
  assert.deepEqual(rules, ['tcp.port==8081,http', 'udp.port==8081,dns'])
  assert.deepEqual(problems, [null, null, 'duplicate', null, 'port'])
})

test('rules are described for people', () => {
  assert.equal(describeRule('tcp.port==8081,http'), 'TCP 8081 → HTTP')
  assert.equal(describeRule('tcp.port==4445,nbss'), 'TCP 4445 → SMB (nbss)')
  assert.ok(DECODE_AS_PROTOCOLS.udp.includes('radius'))
})
