import { test } from 'node:test'
import assert from 'node:assert/strict'
import { buildCapturePlan, cleanHost, cleanIface, cleanPort, CAPTURE_PLATFORMS } from './captureGuide.ts'
import { translate } from './i18n.ts'

const commands = (plan: ReturnType<typeof buildCapturePlan>) => plan.steps.map((s) => s.command).join('\n')

test('pktmon captures whole packets once, at the NIC', () => {
  const plan = buildCapturePlan({ platform: 'windows', iface: '', host: '10.0.0.5', port: '443' })
  const all = commands(plan)
  assert.match(all, /--pkt-size 0/)
  assert.match(all, /--comp nics/)
  assert.match(all, /pktmon filter add PcapAnalyzer -i 10\.0\.0\.5 -p 443/)
  assert.match(all, /pktmon etl2pcap C:\\captura\.etl --out C:\\captura\.pcapng/)
  assert.deepEqual(plan.invalid, [])
})

test('pktmon without host or port adds no filter', () => {
  const plan = buildCapturePlan({ platform: 'windows', iface: '', host: '', port: '' })
  assert.doesNotMatch(commands(plan), /filter add/)
})

test('tcpdump does not truncate and quotes the BPF filter', () => {
  const plan = buildCapturePlan({ platform: 'linux', iface: '', host: 'srv01.corp.local', port: '' })
  assert.match(commands(plan), /sudo tcpdump -i any -s 0 -w captura\.pcap 'host srv01\.corp\.local'$/m)
  const mac = buildCapturePlan({ platform: 'macos', iface: 'en7', host: '', port: '53' })
  assert.match(commands(mac), /sudo tcpdump -i en7 -s 0 -w captura\.pcap 'port 53'$/m)
})

test('ring buffer keeps ten 100 MB files', () => {
  const plan = buildCapturePlan({ platform: 'ring', iface: '2', host: 'fe80::1', port: '5060' })
  assert.match(commands(plan), /dumpcap -i 2 -b filesize:102400 -b files:10 -w captura\.pcapng -f "host fe80::1 and port 5060"/)
})

test('FortiGate sniffer uses none without a filter', () => {
  const plan = buildCapturePlan({ platform: 'fortigate', iface: 'wan1', host: '', port: '' })
  assert.match(commands(plan), /diagnose sniffer packet wan1 'none' 6 0 a/)
  assert.equal(plan.steps[0].command, '')
})

test('values that could break out of the command are dropped and reported', () => {
  for (const host of ["1.2.3.4'; rm -rf ~", '$(id)', 'a b', '999.1.1.1', '`x`']) {
    assert.equal(cleanHost(host), null, host)
  }
  for (const port of ['0', '65536', '80;ls', '-1', '8o']) assert.equal(cleanPort(port), null, port)
  for (const iface of ['eth0 && id', '"x"', '-i', 'a|b']) assert.equal(cleanIface(iface), null, iface)
  const plan = buildCapturePlan({ platform: 'linux', iface: 'eth0;id', host: "x';id;'", port: '99999' })
  assert.deepEqual([...plan.invalid].sort(), ['host', 'iface', 'port'])
  assert.doesNotMatch(commands(plan), /id|99999/)
  assert.match(commands(plan), /sudo tcpdump -i any -s 0 -w captura\.pcap$/m)
})

test('accepted values pass through unchanged', () => {
  assert.equal(cleanHost(' 192.168.1.10 '), '192.168.1.10')
  assert.equal(cleanHost('2001:db8::10'), '2001:db8::10')
  assert.equal(cleanPort('0443'), '443')
  assert.equal(cleanIface('port3'), 'port3')
})

test('every step and platform has text in both languages', () => {
  for (const platform of CAPTURE_PLATFORMS) {
    for (const key of [`captureGuide.platform.${platform}`]) {
      assert.notEqual(translate('es', key), key)
      assert.notEqual(translate('en', key), key)
    }
    const plan = buildCapturePlan({ platform, iface: '', host: '10.0.0.1', port: '80' })
    for (const step of plan.steps) {
      const key = `captureGuide.step.${step.label}`
      assert.notEqual(translate('es', key), key, `es ${key}`)
      assert.notEqual(translate('en', key), key, `en ${key}`)
    }
  }
  for (const key of ['captureGuide.summary', 'captureGuide.intro', 'captureGuide.tipsTitle', 'captureGuide.invalid']) {
    assert.notEqual(translate('es', key), key)
    assert.notEqual(translate('en', key), key)
  }
})
