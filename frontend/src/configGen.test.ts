import { test } from 'node:test'
import assert from 'node:assert/strict'
import { TEMPLATES, checkSyntax, cleanCidr, configNames, fieldsFor, generate, type Template } from './configGen.ts'
import { cleanIntent, readRequest } from './configIntent.ts'
import { parseConfig } from './configReview.ts'
import { translate } from './i18n.ts'

const FULL: Record<Template, Record<string, string>> = {
  publish: {
    name: 'pub-web', extIface: 'wan1', extZone: 'untrust', extIp: '203.0.113.10', proto: 'tcp', extPort: '443',
    intIp: '10.0.0.5', intPort: '8443', intIface: 'internal', intZone: 'trust', src: '198.51.100.0/24',
  },
  vpn: {
    name: 'vpn-madrid', wanIface: 'wan1', peerIp: '198.51.100.20', localNets: '10.1.0.0/16',
    remoteNets: '10.20.0.0/24, 10.21.0.0/24', lanIface: 'internal', lanZone: 'trust', vpnZone: 'vpn',
    tunnelId: '3', vr: 'default', cipher: 'aes256gcm', dh: '19',
  },
  rule: {
    name: 'lan-to-dmz-rdp', fromIface: 'internal', toIface: 'dmz', fromZone: 'trust', toZone: 'dmz',
    src: '10.0.0.0/24', dst: '172.16.5.10', proto: 'tcp', port: '3389', action: 'accept',
  },
  mss: { iface: 'ethernet1/1.20', mss: '1360' },
  dhcpRelay: { iface: 'internal', servers: '10.0.0.10, 10.0.0.11' },
  vlan: { name: 'vlan20', parent: 'ethernet1/2', vlanId: '20', ip: '10.10.20.1/24', zone: 'users', vr: 'default' },
}

test('every template, with every field filled, gives clean output for both vendors', () => {
  for (const template of TEMPLATES) {
    for (const vendor of ['fortios', 'panos'] as const) {
      const result = generate(template, vendor, FULL[template])
      assert.deepEqual(result.errors, [], `${template}/${vendor} errors`)
      assert.deepEqual(result.unknown, [], `${template}/${vendor} unknown lines`)
      assert.ok(result.apply.length > 0 && result.undo.length > 0)
      assert.ok(result.apply.every((line) => !/<(?!pre-shared-key>)[\w-]+>/.test(line)), `${template}/${vendor} placeholder left`)
    }
  }
})

test('empty forms keep placeholders, report missing fields and still pass the grammar', () => {
  for (const template of TEMPLATES) {
    for (const vendor of ['fortios', 'panos'] as const) {
      const result = generate(template, vendor, {})
      assert.deepEqual(result.unknown, [], `${template}/${vendor}`)
      const required = fieldsFor(template, vendor).filter((f) => f.required && !f.default).map((f) => f.key)
      for (const key of required) assert.ok(result.errors.some((e) => e.field === key), `${template}/${vendor} ${key}`)
    }
  }
})

test('publish: FortiGate VIP policy uses the mapped port; Palo Alto NAT and rule use the public address', () => {
  const fgt = generate('publish', 'fortios', FULL.publish).apply
  assert.ok(fgt.includes('        set mappedport 8443'))
  assert.ok(fgt.includes('        set tcp-portrange 8443'))
  assert.ok(fgt.includes('        set srcaddr "n-198.51.100.0_24"'))
  const pan = generate('publish', 'panos', FULL.publish)
  assert.ok(pan.apply.includes('set rulebase nat rules pub-web destination-translation translated-address pub-web-int translated-port 8443'))
  assert.ok(pan.apply.some((l) => l.startsWith('set rulebase security rules pub-web from untrust to trust source n-198.51.100.0_24 destination pub-web-ext')))
  assert.deepEqual(pan.review, ['panNatService'])
})

test('vpn: one phase 2 / proxy-id per subnet pair, the key is never filled in', () => {
  const fgt = generate('vpn', 'fortios', { ...FULL.vpn, psk: 'secret123' }).apply
  assert.equal(fgt.filter((l) => l.includes('set phase1name')).length, 2)
  assert.ok(fgt.includes('        set proposal aes256gcm-prfsha384'))
  assert.ok(fgt.includes('        set psksecret <pre-shared-key>'))
  assert.ok(fgt.every((l) => !l.includes('secret123')))
  const pan = generate('vpn', 'panos', FULL.vpn).apply
  assert.equal(pan.filter((l) => l.includes('proxy-id')).length, 2)
  assert.ok(pan.includes('set network interface tunnel units tunnel.3'))
  assert.ok(pan.some((l) => l.includes('esp encryption aes-256-gcm authentication none dh-group group19')))
})

test('hostile values never reach a line', () => {
  const evil = {
    name: 'x"; execute factoryreset', extIface: 'wan1" \nend', extIp: '1.2.3.4; rm', intIp: '10.0.0.5',
    extPort: '443', proto: 'tcp', intIface: 'lan', extZone: 'untrust', intZone: 'trust',
  }
  for (const vendor of ['fortios', 'panos'] as const) {
    const result = generate('publish', vendor, evil)
    const text = [...result.apply, ...result.undo].join('\n')
    assert.ok(!text.includes('factoryreset') && !text.includes('rm') && !text.includes('\nend"'))
    assert.ok(result.errors.some((e) => e.field === 'name'))
    assert.deepEqual(result.unknown, [])
  }
})

test('validation details', () => {
  assert.deepEqual(cleanCidr('10.0.0.0 255.255.255.0'), { ip: '10.0.0.0', bits: 24, mask: '255.255.255.0' })
  assert.equal(cleanCidr('10.0.0.0/33'), null)
  assert.ok(generate('vlan', 'fortios', { ...FULL.vlan, name: 'a-very-long-vlan-name' }).errors.some((e) => e.code === 'tooLong'))
  assert.ok(generate('mss', 'fortios', { iface: 'wan1', mss: '1500' }).errors.some((e) => e.field === 'mss'))
  assert.ok(generate('mss', 'panos', FULL.mss).apply.some((l) => l.includes('layer3 units ethernet1/1.20 adjust-tcp-mss enable yes ipv4-mss-adjustment 140')))
  assert.ok(generate('rule', 'fortios', { ...FULL.rule, port: '' }).errors.some((e) => e.field === 'port'))
  assert.deepEqual(generate('rule', 'panos', { ...FULL.rule, proto: 'any', port: '' }).errors, [])
})

test('the grammar rejects what the templates never write', () => {
  assert.deepEqual(checkSyntax('fortios', ['config firewall policy', '    edit 0', '        set action accept', '    next', 'end']), [])
  assert.equal(checkSyntax('fortios', ['config firewall policy', '    edit 0', '        set nonsense 1', '    next', 'end']).length, 1)
  assert.equal(checkSyntax('fortios', ['config firewall policy', '    edit 0']).length, 1)
  assert.equal(checkSyntax('fortios', ['execute factoryreset']).length, 1)
  assert.equal(checkSyntax('panos', ['set deviceconfig system hostname x']).length, 1)
})

test('names from an uploaded config: unknown interfaces and existing objects are flagged', () => {
  const config = [
    'config system interface',
    '    edit "wan1"', '        set ip 203.0.113.2 255.255.255.0', '    next',
    '    edit "internal"', '        set ip 10.0.0.1 255.255.255.0', '    next',
    'end',
    'config firewall address',
    '    edit "pub-web"', '        set subnet 10.0.0.5 255.255.255.255', '    next',
    'end',
  ].join('\n')
  const { model } = parseConfig(config)
  assert.ok(model)
  assert.deepEqual(configNames(model).interfaces, ['wan1', 'internal'])
  const result = generate('publish', 'fortios', { ...FULL.publish, intIface: 'lan5' }, model)
  assert.ok(result.warnings.some((w) => w.field === 'intIface' && w.code === 'notInConfig'))
  assert.ok(result.warnings.some((w) => w.field === 'name' && w.code === 'exists'))
  assert.ok(!result.warnings.some((w) => w.field === 'extIface'))
})

test('reading free text into the form', () => {
  const pub = readRequest('Publica el servidor 10.0.0.5 puerto 443 en la IP pública 203.0.113.10 por wan1')
  assert.equal(pub.template, 'publish')
  assert.equal(pub.values.extIp, '203.0.113.10')
  assert.equal(pub.values.intIp, '10.0.0.5')
  assert.equal(pub.values.extPort, '443')
  assert.equal(pub.values.extIface, 'wan1')
  const vpn = readRequest('VPN con la sede Madrid 198.51.100.20, red local 10.1.0.0/16 y remota 10.20.0.0/24')
  assert.equal(vpn.template, 'vpn')
  assert.equal(vpn.values.peerIp, '198.51.100.20')
  assert.equal(vpn.values.localNets, '10.1.0.0/16')
  assert.equal(vpn.values.remoteNets, '10.20.0.0/24')
  assert.equal(vpn.values.name, 'vpn-madrid')
  const vlan = readRequest('Crea la VLAN 30 en ethernet1/2 con 10.30.0.1/24')
  assert.deepEqual([vlan.template, vlan.values.vlanId, vlan.values.parent, vlan.values.ip], ['vlan', '30', 'ethernet1/2', '10.30.0.1/24'])
  assert.equal(readRequest('bloquea el puerto 445 de 10.0.0.0/24 a 10.9.0.0/16').values.action, 'deny')
  assert.equal(readRequest('hola').template, null)
})

test('an AI answer keeps only known templates and fields', () => {
  const intent = cleanIntent({ template: 'mss', values: { iface: 'wan1', mss: '1360', evil: 'x', other: 5 } })
  assert.deepEqual(intent, { template: 'mss', values: { iface: 'wan1', mss: '1360' } })
  assert.deepEqual(cleanIntent({ template: 'drop-table', values: {} }), { template: null, values: {} })
  assert.deepEqual(cleanIntent('nonsense'), { template: null, values: {} })
})

test('texts exist in both languages', () => {
  for (const lang of ['es', 'en'] as const) {
    const keys = ['configGen.title', 'configGen.intro', 'configGen.apply', 'configGen.undo', 'configGen.readLocal']
    for (const template of TEMPLATES) {
      keys.push(`configGen.template.${template}`)
      for (const f of fieldsFor(template, 'fortios').concat(fieldsFor(template, 'panos'))) keys.push(`configGen.field.${f.key}`)
    }
    for (const code of ['required', 'invalid', 'notInConfig', 'exists', 'tooLong']) keys.push(`configGen.error.${code}`)
    for (const code of ['panNatService', 'panRuleOrder', 'fortiPolicyOrder', 'panMssMtu', 'panDhcpRelay']) keys.push(`configGen.review.${code}`)
    for (const key of keys) assert.notEqual(translate(lang, key), key, `${lang} ${key}`)
  }
})
