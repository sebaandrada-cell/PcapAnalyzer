import { test } from 'node:test'
import assert from 'node:assert/strict'
import type { Issue } from './api.ts'
import { CMD_VENDORS, RECIPE_KEYS, cleanMac, cleanName, commandVendors, issueCommands } from './issueCommands.ts'
import { translate } from './i18n.ts'

const issue = (type: string, evidence: Record<string, unknown>, conversation: string | null = null): Issue => ({
  id: type, type, severity: 'critical', title: type, detail: '', conversation, evidence,
})

const all = (commands: ReturnType<typeof issueCommands>): string[] =>
  Object.values(commands!.byVendor).flatMap((set) => [...set!.apply, ...set!.verify, ...set!.undo])

test('blocked connection: destination and port from the evidence fill every vendor', () => {
  const commands = issueCommands(issue('tcp_syn_rst', { dst: '10.2.0.8', dst_port: 445, clients: ['10.1.1.5'] }))!
  assert.equal(commands.recipe, 'blocked')
  assert.deepEqual(commandVendors(commands), ['fortios', 'panos', 'asa', 'windows', 'linux'])
  const fgt = commands.byVendor.fortios!
  assert.ok(fgt.apply.includes('        set subnet 10.2.0.8 255.255.255.255'))
  assert.ok(fgt.apply.includes('        set tcp-portrange 445'))
  assert.ok(fgt.undo.some((line) => line.includes('delete "h-10.2.0.8"')))
  assert.ok(commands.byVendor.panos!.verify[0].includes('source 10.1.1.5 destination 10.2.0.8 destination-port 445'))
  assert.deepEqual(commands.byVendor.asa!.apply, ['access-list <acl-in> line 1 extended permit tcp any host 10.2.0.8 eq 445'])
})

test('single blocked stream falls back to the conversation label', () => {
  const commands = issueCommands(issue('tcp_syn_rst', { stream_id: 3, dst_port: 3389 }, '10.0.0.5:50000 <-> 192.168.1.20:3389'))!
  assert.ok(commands.byVendor.windows!.apply[0].includes('-LocalPort 3389'))
  assert.ok(commands.byVendor.linux!.verify.includes('nc -vz 192.168.1.20 3389'))
})

test('MSS comes from the evidence, and the MTU and PAN adjustment follow from it', () => {
  const commands = issueCommands(issue('mss_not_clamped', { recommended_mss: 1350, peer_b: '198.51.100.2' }))!
  assert.ok(commands.byVendor.fortios!.apply.includes('        set tcp-mss-sender 1350'))
  assert.ok(commands.byVendor.ios!.apply.includes(' ip mtu 1390'))
  assert.ok(commands.byVendor.panos!.apply[1].endsWith('ipv4-mss-adjustment 150'))
  assert.ok(commands.byVendor.asa!.apply.includes('sysopt connection tcpmss 1350'))
  const icmp = issueCommands(issue('icmp_frag_needed', { path_mtu: 1400, router: '10.9.9.1' }))!
  assert.ok(icmp.byVendor.linux!.apply[0].endsWith('--set-mss 1360'))
  const unknown = issueCommands(issue('pmtud_blackhole', { stream_id: 1 }))!
  assert.ok(unknown.byVendor.fortios!.apply.includes('        set tcp-mss-sender <mss>'))
})

test('rogue DHCP: MACs in each vendor format', () => {
  const commands = issueCommands(issue('dhcp_rogue_server', {
    servers: [{ server: '192.168.1.1', macs: ['00:11:22:33:44:55'] }, { server: '192.168.1.99', macs: ['AA-BB-CC-DD-EE-FF'] }],
  }))!
  assert.ok(commands.byVendor.ios!.verify.includes('show mac address-table address 0011.2233.4455'))
  assert.ok(commands.byVendor.aoscx!.verify.includes('show mac-address-table address aa:bb:cc:dd:ee:ff'))
})

test('values from the capture never reach a command unless they are valid', () => {
  const evil = 'x.example; rm -rf ~'
  const dnsCommands = issueCommands(issue('dns_nxdomain', { server: '10.0.0.53 && reboot', query_names: [evil] }))!
  const lines = all(dnsCommands)
  assert.ok(!lines.some((line) => line.includes('rm -rf') || line.includes('reboot')))
  assert.ok(lines.includes('dig @<dns-server> <name>'))
  const blocked = issueCommands(issue('tcp_syn_unanswered', { dst: '$(id)', dst_port: 99999 }))!
  assert.ok(!all(blocked).some((line) => line.includes('$(id)') || line.includes('99999')))
  const rogue = issueCommands(issue('dhcp_rogue_server', { servers: [{ macs: ['00:11:22:33:44:55`id`'] }] }))!
  assert.ok(!all(rogue).some((line) => line.includes('`')))
  assert.equal(cleanName('intranet.example.com'), 'intranet.example.com')
  assert.equal(cleanName('a b'), null)
  assert.equal(cleanMac('00:11:22:33:44:5'), null)
})

test('types without a recipe, and non-IKE handshakes, give nothing', () => {
  assert.equal(issueCommands(issue('http_errors', {})), null)
  assert.equal(issueCommands(issue('tunnel_handshake_no_response', { tunnel_type: 'wireguard' })), null)
  assert.notEqual(issueCommands(issue('tunnel_handshake_no_response', { tunnel_type: 'ike', responder: '203.0.113.9' })), null)
  assert.equal(issueCommands(issue('insecure_protocol', { protocol: 'SNMP v1' })), null)
  assert.equal(issueCommands(issue('insecure_protocol', { protocol: 'SMBv1' }))!.recipe, 'smb1')
})

test('services: QUIC, asymmetric route, NTP, IPv6 and SSL exemption take validated values only', () => {
  const quic = issueCommands(issue('quic_blocked', { servers: ['142.250.1.20'] }))!
  assert.ok(quic.byVendor.panos!.verify[0].includes('destination 142.250.1.20 destination-port 443 protocol 17'))
  const asym = issueCommands(issue('asymmetric_route', { hosts: ['10.9.9.9'] }))!
  assert.ok(asym.byVendor.fortios!.apply.includes('    set asymroute enable'))
  assert.ok(asym.byVendor.panos!.undo.includes('delete deviceconfig setting tcp asymmetric-path'))
  assert.ok(asym.byVendor.linux!.verify.includes('ip route get 10.9.9.9'))
  const time = issueCommands(issue('ntp_clock_offset', { server: '10.0.0.123' }))!
  assert.ok(time.byVendor.windows!.verify.includes('w32tm /stripchart /computer:10.0.0.123 /samples:3 /dataonly'))
  const v6 = issueCommands(issue('ipv6_fallback', { names: ['app.example.com'] }))!
  assert.ok(v6.byVendor.linux!.verify.includes('dig AAAA app.example.com'))
  const exempt = issueCommands(issue('saas_ssl_inspection', { server_names: ['teams.microsoft.com'] }))!
  assert.ok(exempt.byVendor.fortios!.apply.includes('        set wildcard-fqdn "*.microsoft.com"'))
  const hostile = issueCommands(issue('saas_ssl_inspection', { server_names: ['x"; execute reboot'] }))!
  assert.ok(all(hostile).every((line) => !line.includes('reboot')))
  assert.ok(exempt.byVendor.fortios!.apply.length > 0)
  const bad = issueCommands(issue('asymmetric_route', { hosts: ['1.2.3.4; rm -rf /'] }))!
  assert.ok(all(bad).every((line) => !line.includes('rm -rf')))
})

test('every recipe and vendor has texts in both languages', () => {
  for (const lang of ['es', 'en'] as const) {
    for (const key of [...RECIPE_KEYS.map((r) => `issueCommands.recipe.${r}`), ...CMD_VENDORS.map((v) => `issueCommands.vendor.${v}`)]) {
      assert.notEqual(translate(lang, key), key, `${lang} ${key}`)
    }
  }
})
