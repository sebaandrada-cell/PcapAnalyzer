import { test } from 'node:test'
import assert from 'node:assert/strict'
import type { Issue } from './api.ts'
import {
  CONFIG_FINDING_CODES,
  cleanObjectName,
  detectVendor,
  fortiProposal,
  fortiTokens,
  lookupPolicy,
  parseConfig,
  parseRange,
  parseXml,
  reviewConfig,
  type ConfigModel,
} from './configReview.ts'
import { translate } from './i18n.ts'

// Synthetic configs in the FortiOS 7.2 and PAN-OS 10.2 formats (not from real devices).
const FGT = `#config-version=FGT60F-7.2.5-FW-build1517-230606:opmode=0:vdom=0:user=admin
#conf_file_ver=1
#buildno=1517
config system global
    set hostname "FGT-SEDE1"
    set admin-telnet disable
end
config system interface
    edit "wan1"
        set ip 198.51.100.1 255.255.255.0
        set allowaccess ping https ssh
        set role wan
    next
    edit "internal"
        set ip 10.1.1.1 255.255.255.0
        set allowaccess ping https ssh http
        set role lan
    next
    edit "vpn-sede2"
        set type tunnel
        set interface "wan1"
    next
end
config system admin
    edit "admin"
        set accprofile "super_admin"
        set password ENC SH2abcdefghijklmnopqrstuvwxyz
    next
    edit "soporte"
        set trusthost1 10.1.1.0 255.255.255.0
        set password ENC SH2zyxwvutsrqponmlkjihgfedcba
    next
end
config system settings
    set asymroute enable
end
config system session-ttl
    set default 604800
end
config system session-helper
    edit 13
        set name sip
        set protocol 17
        set port 5060
    next
end
config firewall address
    edit "all"
    next
    edit "srv-ficheros"
        set subnet 10.2.0.8 255.255.255.255
    next
    edit "lan-sede1"
        set subnet 10.1.1.0 255.255.255.0
    next
    edit "lan-sede2"
        set subnet 10.2.0.0 255.255.255.0
    next
    edit "huerfano"
        set subnet 192.0.2.10 255.255.255.255
    next
    edit "web.example"
        set type fqdn
        set fqdn "web.example"
    next
end
config firewall service custom
    edit "HTTPS"
        set tcp-portrange 443
    next
    edit "SMB"
        set tcp-portrange 445
    next
    edit "ALL"
        set protocol IP
    next
end
config firewall policy
    edit 3
        set name "lan-a-internet"
        set srcintf "internal"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set service "ALL"
        set nat enable
    next
    edit 4
        set name "lan-a-web"
        set srcintf "internal"
        set dstintf "wan1"
        set srcaddr "lan-sede1"
        set dstaddr "web.example"
        set action accept
        set service "HTTPS"
    next
    edit 7
        set name "lan-a-sede2"
        set srcintf "internal"
        set dstintf "vpn-sede2"
        set srcaddr "lan-sede1"
        set dstaddr "lan-sede2"
        set action accept
        set service "HTTPS"
        set logtraffic disable
    next
    edit 8
        set name "bloquea-smb"
        set srcintf "internal"
        set dstintf "vpn-sede2"
        set srcaddr "all"
        set dstaddr "srv-ficheros"
        set service "SMB"
    next
end
config vpn ipsec phase1-interface
    edit "vpn-sede2"
        set interface "wan1"
        set ike-version 2
        set peertype any
        set proposal aes256-sha256
        set dhgrp 14
        set remote-gw 203.0.113.2
        set psksecret ENC abcdefghijklmnop
    next
end
config vpn ipsec phase2-interface
    edit "vpn-sede2-p2"
        set phase1name "vpn-sede2"
        set proposal aes256-sha256
        set dhgrp 14
        set src-subnet 10.1.1.0 255.255.255.0
        set dst-subnet 10.2.0.0 255.255.255.0
        set keylifeseconds 3600
    next
end
config system snmp community
    edit 1
        set name "public"
    next
end
`

const PAN = `<?xml version="1.0"?>
<config version="10.2.0" urldb="paloaltonetworks">
  <mgt-config><users><entry name="admin"><phash>$5$secretsalt$hashhashhash</phash></entry></users></mgt-config>
  <shared>
    <alg-override><application><entry name="ftp"><alg-disabled>yes</alg-disabled></entry></application></alg-override>
  </shared>
  <devices>
    <entry name="localhost.localdomain">
      <network>
        <profiles>
          <interface-management-profile>
            <entry name="allow-mgmt"><https>yes</https><ssh>yes</ssh><ping>yes</ping><telnet>yes</telnet></entry>
          </interface-management-profile>
        </profiles>
        <interface>
          <ethernet>
            <entry name="ethernet1/1"><layer3><ip><entry name="203.0.113.2/24"/></ip><interface-management-profile>allow-mgmt</interface-management-profile></layer3></entry>
            <entry name="ethernet1/2"><layer3><ip><entry name="10.2.0.1/24"/></ip><adjust-tcp-mss><enable>yes</enable></adjust-tcp-mss></layer3></entry>
          </ethernet>
          <tunnel><units><entry name="tunnel.1"/></units></tunnel>
        </interface>
        <ike>
          <crypto-profiles>
            <ike-crypto-profiles>
              <entry name="p1-sede1"><hash><member>sha256</member></hash><dh-group><member>group19</member></dh-group><encryption><member>aes-256-cbc</member></encryption><lifetime><hours>8</hours></lifetime></entry>
            </ike-crypto-profiles>
            <ipsec-crypto-profiles>
              <entry name="p2-sede1"><esp><authentication><member>sha256</member></authentication><encryption><member>aes-256-cbc</member></encryption></esp><lifetime><hours>1</hours></lifetime><dh-group>group14</dh-group></entry>
            </ipsec-crypto-profiles>
          </crypto-profiles>
          <gateway>
            <entry name="gw-sede1">
              <authentication><pre-shared-key><key>-AQ==supersecret</key></pre-shared-key></authentication>
              <protocol><ikev2><ike-crypto-profile>p1-sede1</ike-crypto-profile><dpd><enable>yes</enable></dpd></ikev2><version>ikev2</version></protocol>
              <local-address><interface>ethernet1/1</interface><ip>203.0.113.2/24</ip></local-address>
              <peer-address><ip>198.51.100.1</ip></peer-address>
            </entry>
          </gateway>
        </ike>
        <tunnel>
          <ipsec>
            <entry name="ipsec-sede1">
              <auto-key>
                <ike-gateway><entry name="gw-sede1"/></ike-gateway>
                <ipsec-crypto-profile>p2-sede1</ipsec-crypto-profile>
                <proxy-id><entry name="p1"><local>10.2.0.0/24</local><remote>10.1.2.0/24</remote></entry></proxy-id>
              </auto-key>
              <tunnel-interface>tunnel.1</tunnel-interface>
            </entry>
          </ipsec>
        </tunnel>
      </network>
      <deviceconfig>
        <system><hostname>PA-SEDE2</hostname><service><disable-telnet>no</disable-telnet></service></system>
        <setting><session><timeout-tcp>3600</timeout-tcp></session></setting>
      </deviceconfig>
      <vsys>
        <entry name="vsys1">
          <zone>
            <entry name="untrust"><network><layer3><member>ethernet1/1</member></layer3></network></entry>
            <entry name="trust"><network><layer3><member>ethernet1/2</member></layer3></network></entry>
          </zone>
          <address>
            <entry name="srv-web"><ip-netmask>10.2.0.20/32</ip-netmask></entry>
            <entry name="sin-uso"><ip-netmask>10.2.0.99/32</ip-netmask></entry>
          </address>
          <service>
            <entry name="tcp-8443"><protocol><tcp><port>8443</port></tcp></protocol></entry>
          </service>
          <rulebase>
            <security>
              <rules>
                <entry name="permit-web"><from><member>any</member></from><to><member>trust</member></to><source><member>any</member></source><destination><member>srv-web</member></destination><application><member>any</member></application><service><member>tcp-8443</member></service><action>allow</action><log-end>no</log-end></entry>
                <entry name="deny-ssh"><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source><destination><member>10.2.0.30</member></destination><application><member>any</member></application><service><member>any</member></service><action>deny</action></entry>
                <entry name="todo"><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source><destination><member>any</member></destination><application><member>any</member></application><service><member>any</member></service><action>allow</action></entry>
                <entry name="despues"><from><member>trust</member></from><to><member>untrust</member></to><source><member>any</member></source><destination><member>any</member></destination><application><member>web-browsing</member></application><service><member>application-default</member></service><action>allow</action></entry>
              </rules>
            </security>
          </rulebase>
        </entry>
      </vsys>
    </entry>
  </devices>
</config>`

const issue = (type: string, extra: Partial<Issue> = {}): Issue => ({
  id: type, type, severity: 'warning', title: `title of ${type}`, detail: '', conversation: null, evidence: {}, ...extra,
})

const fgt = (): ConfigModel => {
  const parsed = parseConfig(FGT)
  assert.equal(parsed.vendor, 'fortios')
  assert.ok(parsed.model)
  return parsed.model
}
const pan = (): ConfigModel => {
  const parsed = parseConfig(PAN)
  assert.equal(parsed.vendor, 'panos')
  assert.ok(parsed.model)
  return parsed.model
}
const codes = (model: ConfigModel, issues: Issue[] = [], other: ConfigModel | null = null) =>
  reviewConfig(model, issues, other).findings.map((f) => f.code)

test('detects the vendor and ignores other text', () => {
  assert.equal(detectVendor(FGT), 'fortios')
  assert.equal(detectVendor(PAN), 'panos')
  assert.equal(detectVendor('hello\nworld'), null)
  assert.equal(parseConfig('just text').model, null)
})

test('FortiOS tokens, ranges and proposals', () => {
  assert.deepEqual(fortiTokens('set name "a b" c').tokens, ['set', 'name', 'a b', 'c'])
  assert.equal(fortiTokens('set comment "open').open, true)
  assert.deepEqual(parseRange('10.0.0.0/24'), { lo: 167772160, hi: 167772415 })
  assert.deepEqual(parseRange('10.0.0.0 255.255.255.0'), { lo: 167772160, hi: 167772415 })
  assert.equal(parseRange('10.0.0.0 255.0.255.0'), null)
  assert.deepEqual(fortiProposal('aes128gcm-prfsha256'), { enc: 'aes128gcm', hash: 'sha256' })
  assert.deepEqual(fortiProposal('aes256gcm'), { enc: 'aes256gcm', hash: null })
  assert.equal(parseXml('<a x="1"><b>t &amp; u</b><c/></a>')?.children[0].text, 't & u')
})

test('secrets are masked and never kept', () => {
  const model = fgt()
  assert.equal(model.masked, 4) // two admin passwords, the PSK and the SNMP community
  assert.equal(JSON.stringify(model.tunnels).includes('abcdefghijklmnop'), false)
  const panModel = pan()
  assert.ok(panModel.masked >= 2) // phash and the pre-shared key
  assert.equal(model.hostname, 'FGT-SEDE1')
  assert.equal(model.version, '7.2.5')
  assert.equal(panModel.hostname, 'PA-SEDE2')
})

test('FortiOS hygiene', () => {
  const model = fgt()
  const findings = reviewConfig(model).findings
  const list = findings.map((f) => f.code)
  for (const code of ['anyAny', 'noLog', 'shadowed', 'adminWan', 'insecureMgmt', 'openAdmins', 'unusedObjects', 'sessionTtl', 'asymroute']) {
    assert.ok(list.includes(code as never), code)
  }
  assert.equal(findings.find((f) => f.code === 'adminWan')?.params.iface, 'wan1')
  assert.deepEqual(findings.find((f) => f.code === 'adminWan')?.fix, ['config system interface', '    edit "wan1"', '        set allowaccess ping', '    next', 'end'])
  assert.equal(findings.find((f) => f.code === 'openAdmins')?.params.list, 'admin')
  assert.equal(findings.find((f) => f.code === 'anyAny')?.severity, 'info') // LAN to internet only
  assert.equal(findings.find((f) => f.code === 'unusedObjects')?.params.list, 'huerfano')
  const shadowed = findings.filter((f) => f.code === 'shadowed').map((f) => f.params.rule)
  assert.deepEqual(shadowed, ['4 «lan-a-web»']) // 7 and 8 go to another interface
})

test('PAN-OS hygiene', () => {
  const findings = reviewConfig(pan()).findings
  const list = findings.map((f) => f.code)
  for (const code of ['anyAny', 'noLog', 'shadowed', 'adminWan', 'insecureMgmt', 'openAdmins', 'unusedObjects']) {
    assert.ok(list.includes(code as never), code)
  }
  assert.ok(!list.includes('sessionTtl'))
  assert.equal(findings.find((f) => f.code === 'adminWan')?.params.protocols, 'https, ssh, telnet')
  assert.equal(findings.find((f) => f.code === 'shadowed')?.params.rule, 'despues')
  assert.equal(findings.find((f) => f.code === 'anyAny')?.severity, 'warning')
  assert.equal(findings.find((f) => f.code === 'unusedObjects')?.params.list, 'sin-uso')
})

test('policy lookup for blocked SYNs', () => {
  const model = fgt()
  // 10.1.1.5 -> 10.2.0.8:445: rule 3 (all/all/ALL) matches first.
  assert.equal(lookupPolicy(model, '10.1.1.5', '10.2.0.8', 6, 445).rule?.id, '3')
  const panModel = pan()
  assert.equal(lookupPolicy(panModel, '10.1.1.5', '10.2.0.30', 6, 22).rule?.id, 'deny-ssh')
  assert.equal(lookupPolicy(panModel, '10.1.1.5', '10.2.0.20', 6, 8443).rule?.id, 'permit-web')
  const findings = reviewConfig(panModel, [
    issue('tcp_syn_rst', { conversation: '10.1.1.5:51000 <-> 10.2.0.30:22' }),
    issue('tcp_syn_unanswered', { conversation: '10.1.1.5:51001 <-> 10.2.0.20:8443' }),
  ]).findings.filter((f) => f.fromCapture)
  assert.deepEqual(findings.map((f) => f.code), ['policyDeny', 'policyAllow'])
  assert.equal(findings[0].params.rule, 'deny-ssh')
})

test('capture-linked MSS and SIP checks', () => {
  const model = fgt()
  assert.ok(codes(model, [issue('mss_not_clamped')]).includes('mssMissing'))
  const sip = reviewConfig(model, [issue('sip_no_response')]).findings.find((f) => f.code === 'sipAlg')
  assert.ok(sip)
  assert.equal(sip.params.mode, 'proxy')
  assert.ok(codes(pan(), [issue('mss_not_clamped')]).includes('mssSomewhere')) // ethernet1/2 clamps
  assert.ok(codes(pan(), [issue('sip_call_failures')]).includes('sipAlg'))
  assert.ok(codes(model, [issue('ike_no_response')]).includes('ikeOtherSide'))
  assert.ok(!codes(model, [issue('ike_no_response')], pan()).includes('ikeOtherSide'))
})

test('VPN comparison between FortiGate and Palo Alto', () => {
  const findings = reviewConfig(fgt(), [], pan()).findings
  const list = findings.map((f) => f.code)
  assert.ok(list.includes('vpnDh')) // 14 vs 19
  assert.ok(list.includes('vpnSelectors')) // 10.1.1.0/24 vs 10.1.2.0/24
  assert.ok(list.includes('vpnLifetime') === false) // 3600 both
  assert.ok(!list.includes('vpnP1'))
  assert.ok(!list.includes('vpnP2'))
  assert.ok(!list.includes('vpnPfs'))
  assert.ok(!list.includes('vpnVersion'))
  assert.equal(findings.find((f) => f.code === 'vpnDh')?.params.b, '19')
})

test('names from the config reach commands only when plain', () => {
  assert.equal(cleanObjectName('wan1'), 'wan1')
  assert.equal(cleanObjectName('x"\nexecute factoryreset'), '<name>')
  assert.equal(cleanObjectName(' lead'), '<name>')
  const evil = FGT.replace('edit "wan1"', 'edit "wan1\\"; execute factoryreset"').replace(/"wan1"/g, '"wan1\\"; execute factoryreset"')
  const fix = reviewConfig(parseConfig(evil).model as ConfigModel).findings.find((f) => f.code === 'adminWan')?.fix ?? []
  assert.ok(fix.includes('    edit "<interface>"'))
  assert.ok(!fix.join('\n').includes('factoryreset'))
})

test('every finding has its texts in both languages', () => {
  for (const lang of ['es', 'en'] as const) {
    for (const code of CONFIG_FINDING_CODES) {
      for (const part of ['title', 'what', 'fix']) {
        const key = `configReview.finding.${code}.${part}`
        assert.notEqual(translate(lang, key), key, `${lang} ${key}`)
      }
    }
  }
})
