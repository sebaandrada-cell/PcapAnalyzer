import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  FINDING_CODES,
  cleanHost,
  cleanPort,
  collectCommands,
  detectKind,
  parseFirewallOutput,
} from './firewallOutput.ts'
import { translate } from './i18n.ts'

// Synthetic samples in the shape the vendors print (FortiOS 7.x, PAN-OS 10/11,
// ASA 9.x). They are not captured from real devices: swap in real output when
// the owner provides some.
const FGT_DENY = `
2026-12-15 10:42:13 id=65308 trace_id=1 func=print_pkt_detail line=5895 msg="vd-root:0 received a packet(proto=6, 10.1.1.5:51234->10.2.0.8:445) tun_id=0.0.0.0 from port2. flag [S], seq 3528611, ack 0, win 64240"
2026-12-15 10:42:13 id=65308 trace_id=1 func=init_ip_session_common line=6076 msg="allocate a new session-0001e2a3, tun_id=0.0.0.0"
2026-12-15 10:42:13 id=65308 trace_id=1 func=vf_ip_route_input_common line=2605 msg="find a route: flag=04000000 gw-10.2.0.8 via port3"
2026-12-15 10:42:13 id=65308 trace_id=1 func=fw_forward_handler line=881 msg="Denied by forward policy check (policy 0)"
2026-12-15 10:42:14 id=65308 trace_id=2 func=print_pkt_detail line=5895 msg="vd-root:0 received a packet(proto=6, 10.1.1.5:51234->10.2.0.8:445) tun_id=0.0.0.0 from port2. flag [S], seq 3528611, ack 0, win 64240"
2026-12-15 10:42:14 id=65308 trace_id=2 func=fw_forward_handler line=881 msg="Denied by forward policy check (policy 0)"
`

const FGT_ALLOW_IPSEC = `
id=20085 trace_id=7 func=print_pkt_detail line=5895 msg="vd-root:0 received a packet(proto=1, 10.1.1.5:1->192.168.50.10:2048) tun_id=0.0.0.0 from port2. type=8, code=0, id=1, seq=1."
id=20085 trace_id=7 func=vf_ip_route_input_common line=2605 msg="find a route: flag=04000000 gw-198.51.100.2 via vpn-sede2"
id=20085 trace_id=7 func=fw_forward_handler line=1016 msg="Allowed by Policy-12:"
id=20085 trace_id=7 func=ipsecdev_hard_start_xmit line=669 msg="enter IPsec interface-vpn-sede2"
id=20085 trace_id=7 func=_ipsecdev_hard_start_xmit line=229 msg="encrypted, and send to 198.51.100.2 with source 203.0.113.1"
id=20085 trace_id=8 func=print_pkt_detail line=5895 msg="vd-root:0 received a packet(proto=6, 10.1.1.9:40000->192.168.60.4:443) tun_id=0.0.0.0 from port2. flag [S], seq 1, ack 0, win 64240"
id=20085 trace_id=8 func=ipsec_common_output4 line=890 msg="No matching IPsec selector, drop"
id=20085 trace_id=9 func=print_pkt_detail line=5895 msg="vd-root:0 received a packet(proto=6, 172.16.0.9:5000->10.0.0.1:443) tun_id=0.0.0.0 from wan1. flag [S], seq 1, ack 0, win 64240"
id=20085 trace_id=9 func=ip_route_input_slow line=2280 msg="reverse path check fail, drop"
id=20085 trace_id=10 func=print_pkt_detail line=5895 msg="vd-root:0 received a packet(proto=6, 203.0.113.77:6000->203.0.113.1:22) tun_id=0.0.0.0 from wan1. flag [S], seq 1, ack 0, win 64240"
id=20085 trace_id=10 func=fw_local_in_handler line=474 msg="iprope_in_check() check failed on policy 0, drop"
id=20085 trace_id=11 func=print_pkt_detail line=5895 msg="vd-root:0 received a packet(proto=6, 10.1.1.5:1->10.2.0.8:80) tun_id=0.0.0.0 from port2. flag [S]"
id=20085 trace_id=11 func=something line=1 msg="packet dropped by brand new reason"
`

const PAN_COUNTERS = `
Global counters:
Elapsed time since last sampling: 12.345 seconds

name                                   value     rate severity  category  aspect    description
--------------------------------------------------------------------------------
pkt_recv                                  180       14 info      packet    pktproc   Packets received
flow_policy_deny                           12        1 drop      flow      session   Session setup: denied by policy
flow_fwd_l3_noroute                         3        0 drop      flow      forward   Packets dropped: no route
flow_tcp_non_syn_drop                      40        3 drop      flow      session   Packets dropped: non-SYN TCP without session match
flow_dos_syncookies_cookie_fail             2        0 drop      flow      dos       Packets dropped: SYN cookie check failed
flow_rcv_dot1q_tag_err                      5        0 drop      flow      parse     Packets dropped: 802.1q tag not configured
flow_host_service_deny                      0        0 drop      flow      mgmt      Device management session denied
--------------------------------------------------------------------------------
Total counters shown: 7
`

const PAN_POLICY_DENY = `
"interzone-default; index: 48" {
        from trust;
        source any;
        source-region none;
        to untrust;
        destination any;
        destination-region none;
        category any;
        application/service 0:any/any/any/any;
        action deny;
        icmp-unreachable: no
        terminal yes;
}
`

const PAN_POLICY_ALLOW = `
"allow-web; index: 5" {
        from trust;
        to untrust;
        action allow;
}
`

const ASA_TRACER = `
Phase: 1
Type: ROUTE-LOOKUP
Subtype: Resolve Egress Interface
Result: ALLOW
Config:
Additional Information:
found next-hop 10.2.0.8 using egress ifc  dmz

Phase: 2
Type: ACCESS-LIST
Subtype:
Result: DROP
Config:
Implicit Rule
Additional Information:

Result:
input-interface: inside
input-status: up
input-line-status: up
output-interface: dmz
output-status: up
output-line-status: up
Action: drop
Drop-reason: (acl-drop) Flow is denied by configured rule
`

const ASA_ASP = `
Frame drop:
  Flow is denied by configured rule (acl-drop)                            1234
  No route to host (no-route)                                                5
  Slowpath security checks failed (sp-security-failed)                       7
  Unused reason (some-zero)                                                  0

Last clearing: Never

Flow drop:
  NAT failed (nat-failed)                                                    2
`

test('detects each supported format', () => {
  assert.equal(detectKind(FGT_DENY), 'fortigate_flow')
  assert.equal(detectKind(PAN_COUNTERS), 'paloalto_counters')
  assert.equal(detectKind(PAN_POLICY_DENY), 'paloalto_policy_match')
  assert.equal(detectKind(ASA_TRACER), 'asa_packet_tracer')
  assert.equal(detectKind(ASA_ASP), 'asa_asp_drop')
  assert.equal(detectKind('hello world'), null)
  assert.equal(parseFirewallOutput('just some text').kind, null)
})

test('FortiGate implicit deny: one trace with the packet, route and repeats merged', () => {
  const parsed = parseFirewallOutput(FGT_DENY)
  assert.equal(parsed.traces.length, 1)
  const [trace] = parsed.traces
  assert.equal(trace.verdict, 'dropped')
  assert.equal(trace.proto, 'TCP')
  assert.equal(trace.src, '10.1.1.5:51234')
  assert.equal(trace.dst, '10.2.0.8:445')
  assert.equal(trace.ingress, 'port2')
  assert.equal(trace.egress, 'port3')
  assert.equal(trace.repeats, 2)
  assert.deepEqual(trace.findings.map((f) => f.code), ['fgtImplicitDeny'])
  assert.ok(trace.steps.includes('in:port2'))
  assert.ok(trace.steps.includes('route:port3:10.2.0.8'))
  assert.ok(trace.steps.includes('session:new:0001e2a3'))
})

test('FortiGate allowed into IPsec, selector, RPF, local-in and unknown drops', () => {
  const traces = parseFirewallOutput(FGT_ALLOW_IPSEC).traces
  const byId = Object.fromEntries(traces.map((trace) => [trace.id, trace]))
  assert.equal(byId['7'].verdict, 'allowed')
  assert.equal(byId['7'].proto, 'ICMP')
  assert.equal(byId['7'].egress, 'vpn-sede2')
  assert.deepEqual(byId['7'].findings.map((f) => [f.code, f.params.policy]), [['fgtAllowed', '12']])
  assert.ok(byId['7'].steps.includes('encrypted:198.51.100.2'))
  assert.equal(byId['8'].findings[0].code, 'fgtIpsecSelector')
  assert.equal(byId['9'].findings[0].code, 'fgtRpf')
  assert.equal(byId['10'].findings[0].code, 'fgtLocalIn')
  assert.equal(byId['11'].findings[0].code, 'fgtOtherDrop')
  assert.equal(byId['11'].findings[0].params.message, 'packet dropped by brand new reason')
  for (const id of ['8', '9', '10', '11']) assert.equal(byId[id].verdict, 'dropped')
})

test('explicit FortiGate deny policy keeps the policy number', () => {
  const text = 'id=1 trace_id=3 func=fw_forward_handler line=881 msg="Denied by forward policy check (policy 27)"'
  const [trace] = parseFirewallOutput(text).traces
  assert.equal(trace.findings[0].code, 'fgtPolicyDeny')
  assert.equal(trace.findings[0].params.policy, '27')
})

test('Palo Alto counters: only drops above zero, largest first, known ones explained', () => {
  const findings = parseFirewallOutput(PAN_COUNTERS).findings
  assert.deepEqual(findings.map((f) => f.code), ['panNonSyn', 'panPolicyDeny', 'panOtherDrop', 'panNoRoute', 'panDos'])
  assert.equal(findings[0].params.value, 40)
  assert.equal(findings[2].params.description, 'Packets dropped: 802.1q tag not configured')
})

test('Palo Alto policy match: default deny and a named allow', () => {
  const deny = parseFirewallOutput(PAN_POLICY_DENY).findings
  assert.deepEqual(deny.map((f) => [f.code, f.params.rule, f.params.index]), [['panDefaultDeny', 'interzone-default', '48']])
  const allow = parseFirewallOutput(PAN_POLICY_ALLOW).findings
  assert.deepEqual(allow.map((f) => [f.code, f.params.rule]), [['panRuleAllow', 'allow-web']])
})

test('ASA packet-tracer: phases, interfaces, ACL phase and drop reason', () => {
  const [trace] = parseFirewallOutput(ASA_TRACER).traces
  assert.equal(trace.verdict, 'dropped')
  assert.equal(trace.ingress, 'inside')
  assert.equal(trace.egress, 'dmz')
  assert.deepEqual(trace.steps, ['phase:1:ROUTE-LOOKUP/Resolve Egress Interface:ALLOW', 'phase:2:ACCESS-LIST:DROP'])
  assert.deepEqual(trace.findings.map((f) => f.code), ['asaAclPhase', 'asaAclDrop'])
  assert.equal(trace.findings[0].params.config, 'Implicit Rule')
})

test('ASA show asp drop: counts sorted, zero rows skipped', () => {
  const findings = parseFirewallOutput(ASA_ASP).findings
  assert.deepEqual(findings.map((f) => [f.params.reason, f.params.value]), [
    ['acl-drop', 1234], ['sp-security-failed', 7], ['no-route', 5], ['nat-failed', 2],
  ])
  assert.equal(findings[0].code, 'asaAclDrop')
  assert.equal(findings[1].code, 'asaOtherDrop')
  assert.equal(findings[3].params.section, 'flow')
})

test('every finding code has title, what and fix in both languages', () => {
  for (const lang of ['es', 'en'] as const) {
    for (const code of FINDING_CODES) {
      for (const part of ['title', 'what', 'fix']) {
        const key = `fwOutput.finding.${code}.${part}`
        assert.notEqual(translate(lang, key), key, `${lang} ${key}`)
      }
    }
  }
})

test('collect commands only take a real IP and port', () => {
  assert.equal(cleanHost('10.2.0.8'), '10.2.0.8')
  assert.equal(cleanHost('10.2.0.300'), null)
  assert.equal(cleanHost('10.2.0.8; rm -rf /'), null)
  assert.equal(cleanHost('2001:DB8::1'), '2001:db8::1')
  assert.equal(cleanPort('445'), '445')
  assert.equal(cleanPort('70000'), null)
  const fgt = collectCommands('fortigate', '10.2.0.8', '445')
  assert.ok(fgt.includes('diagnose debug flow filter addr 10.2.0.8'))
  assert.ok(fgt.includes('diagnose debug flow filter port 445'))
  const unsafe = collectCommands('fortigate', '10.2.0.8 && reboot', 'x')
  assert.ok(unsafe.includes('diagnose debug flow filter addr <ip>'))
  assert.ok(!unsafe.some((line) => line.includes('reboot')))
  assert.ok(collectCommands('asa', '', '').some((line) => line.startsWith('packet-tracer input')))
  assert.ok(collectCommands('paloalto', '1.2.3.4', '').some((line) => line.includes('show counter global')))
})
