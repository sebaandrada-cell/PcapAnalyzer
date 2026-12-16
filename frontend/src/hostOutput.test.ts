import { test } from 'node:test'
import assert from 'node:assert/strict'
import { HOST_FINDING_CODES, detectHostKinds, isPrivateIp, parseHops, parseHostOutput } from './hostOutput.ts'
import { detectKind, parseFirewallOutput, parsePaloAltoSession } from './firewallOutput.ts'
import { translate } from './i18n.ts'

// Synthetic outputs in the usual Windows 11 / Linux / PAN-OS 10 layouts (not from real machines).
const IPCONFIG_ES = `
Configuración IP de Windows

   Nombre de host. . . . . . . . . : PC-CONTA01
   Sufijo DNS principal  . . . . . : empresa.local
   Tipo de nodo. . . . . . . . . . : híbrido

Adaptador de Ethernet Ethernet:

   Sufijo DNS específico para la conexión. . : empresa.local
   DHCP habilitado . . . . . . . . . . . . . : sí
   Dirección IPv4. . . . . . . . . . . . . . : 10.1.1.50(Preferido)
   Máscara de subred . . . . . . . . . . . . : 255.255.255.0
   Puerta de enlace predeterminada . . . . . : 10.1.1.1
   Servidores DNS. . . . . . . . . . . . . . : 8.8.8.8
                                               10.1.1.10

Adaptador de LAN inalámbrica Wi-Fi:

   DHCP habilitado . . . . . . . . . . . . . : sí
   Dirección IPv4 de configuración automática: 169.254.20.7(Preferido)
   Puerta de enlace predeterminada . . . . . : fe80::1%14
                                               192.168.1.1
`

const ROUTE_PRINT = `
IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0        10.1.1.1       10.1.1.50     25
          0.0.0.0          0.0.0.0     192.168.1.1   192.168.1.34     35
        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331
`

const WLAN = `
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Intel(R) Wi-Fi 6 AX201 160MHz
    State                  : connected
    SSID                   : OFICINA
    BSSID                  : 12:34:56:78:9a:bc
    Network type           : Infrastructure
    Radio type             : 802.11g
    Channel                : 6
    Receive rate (Mbps)    : 12
    Transmit rate (Mbps)   : 18
    Signal                 : 27%
`

const LINUX = `1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000
    inet 127.0.0.1/8 scope host lo
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1400 qdisc fq_codel state UP group default qlen 1000
    inet 10.1.1.60/24 brd 10.1.1.255 scope global eth0
3: wlan0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP group default qlen 1000
    inet 169.254.3.4/16 scope link wlan0
default via 10.1.1.1 dev eth0 proto dhcp metric 100
default via 192.168.1.1 dev wlan0 proto dhcp metric 100
10.1.1.0/24 dev eth0 proto kernel scope link src 10.1.1.60
`

const TRACERT = `
Traza a la dirección srv.example [203.0.113.80]
sobre un máximo de 30 saltos:

  1    <1 ms    <1 ms    <1 ms  10.1.1.1
  2     8 ms     7 ms     9 ms  100.64.0.1
  3   140 ms   138 ms   142 ms  198.51.100.9
  4   145 ms   139 ms   141 ms  198.51.100.33
  5     *        *        *     Tiempo de espera agotado para esta solicitud.
  6     *        *        *     Tiempo de espera agotado para esta solicitud.
  7     *        *        *     Tiempo de espera agotado para esta solicitud.
`

const TRACEROUTE = `traceroute to 203.0.113.80 (203.0.113.80), 30 hops max, 60 byte packets
 1  10.1.1.1 (10.1.1.1)  0.412 ms  0.388 ms  0.371 ms
 2  100.64.0.1 (100.64.0.1)  7.902 ms  8.120 ms  7.774 ms
 3  203.0.113.80 (203.0.113.80)  12.101 ms  11.930 ms  12.402 ms
`

const NSLOOKUP = `Servidor:  dns.google
Address:  8.8.8.8

*** dns.google no encuentra intranet.empresa.local: Non-existent domain
`

const DIG = `
; <<>> DiG 9.18.28 <<>> intranet.empresa.local
;; global options: +cmd
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 4242
;; flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; Query time: 1840 msec
;; SERVER: 10.1.1.10#53(10.1.1.10) (UDP)
`

const PAN_SESSION = `
--------------------------------------------------------------------------------
Session          8237

        c2s flow:
                source:      10.1.1.5 [trust]
                dst:         203.0.113.50
                proto:       6
                sport:       51234           dport:      443
                state:       ACTIVE          type:       FLOW
                src user:    unknown
                dst user:    unknown

        s2c flow:
                source:      203.0.113.50 [untrust]
                dst:         198.51.100.1
                proto:       6
                sport:       443             dport:      40001
                state:       ACTIVE          type:       FLOW
                src user:    unknown
                dst user:    unknown

        start time                           : Tue Dec 15 10:42:13 2026
        timeout                              : 30 sec
        total byte count(c2s)                : 222
        total byte count(s2c)                : 0
        layer7 packet count(c2s)             : 3
        layer7 packet count(s2c)             : 0
        vsys                                 : vsys1
        application                          : incomplete
        rule                                 : allow-web
        address/port translation             : source
        nat-rule                             : snat-internet(vsys1)
        ingress interface                    : ethernet1/2
        egress interface                     : ethernet1/1
        end-reason                           : aged-out
`

const codes = (text: string) => parseHostOutput(text, detectHostKinds(text)).map((f) => f.code)

test('detects each host output', () => {
  assert.deepEqual(detectHostKinds(IPCONFIG_ES), ['win_ipconfig'])
  assert.deepEqual(detectHostKinds(ROUTE_PRINT), ['win_route'])
  assert.deepEqual(detectHostKinds(WLAN), ['win_wlan'])
  assert.deepEqual(detectHostKinds(LINUX), ['linux_ip'])
  assert.deepEqual(detectHostKinds(TRACERT), ['traceroute'])
  assert.deepEqual(detectHostKinds(NSLOOKUP), ['nslookup'])
  assert.deepEqual(detectHostKinds(DIG), ['dig'])
  assert.equal(detectKind(IPCONFIG_ES + ROUTE_PRINT), 'win_ipconfig')
  assert.deepEqual(parseFirewallOutput(IPCONFIG_ES + ROUTE_PRINT).also, ['win_route'])
  assert.equal(detectKind(PAN_SESSION), 'paloalto_session')
})

test('ipconfig /all in Spanish', () => {
  const findings = parseHostOutput(IPCONFIG_ES, ['win_ipconfig'])
  assert.deepEqual(findings.map((f) => f.code), ['hostApipa', 'hostMultiGateway', 'hostPublicDnsDomain'])
  assert.equal(findings[0].params.ip, '169.254.20.7')
  assert.equal(findings[2].params.dns, '8.8.8.8')
  assert.equal(findings[2].params.domain, 'empresa.local')
})

test('route print, wlan and ip a / ip r', () => {
  const route = parseHostOutput(ROUTE_PRINT, ['win_route'])
  assert.equal(route[0].code, 'hostMultiDefaultRoute')
  assert.equal(route[0].params.best, '10.1.1.1')
  assert.deepEqual(codes(WLAN), ['hostWifiWeak', 'hostWifiSlow', 'hostWifiLegacy'])
  assert.equal(parseHostOutput(WLAN, ['win_wlan'])[0].severity, 'critical')
  assert.deepEqual(codes(LINUX), ['hostLowMtu', 'hostApipa', 'hostMultiDefaultRoute'])
})

test('traceroute: where it stops and where latency jumps', () => {
  const hops = parseHops(TRACERT)
  assert.equal(hops.target, '203.0.113.80')
  assert.equal(hops.hops.length, 7)
  assert.equal(hops.hops[0].rtts[0], 0.5)
  const findings = parseHostOutput(TRACERT, ['traceroute'])
  assert.deepEqual(findings.map((f) => f.code), ['hostTraceStops', 'hostTraceJump'])
  assert.equal(findings[0].params.ip, '198.51.100.33')
  assert.equal(findings[1].params.hop, 3)
  assert.deepEqual(codes(TRACEROUTE), [])
})

test('nslookup and dig', () => {
  assert.deepEqual(codes(NSLOOKUP), ['hostDnsNx', 'hostDnsPublic'])
  assert.deepEqual(codes(DIG), ['hostDnsServfail', 'hostDnsSlow'])
  assert.equal(parseHostOutput(DIG, ['dig'])[1].params.ms, 1840)
  assert.deepEqual(codes(DIG.replace(/;; Got answer:[\s\S]*/, ';; connection timed out; no servers could be reached\n')), ['hostDnsTimeout'])
  assert.equal(isPrivateIp('10.1.1.10'), true)
  assert.equal(isPrivateIp('8.8.8.8'), false)
})

test('Palo Alto show session id', () => {
  const findings = parsePaloAltoSession(PAN_SESSION)
  assert.deepEqual(findings.map((f) => f.code), ['panSessionSummaryNat', 'panSessionNoReply', 'panSessionIncomplete'])
  assert.equal(findings[0].params.natText, '198.51.100.1:40001')
  assert.equal(findings[0].params.rule, 'allow-web')
  assert.equal(findings[0].params.fromZone, 'trust')
  assert.equal(findings[0].params.toZone, 'untrust')
  const reset = parsePaloAltoSession(PAN_SESSION.replace('total byte count(s2c)                : 0', 'total byte count(s2c)                : 60').replace('aged-out', 'tcp-rst-from-server'))
  assert.deepEqual(reset.map((f) => f.code), ['panSessionSummaryNat', 'panSessionIncomplete', 'panSessionReset'])
})

test('every host finding has its texts in both languages', () => {
  for (const lang of ['es', 'en'] as const) {
    for (const code of HOST_FINDING_CODES) {
      for (const part of ['title', 'what', 'fix']) {
        const key = `fwOutput.finding.${code}.${part}`
        assert.notEqual(translate(lang, key), key, `${lang} ${key}`)
      }
    }
    for (const kind of ['fortigate_sniffer', 'paloalto_session', 'win_ipconfig', 'win_route', 'win_wlan', 'linux_ip', 'traceroute', 'nslookup', 'dig']) {
      assert.notEqual(translate(lang, `fwOutput.kind.${kind}`), `fwOutput.kind.${kind}`)
    }
  }
})
