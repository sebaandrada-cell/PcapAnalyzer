// Vendor CLI for a detected issue: what to type to fix it, to check it and to
// undo the change. Deterministic templates, reviewed by hand; values from the
// capture are only used after validation (IP, port, MAC, DNS name, number),
// because a capture is untrusted input and these lines get pasted into a
// firewall or a shell. Anything that cannot be validated stays a <placeholder>.
// Pure module: `node --test src/issueCommands.test.ts`.
import type { Issue } from './api.ts'
import { cleanHost, cleanPort } from './firewallOutput.ts'

export type CmdVendor = 'fortios' | 'panos' | 'asa' | 'ios' | 'aoscx' | 'windows' | 'linux'
export const CMD_VENDORS: CmdVendor[] = ['fortios', 'panos', 'asa', 'ios', 'aoscx', 'windows', 'linux']

export interface CommandSet {
  /** Lines that change something. Empty when the recipe only checks. */
  apply: string[]
  /** Lines that show whether the problem is there (or gone after the change). */
  verify: string[]
  /** Lines that take the change back. */
  undo: string[]
}

export interface IssueCommands {
  /** i18n key under issueCommands.recipe.<recipe> (what the commands do). */
  recipe: string
  byVendor: Partial<Record<CmdVendor, CommandSet>>
}

const num = (value: unknown): number | null => (typeof value === 'number' && Number.isFinite(value) ? value : null)
const str = (value: unknown): string | null => (typeof value === 'string' && value !== '' ? value : null)

/** A MAC address in canonical lower-case aa:bb:cc:dd:ee:ff form, or null. */
export function cleanMac(value: unknown): string | null {
  const mac = str(value)?.trim().toLowerCase().replace(/-/g, ':') ?? null
  return mac && /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac) ? mac : null
}

/** A DNS name made only of hostname characters, or null. */
export function cleanName(value: unknown): string | null {
  const name = str(value)?.trim() ?? null
  return name && name.length <= 253 && /^[A-Za-z0-9_](?:[A-Za-z0-9_.-]*[A-Za-z0-9_.])?$/.test(name) ? name : null
}

const ciscoMac = (mac: string): string => {
  const hex = mac.replace(/:/g, '')
  return `${hex.slice(0, 4)}.${hex.slice(4, 8)}.${hex.slice(8, 12)}`
}

const host = (value: unknown): string | null => {
  const text = str(value)
  return text ? cleanHost(text) : null
}

/** "a:p <-> b:p" (the backend's conversation label) into validated endpoints. */
function endpoints(issue: Issue): { src: string | null; dst: string | null; dport: string | null } {
  const label = issue.conversation ?? ''
  const m = label.match(/^\[?([0-9a-fA-F:.]+?)\]?:(\d+) <-> \[?([0-9a-fA-F:.]+?)\]?:(\d+)$/)
  if (!m) return { src: null, dst: null, dport: null }
  return { src: cleanHost(m[1]), dst: cleanHost(m[3]), dport: cleanPort(m[4]) }
}

function target(issue: Issue): { dst: string; dport: string; known: boolean; src: string } {
  const ev = issue.evidence
  const conv = endpoints(issue)
  const dst = host(ev['dst']) ?? conv.dst
  const portValue = num(ev['dst_port'])
  const dport = (portValue !== null ? cleanPort(String(portValue)) : null) ?? conv.dport
  const clients = Array.isArray(ev['clients']) ? ev['clients'] : []
  const src = host(clients[0]) ?? conv.src
  return { dst: dst ?? '<ip>', dport: dport ?? '<port>', known: dst !== null && dport !== null, src: src ?? '<source-ip>' }
}

const v6 = (ip: string): boolean => ip.includes(':')
const prefix = (ip: string): string => (v6(ip) ? `${ip}/128` : `${ip}/32`)

// ---------------------------------------------------------------- recipes

function blocked(issue: Issue): IssueCommands {
  const { dst, dport, src } = target(issue)
  const obj = `h-${dst.replace(/[<>]/g, '').replace(/:/g, '_')}`
  const svc = `tcp-${dport.replace(/[<>]/g, '')}`
  const rule = `allow-${obj.slice(2)}-${dport.replace(/[<>]/g, '')}`
  return {
    recipe: 'blocked',
    byVendor: {
      fortios: {
        verify: [
          'diagnose debug reset',
          `diagnose debug flow filter addr ${dst}`,
          `diagnose debug flow filter port ${dport}`,
          'diagnose debug flow show function-name enable',
          'diagnose debug flow trace start 20',
          'diagnose debug enable',
          '# reproduce',
          'diagnose debug disable',
        ],
        apply: [
          'config firewall address',
          `    edit "${obj}"`,
          `        set subnet ${dst} 255.255.255.255`,
          '    next',
          'end',
          'config firewall service custom',
          `    edit "${svc}"`,
          `        set tcp-portrange ${dport}`,
          '    next',
          'end',
          'config firewall policy',
          '    edit 0',
          `        set name "${rule}"`,
          '        set srcintf "<in-interface>"',
          '        set dstintf "<out-interface>"',
          '        set srcaddr "all"',
          `        set dstaddr "${obj}"`,
          '        set action accept',
          '        set schedule "always"',
          `        set service "${svc}"`,
          '        set logtraffic all',
          '    next',
          'end',
        ],
        undo: [
          'config firewall policy',
          '    delete <policy-id>',
          'end',
          'config firewall service custom',
          `    delete "${svc}"`,
          'end',
          'config firewall address',
          `    delete "${obj}"`,
          'end',
        ],
      },
      panos: {
        verify: [
          `test security-policy-match from <zone-from> to <zone-to> source ${src} destination ${dst} destination-port ${dport} protocol 6`,
          `show session all filter destination ${dst} destination-port ${dport}`,
        ],
        apply: [
          'configure',
          `set address ${obj} ip-netmask ${prefix(dst)}`,
          `set service ${svc} protocol tcp port ${dport}`,
          `set rulebase security rules ${rule} from <zone-from> to <zone-to> source any destination ${obj} application any service ${svc} action allow`,
          `move rulebase security rules ${rule} top`,
          'commit',
        ],
        undo: [
          'configure',
          `delete rulebase security rules ${rule}`,
          `delete service ${svc}`,
          `delete address ${obj}`,
          'commit',
        ],
      },
      asa: {
        verify: [
          `packet-tracer input <in-interface> tcp ${src} 12345 ${dst} ${dport} detailed`,
          'show running-config access-group',
        ],
        apply: [`access-list <acl-in> line 1 extended permit tcp any host ${dst} eq ${dport}`],
        undo: [`no access-list <acl-in> line 1 extended permit tcp any host ${dst} eq ${dport}`],
      },
      windows: {
        verify: [
          `Get-NetTCPConnection -LocalPort ${dport} -State Listen`,
          `Get-NetFirewallPortFilter -Protocol TCP | Where-Object LocalPort -eq '${dport}' | Get-NetFirewallRule | Select-Object DisplayName,Enabled,Action`,
          `Test-NetConnection ${dst} -Port ${dport}`,
        ],
        apply: [
          `New-NetFirewallRule -DisplayName "PcapAnalyzer TCP ${dport}" -Direction Inbound -Protocol TCP -LocalPort ${dport} -Action Allow`,
        ],
        undo: [`Remove-NetFirewallRule -DisplayName "PcapAnalyzer TCP ${dport}"`],
      },
      linux: {
        verify: [
          `sudo ss -ltnp 'sport = :${dport}'`,
          'sudo firewall-cmd --list-all',
          `nc -vz ${dst} ${dport}`,
        ],
        apply: [`sudo firewall-cmd --add-port=${dport}/tcp`],
        undo: [`sudo firewall-cmd --remove-port=${dport}/tcp`],
      },
    },
  }
}

function mtu(issue: Issue): IssueCommands {
  const ev = issue.evidence
  const recommended = num(ev['recommended_mss'])
  const pathMtu = num(ev['path_mtu']) ?? num(ev['tunnel_mtu'])
  const mssValue = recommended ?? (pathMtu !== null ? pathMtu - 40 : null)
  const mss = mssValue !== null && mssValue >= 536 && mssValue <= 1460 ? String(Math.floor(mssValue)) : '<mss>'
  const mtuText = mss === '<mss>' ? '<mtu>' : String(Number(mss) + 40)
  const adjustment = mss === '<mss>' ? '<1500 - mss>' : String(1500 - Number(mss))
  const peer = host(ev['peer_b']) ?? host(ev['router']) ?? '<peer-ip>'
  return {
    recipe: 'mss',
    byVendor: {
      fortios: {
        verify: [
          'show firewall policy <policy-id>',
          `diagnose sniffer packet any 'host ${peer} and tcp[13] & 2 != 0' 4 20`,
        ],
        apply: [
          'config firewall policy',
          '    edit <policy-id>',
          `        set tcp-mss-sender ${mss}`,
          `        set tcp-mss-receiver ${mss}`,
          '    next',
          'end',
        ],
        undo: [
          'config firewall policy',
          '    edit <policy-id>',
          '        unset tcp-mss-sender',
          '        unset tcp-mss-receiver',
          '    next',
          'end',
        ],
      },
      panos: {
        verify: ['show interface <ethernet1/2>'],
        apply: [
          'configure',
          `set network interface ethernet <ethernet1/2> layer3 adjust-tcp-mss enable yes ipv4-mss-adjustment ${adjustment}`,
          'commit',
        ],
        undo: [
          'configure',
          'set network interface ethernet <ethernet1/2> layer3 adjust-tcp-mss enable no',
          'commit',
        ],
      },
      asa: {
        verify: ['show running-config sysopt'],
        apply: [`sysopt connection tcpmss ${mss}`],
        undo: ['sysopt connection tcpmss 1380'],
      },
      ios: {
        verify: ['show running-config interface <Tunnel0>', 'show interfaces <Tunnel0> | include MTU'],
        apply: ['interface <Tunnel0>', ` ip tcp adjust-mss ${mss}`, ` ip mtu ${mtuText}`],
        undo: ['interface <Tunnel0>', ' no ip tcp adjust-mss', ' no ip mtu'],
      },
      linux: {
        verify: ['sudo iptables -t mangle -L FORWARD -n -v'],
        apply: [`sudo iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss ${mss}`],
        undo: [`sudo iptables -t mangle -D FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss ${mss}`],
      },
      windows: {
        verify: ['netsh interface ipv4 show subinterfaces', `ping -f -l ${mss === '<mss>' ? '<size>' : Number(mss) + 12} ${peer}`],
        apply: [`netsh interface ipv4 set subinterface "<Ethernet>" mtu=${mtuText} store=active`],
        undo: ['netsh interface ipv4 set subinterface "<Ethernet>" mtu=1500 store=active'],
      },
    },
  }
}

function rogueDhcp(issue: Issue): IssueCommands {
  const servers = Array.isArray(issue.evidence['servers']) ? issue.evidence['servers'] : []
  const macs = servers
    .flatMap((server) => (server && typeof server === 'object' ? ((server as Record<string, unknown>)['macs'] as unknown[]) ?? [] : []))
    .map(cleanMac)
    .filter((mac): mac is string => mac !== null)
    .slice(0, 3)
  const shownMacs = macs.length > 0 ? macs : ['<mac>']
  return {
    recipe: 'dhcpSnooping',
    byVendor: {
      ios: {
        verify: [
          ...shownMacs.map((mac) => `show mac address-table address ${mac === '<mac>' ? mac : ciscoMac(mac)}`),
          'show ip dhcp snooping',
        ],
        apply: [
          'ip dhcp snooping',
          'ip dhcp snooping vlan <vlan>',
          'no ip dhcp snooping information option',
          'interface <uplink-to-dhcp-server>',
          ' ip dhcp snooping trust',
        ],
        undo: ['interface <uplink-to-dhcp-server>', ' no ip dhcp snooping trust', 'no ip dhcp snooping vlan <vlan>', 'no ip dhcp snooping'],
      },
      aoscx: {
        verify: [...shownMacs.map((mac) => `show mac-address-table address ${mac}`), 'show dhcpv4-snooping'],
        apply: ['dhcpv4-snooping', 'vlan <vlan>', '    dhcpv4-snooping', 'interface <uplink-to-dhcp-server>', '    dhcpv4-snooping trust'],
        undo: ['interface <uplink-to-dhcp-server>', '    no dhcpv4-snooping trust', 'vlan <vlan>', '    no dhcpv4-snooping', 'no dhcpv4-snooping'],
      },
    },
  }
}

function rogueRa(issue: Issue): IssueCommands {
  const routers = Array.isArray(issue.evidence['routers']) ? issue.evidence['routers'] : []
  const macs = routers
    .flatMap((router) => (router && typeof router === 'object' ? ((router as Record<string, unknown>)['macs'] as unknown[]) ?? [] : []))
    .map(cleanMac)
    .filter((mac): mac is string => mac !== null)
    .slice(0, 3)
  return {
    recipe: 'raGuard',
    byVendor: {
      ios: {
        verify: [...(macs.length ? macs : ['<mac>']).map((mac) => `show mac address-table address ${mac === '<mac>' ? mac : ciscoMac(mac)}`)],
        apply: ['ipv6 nd raguard policy HOSTS', ' device-role host', 'interface range <access-ports>', ' ipv6 nd raguard attach-policy HOSTS'],
        undo: ['interface range <access-ports>', ' no ipv6 nd raguard attach-policy HOSTS', 'no ipv6 nd raguard policy HOSTS'],
      },
    },
  }
}

function receiver(issue: Issue): IssueCommands {
  const conv = endpoints(issue)
  const peer = conv.src ?? '<client-ip>'
  return {
    recipe: 'receiver',
    byVendor: {
      windows: {
        verify: [
          "Get-Counter '\\Processor(_Total)\\% Processor Time','\\Memory\\Available MBytes','\\PhysicalDisk(_Total)\\Avg. Disk sec/Read' -SampleInterval 2 -MaxSamples 10",
          'Get-Process | Sort-Object CPU -Descending | Select-Object -First 10 Name,CPU,WS',
          'netsh interface tcp show global',
        ],
        apply: [],
        undo: [],
      },
      linux: {
        verify: ['vmstat 2 5', 'iostat -x 2 5', `ss -tmi dst ${peer}`],
        apply: [],
        undo: [],
      },
    },
  }
}

function dns(issue: Issue): IssueCommands {
  const ev = issue.evidence
  const names = Array.isArray(ev['query_names']) ? ev['query_names'] : [ev['query_name']]
  const name = cleanName(names[0]) ?? '<name>'
  const server = host(ev['server']) ?? '<dns-server>'
  return {
    recipe: 'dns',
    byVendor: {
      windows: {
        verify: [
          `Resolve-DnsName ${name} -Server ${server}`,
          `Resolve-DnsName ${name} -Server <other-dns-server>`,
          `Measure-Command { Resolve-DnsName ${name} -Server ${server} -DnsOnly }`,
          'Get-DnsClientServerAddress -AddressFamily IPv4',
        ],
        apply: ['Clear-DnsClientCache'],
        undo: [],
      },
      linux: {
        verify: [`dig @${server} ${name}`, `dig @<other-dns-server> ${name}`, `dig +trace ${name}`, 'resolvectl status'],
        apply: [],
        undo: [],
      },
      fortios: {
        verify: [
          'diagnose debug reset',
          `diagnose debug flow filter addr ${server}`,
          'diagnose debug flow filter port 53',
          'diagnose debug flow trace start 20',
          'diagnose debug enable',
          '# reproduce',
          'diagnose debug disable',
        ],
        apply: [],
        undo: [],
      },
    },
  }
}

function tls(issue: Issue): IssueCommands {
  const conv = endpoints(issue)
  const dst = conv.dst ?? '<server-ip>'
  const port = conv.dport ?? '443'
  return {
    recipe: 'tls',
    byVendor: {
      linux: {
        verify: [
          `openssl s_client -connect ${v6(dst) ? `[${dst}]` : dst}:${port} -servername <hostname> </dev/null`,
          `openssl s_client -connect ${v6(dst) ? `[${dst}]` : dst}:${port} -servername <hostname> -tls1_2 </dev/null`,
        ],
        apply: [],
        undo: [],
      },
      windows: {
        verify: [`Test-NetConnection ${dst} -Port ${port}`, `curl.exe -v https://<hostname>:${port}/`],
        apply: [],
        undo: [],
      },
      fortios: {
        verify: ['show firewall policy <policy-id>', 'show firewall ssl-ssh-profile <profile>'],
        apply: [],
        undo: [],
      },
    },
  }
}

function sipAlg(): IssueCommands {
  return {
    recipe: 'sipAlg',
    byVendor: {
      fortios: {
        verify: ['show system settings | grep -f voip', 'show system session-helper | grep -f sip'],
        apply: [
          'config system settings',
          '    set default-voip-alg-mode kernel-helper-based',
          'end',
          'config system session-helper',
          '    delete <sip-helper-id>',
          'end',
        ],
        undo: [
          'config system settings',
          '    set default-voip-alg-mode proxy-based',
          'end',
          'config system session-helper',
          '    edit 0',
          '        set name sip',
          '        set protocol 17',
          '        set port 5060',
          '    next',
          'end',
        ],
      },
      panos: {
        verify: ['show config running | match alg-override'],
        apply: ['configure', 'set shared alg-override application sip alg-disabled yes', 'commit'],
        undo: ['configure', 'set shared alg-override application sip alg-disabled no', 'commit'],
      },
      asa: {
        verify: ['show service-policy inspect sip'],
        apply: ['policy-map global_policy', ' class inspection_default', '  no inspect sip'],
        undo: ['policy-map global_policy', ' class inspection_default', '  inspect sip'],
      },
    },
  }
}

function ike(issue: Issue): IssueCommands {
  const ev = issue.evidence
  const peer = host(ev['responder']) ?? host(ev['peer_b']) ?? host(ev['silent_peer']) ?? '<peer-ip>'
  return {
    recipe: 'ike',
    byVendor: {
      fortios: {
        verify: [
          'diagnose vpn ike log filter clear',
          `diagnose vpn ike log filter rem-addr4 ${peer}`,
          'diagnose debug application ike -1',
          'diagnose debug enable',
          '# reproduce',
          'diagnose debug disable',
          'get vpn ipsec tunnel summary',
        ],
        apply: [],
        undo: [],
      },
      panos: {
        verify: ['show vpn ike-sa', 'test vpn ike-sa gateway <gateway>', 'less mp-log ikemgr.log'],
        apply: [],
        undo: [],
      },
      asa: {
        verify: ['show crypto ikev2 sa', 'show crypto ikev1 sa', `show vpn-sessiondb l2l filter ipaddress ${peer}`],
        apply: [],
        undo: [],
      },
      ios: {
        verify: ['show crypto session', 'show crypto ikev2 sa', 'show crypto ipsec sa peer ' + peer],
        apply: [],
        undo: [],
      },
    },
  }
}

function stp(): IssueCommands {
  return {
    recipe: 'stp',
    byVendor: {
      ios: {
        verify: ['show spanning-tree detail | include ieee|occurr|from|is exec'],
        apply: ['interface range <access-ports>', ' spanning-tree portfast', ' spanning-tree bpduguard enable'],
        undo: ['interface range <access-ports>', ' no spanning-tree portfast', ' no spanning-tree bpduguard enable'],
      },
      aoscx: {
        verify: ['show spanning-tree detail'],
        apply: ['interface <access-ports>', '    spanning-tree port-type admin-edge', '    spanning-tree bpdu-guard'],
        undo: ['interface <access-ports>', '    no spanning-tree port-type', '    no spanning-tree bpdu-guard'],
      },
    },
  }
}

function duplicateIp(issue: Issue): IssueCommands | null {
  const ip = host(issue.evidence['ip']) ?? '<ip>'
  const macs = (Array.isArray(issue.evidence['macs']) ? issue.evidence['macs'] : [])
    .map(cleanMac)
    .filter((mac): mac is string => mac !== null)
    .slice(0, 3)
  const shown = macs.length > 0 ? macs : ['<mac>']
  return {
    recipe: 'duplicateIp',
    byVendor: {
      ios: {
        verify: [`show ip arp ${ip}`, ...shown.map((mac) => `show mac address-table address ${mac === '<mac>' ? mac : ciscoMac(mac)}`)],
        apply: [],
        undo: [],
      },
      aoscx: {
        verify: [`show arp | include ${ip}`, ...shown.map((mac) => `show mac-address-table address ${mac}`)],
        apply: [],
        undo: [],
      },
      windows: { verify: [`arp -a | findstr ${ip}`], apply: [], undo: [] },
      linux: { verify: [`sudo arping -D -c 3 -I <interface> ${ip}`, `ip neigh show ${ip}`], apply: [], undo: [] },
    },
  }
}

function insecure(issue: Issue): IssueCommands | null {
  const protocol = str(issue.evidence['protocol'])
  if (protocol === 'Telnet') {
    return {
      recipe: 'telnet',
      byVendor: {
        ios: {
          verify: ['show running-config | section line vty'],
          apply: ['line vty 0 15', ' transport input ssh'],
          undo: ['line vty 0 15', ' transport input telnet ssh'],
        },
      },
    }
  }
  if (protocol === 'SMBv1') {
    return {
      recipe: 'smb1',
      byVendor: {
        windows: {
          verify: ['Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol', 'Get-SmbSession | Select-Object ClientComputerName,Dialect'],
          apply: ['Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force'],
          undo: ['Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force'],
        },
      },
    }
  }
  return null
}

const first = (value: unknown): unknown => (Array.isArray(value) ? value[0] : value)

function quic(issue: Issue): IssueCommands {
  const server = host(first(issue.evidence['servers'])) ?? '<server-ip>'
  return {
    recipe: 'quic',
    byVendor: {
      fortios: {
        verify: [
          'diagnose sys session filter clear',
          `diagnose sys session filter dst ${server}`,
          'diagnose sys session filter proto 17',
          'diagnose sys session filter dport 443',
          'diagnose sys session list',
          'diagnose debug reset',
          `diagnose debug flow filter addr ${server}`,
          'diagnose debug flow filter proto 17',
          'diagnose debug flow trace start 20',
          'diagnose debug enable',
          '# reproduce',
          'diagnose debug disable',
        ],
        apply: [],
        undo: [],
      },
      panos: {
        verify: [
          `show session all filter destination ${server} destination-port 443 protocol 17`,
          'show counter global filter delta yes severity drop',
          `test security-policy-match from <zone-in> to <zone-out> source <source-ip> destination ${server} destination-port 443 protocol 17 application quic`,
        ],
        apply: [],
        undo: [],
      },
    },
  }
}

function asymRoute(issue: Issue): IssueCommands {
  const peer = host(first(issue.evidence['hosts'])) ?? '<ip>'
  return {
    recipe: 'asymRoute',
    byVendor: {
      fortios: {
        verify: [
          `get router info routing-table details ${peer}`,
          'diagnose debug reset',
          `diagnose debug flow filter addr ${peer}`,
          'diagnose debug flow trace start 20',
          'diagnose debug enable',
          '# reproduce: look for "no session matched"',
          'diagnose debug disable',
          'get system settings | grep asymroute',
        ],
        apply: ['# temporary, while the routing is fixed: stateful inspection is off for the VDOM', 'config system settings', '    set asymroute enable', 'end'],
        undo: ['config system settings', '    set asymroute disable', 'end'],
      },
      panos: {
        verify: [
          `show routing fib | match ${peer}`,
          'show counter global filter delta yes | match non_syn',
        ],
        apply: [
          '# temporary, while the routing is fixed',
          'configure',
          'set deviceconfig setting session tcp-reject-non-syn no',
          'set deviceconfig setting tcp asymmetric-path bypass',
          'commit',
        ],
        undo: [
          'configure',
          'delete deviceconfig setting session tcp-reject-non-syn',
          'delete deviceconfig setting tcp asymmetric-path',
          'commit',
        ],
      },
      linux: { verify: [`ip route get ${peer}`, `traceroute -n ${peer}`], apply: [], undo: [] },
      windows: { verify: [`Find-NetRoute -RemoteIPAddress ${peer}`, `tracert -d ${peer}`], apply: [], undo: [] },
    },
  }
}

function ntp(issue: Issue): IssueCommands {
  const server = host(issue.evidence['server']) ?? '<ntp-server>'
  return {
    recipe: 'ntp',
    byVendor: {
      windows: {
        verify: ['w32tm /query /status', `w32tm /stripchart /computer:${server} /samples:3 /dataonly`],
        apply: ['w32tm /resync /force'],
        undo: [],
      },
      linux: {
        verify: ['chronyc tracking', 'chronyc sources -v', `chronyc ntpdata ${server}`],
        apply: ['sudo chronyc makestep'],
        undo: [],
      },
      fortios: {
        verify: ['diagnose sys ntp status', 'get system status | grep -i time'],
        apply: [],
        undo: [],
      },
      panos: {
        verify: ['show ntp', 'show clock'],
        apply: [],
        undo: [],
      },
    },
  }
}

function ipv6Fallback(issue: Issue): IssueCommands {
  const name = cleanName(first(issue.evidence['names'])) ?? '<name>'
  return {
    recipe: 'ipv6',
    byVendor: {
      windows: {
        verify: [
          `Resolve-DnsName ${name} -Type AAAA`,
          `Test-NetConnection -ComputerName ${name} -Port 443`,
          'Get-NetRoute -AddressFamily IPv6 -DestinationPrefix ::/0',
        ],
        apply: ['# prefer IPv4 over IPv6 (Microsoft value 0x20); needs a reboot',
          'reg add HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters /v DisabledComponents /t REG_DWORD /d 0x20 /f'],
        undo: ['reg delete HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters /v DisabledComponents /f'],
      },
      linux: {
        verify: [`dig AAAA ${name}`, `curl -6 -sS -o /dev/null -w '%{http_code}\\n' https://${name}/`, 'ip -6 route show default'],
        apply: ["echo 'precedence ::ffff:0:0/96 100' | sudo tee -a /etc/gai.conf"],
        undo: ["sudo sed -i '/^precedence ::ffff:0:0\\/96 100$/d' /etc/gai.conf"],
      },
    },
  }
}

function sslExempt(issue: Issue): IssueCommands {
  const names = Array.isArray(issue.evidence['server_names']) ? issue.evidence['server_names'] : []
  const name = cleanName(names[0]) ?? '<domain>'
  const wildcard = name.startsWith('<') ? '*.<domain>' : `*.${name.split('.').slice(-2).join('.')}`
  const object = name.startsWith('<') ? 'w-saas' : `w-${name.split('.').slice(-2).join('.')}`
  return {
    recipe: 'sslExempt',
    byVendor: {
      fortios: {
        verify: ['show firewall ssl-ssh-profile <profile>'],
        apply: [
          'config firewall wildcard-fqdn custom',
          `    edit "${object}"`,
          `        set wildcard-fqdn "${wildcard}"`,
          '    next',
          'end',
          'config firewall ssl-ssh-profile',
          '    edit "<profile>"',
          '        config ssl-exempt',
          '            edit 0',
          '                set type wildcard-fqdn',
          `                set wildcard-fqdn "${object}"`,
          '            next',
          '        end',
          '    next',
          'end',
        ],
        undo: ['config firewall ssl-ssh-profile', '    edit "<profile>"', '        config ssl-exempt', '            delete <id>', '        end', '    next', 'end'],
      },
      panos: {
        verify: ['show running decryption-policy', `test decryption-policy-match from <zone-in> to <zone-out> source <source-ip> destination <ip> category any`],
        apply: [],
        undo: [],
      },
    },
  }
}

const RECIPES: Record<string, (issue: Issue) => IssueCommands | null> = {
  tcp_syn_rst: blocked,
  tcp_syn_unanswered: blocked,
  mss_not_clamped: mtu,
  tunnel_mtu_inferred: mtu,
  df_exceeds_tunnel_mtu: mtu,
  icmp_frag_needed: mtu,
  pmtud_blackhole: mtu,
  ipsec_outer_fragmentation: mtu,
  dhcp_rogue_server: rogueDhcp,
  ipv6_rogue_ra: rogueRa,
  tcp_zero_window: receiver,
  tcp_window_full: receiver,
  dns_unanswered: dns,
  dns_slow: dns,
  dns_servfail: dns,
  dns_nxdomain: dns,
  tls_handshake_failure: tls,
  tls_alert: tls,
  sip_call_failures: sipAlg,
  sip_no_response: sipAlg,
  sip_register_failure: sipAlg,
  rtp_one_way: sipAlg,
  ike_no_response: ike,
  ike_handshake_incomplete: ike,
  esp_one_way: ike,
  tunnel_handshake_no_response: ike,
  stp_topology_change: stp,
  ip_duplicate: duplicateIp,
  insecure_protocol: insecure,
  quic_blocked: quic,
  asymmetric_route: asymRoute,
  ntp_unanswered: ntp,
  ntp_refused: ntp,
  ntp_clock_offset: ntp,
  ipv6_fallback: ipv6Fallback,
  saas_ssl_inspection: sslExempt,
}

/** Every recipe key, for the i18n test. */
export const RECIPE_KEYS = [
  'blocked', 'mss', 'dhcpSnooping', 'raGuard', 'receiver', 'dns', 'tls', 'sipAlg', 'ike', 'stp', 'duplicateIp',
  'telnet', 'smb1', 'quic', 'asymRoute', 'ntp', 'ipv6', 'sslExempt',
] as const

/** Commands for an issue, or null when there is no recipe for its type. */
export function issueCommands(issue: Issue): IssueCommands | null {
  const recipe = RECIPES[issue.type]
  if (!recipe) return null
  if (issue.type === 'tunnel_handshake_no_response' && issue.evidence['tunnel_type'] !== 'ike') return null
  return recipe(issue)
}

/** Vendors with commands for this issue, in the fixed CMD_VENDORS order. */
export function commandVendors(commands: IssueCommands): CmdVendor[] {
  return CMD_VENDORS.filter((vendor) => commands.byVendor[vendor] !== undefined)
}
