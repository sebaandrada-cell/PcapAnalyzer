// Capture command generator for the upload screen ("how to capture well").
// Pure functions: builds copy-ready commands for the platform the technician
// has at hand, with the options that avoid the capture-quality warnings
// (truncated packets, one direction only, duplicates, missing handshake).
//
// Every user value is checked against a strict character set before it is
// placed in a command, so a typo or pasted text can never turn into extra
// shell syntax in something the user will copy and run as administrator.

export type CapturePlatform = 'windows' | 'macos' | 'linux' | 'ring' | 'fortigate'

export const CAPTURE_PLATFORMS: CapturePlatform[] = ['windows', 'macos', 'linux', 'ring', 'fortigate']

export interface CaptureInput {
  platform: CapturePlatform
  iface: string
  host: string
  port: string
}

export interface CaptureStep {
  // i18n key under captureGuide.step.* that explains the command.
  label: string
  command: string
}

export interface CapturePlan {
  steps: CaptureStep[]
  // Fields the user filled in with a value that was not usable; they are left
  // out of the commands and the UI says so.
  invalid: Array<'iface' | 'host' | 'port'>
  // Interface actually used (the user's or the platform default).
  iface: string
}

const DEFAULT_IFACE: Record<CapturePlatform, string> = {
  windows: '',
  macos: 'en0',
  linux: 'any',
  ring: 'eth0',
  fortigate: 'any',
}

// IPv4, IPv6 or a DNS name. No spaces, quotes or shell metacharacters.
const HOST_RE = /^(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*|[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}))*)$/
// Interface names: en0, eth0, ens192, wan1, port3, "Wi-Fi" style names are not
// accepted (spaces) - dumpcap also takes the interface number from -D.
const IFACE_RE = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,63}$/

export function cleanHost(value: string): string | null {
  const v = value.trim()
  if (!v) return ''
  if (v.length > 253 || !HOST_RE.test(v)) return null
  if (/^[0-9.]+$/.test(v) && v.split('.').some((octet) => Number(octet) > 255)) return null
  return v
}

export function cleanPort(value: string): string | null {
  const v = value.trim()
  if (!v) return ''
  if (!/^[0-9]{1,5}$/.test(v)) return null
  const n = Number(v)
  return n >= 1 && n <= 65535 ? String(n) : null
}

export function cleanIface(value: string): string | null {
  const v = value.trim()
  if (!v) return ''
  return IFACE_RE.test(v) ? v : null
}

function bpf(host: string, port: string): string {
  const parts: string[] = []
  if (host) parts.push(`host ${host}`)
  if (port) parts.push(`port ${port}`)
  return parts.join(' and ')
}

export function buildCapturePlan(input: CaptureInput): CapturePlan {
  const invalid: CapturePlan['invalid'] = []
  const host = cleanHost(input.host)
  const port = cleanPort(input.port)
  const ifaceIn = cleanIface(input.iface)
  if (host === null) invalid.push('host')
  if (port === null) invalid.push('port')
  if (ifaceIn === null) invalid.push('iface')
  const h = host ?? ''
  const p = port ?? ''
  const iface = ifaceIn || DEFAULT_IFACE[input.platform]
  const filter = bpf(h, p)
  const steps: CaptureStep[] = []

  switch (input.platform) {
    case 'windows': {
      // pktmon ships with Windows 10 2004+ and Windows Server 2019+. Defaults
      // that hurt analysis: 128-byte packets and one copy per network
      // component (duplicates), hence --pkt-size 0 and --comp nics.
      steps.push({ label: 'adminWindows', command: 'pktmon filter remove' })
      if (h || p) {
        const args = [h ? `-i ${h}` : '', p ? `-p ${p}` : ''].filter(Boolean).join(' ')
        steps.push({ label: 'filter', command: `pktmon filter add PcapAnalyzer ${args}` })
      }
      steps.push({
        label: 'start',
        command: 'pktmon start --capture --comp nics --pkt-size 0 --file-name C:\\captura.etl',
      })
      steps.push({ label: 'stopWindows', command: 'pktmon stop' })
      steps.push({
        label: 'convertWindows',
        command: 'pktmon etl2pcap C:\\captura.etl --out C:\\captura.pcapng',
      })
      break
    }
    case 'macos':
    case 'linux': {
      steps.push({ label: 'listIfaces', command: input.platform === 'macos' ? 'tcpdump -D' : 'ip -br link' })
      const tail = filter ? ` '${filter}'` : ''
      steps.push({
        label: 'startStopCtrlC',
        command: `sudo tcpdump -i ${iface} -s 0 -w captura.pcap${tail}`,
      })
      break
    }
    case 'ring': {
      // Ring buffer for intermittent problems: 10 files of 100 MB, the oldest
      // is overwritten. When the problem happens, stop and upload the newest.
      steps.push({ label: 'listIfaces', command: 'dumpcap -D' })
      // Double quotes: dumpcap often runs on Windows, where cmd.exe does not
      // treat single quotes as quoting. The filter holds no shell syntax.
      const tail = filter ? ` -f "${filter}"` : ''
      steps.push({
        label: 'ring',
        command: `dumpcap -i ${iface} -b filesize:102400 -b files:10 -w captura.pcapng${tail}`,
      })
      break
    }
    case 'fortigate': {
      // The GUI capture (Network > Diagnostics in FortiOS 7.4) saves a pcap
      // directly; the CLI sniffer prints text that needs converting.
      // Text only: the GUI takes host and port in separate filter fields.
      steps.push({ label: 'fortiGui', command: '' })
      steps.push({
        label: 'fortiCli',
        command: `diagnose sniffer packet ${iface} '${filter || 'none'}' 6 0 a`,
      })
      break
    }
  }
  return { steps, invalid, iface }
}
