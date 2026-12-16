// FortiGate `diagnose sniffer packet <interface> '<filter>' 3|6 ...` text into a
// classic pcap file the analyzer can read (what the old fgt2eth script did).
// Useful when the technician only has an SSH session and cannot download a
// capture. Runs in the browser. Pure module: `node --test src/fortiSniffer.test.ts`.
//
// Verbosity 3 and 6 print every packet as a header line followed by hex rows:
//   2026-12-15 10:42:13.123456 port2 in 10.1.1.5.51234 -> 10.2.0.8.445: syn 1234
//   0x0000   0009 0f09 0000 0050 5689 1a2b 0800 4500   .......PV..+..E.
// The timestamp is either absolute ("a"/"l" option) or relative seconds.
// Interfaces without an Ethernet header (tunnels, "any" on some builds) start
// at the IP header: those packets get a blank Ethernet header so one link type fits all.

export interface SnifferPacket {
  /** Seconds: epoch when the output had absolute times, else relative to the first packet. */
  time: number
  absolute: boolean
  iface: string | null
  direction: 'in' | 'out' | null
  bytes: Uint8Array
  /** True when the hex started at the IP header and an Ethernet header was added. */
  addedEthernet: boolean
}

export interface SnifferParse {
  packets: SnifferPacket[]
  /** Packets whose hex rows had gaps or did not parse; they are left out. */
  broken: number
  interfaces: string[]
}

export const MAX_SNIFFER_PACKETS = 200_000

const HEADER = /^(?:(\d{4}-\d{2}-\d{2}) (\d{2}):(\d{2}):(\d{2})(\.\d+)?|(\d+)(\.\d+)?)\s+(.+)$/
const HEX_ROW = /^\s*0x([0-9a-f]{4,8})[\s:]+((?:[0-9a-f]{4} ){0,7}[0-9a-f]{2,4})(?=\s|$)/i
const ETHERTYPES = new Set([0x0800, 0x86dd, 0x0806, 0x8100, 0x88a8, 0x8847, 0x8863, 0x8864, 0x88cc, 0x888e])

export function looksLikeSniffer(text: string): boolean {
  return /^\s*0x0000[\s:]+[0-9a-f]{4} [0-9a-f]{4}/im.test(text)
    && /^(?:\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?|\d+\.\d+)\s+\S+.*(?:->|>)/m.test(text)
}

function withEthernet(raw: Uint8Array): { bytes: Uint8Array; added: boolean } {
  const version = raw[0] >> 4
  const ethertype = raw.length >= 14 ? (raw[12] << 8) | raw[13] : -1
  // Real Ethernet frame: a known EtherType at offset 12.
  if (ETHERTYPES.has(ethertype)) return { bytes: raw, added: false }
  if (version !== 4 && version !== 6) return { bytes: raw, added: false }
  const out = new Uint8Array(raw.length + 14)
  out[12] = version === 4 ? 0x08 : 0x86
  out[13] = version === 4 ? 0x00 : 0xdd
  out.set(raw, 14)
  return { bytes: out, added: true }
}

export function parseSniffer(text: string): SnifferParse {
  const packets: SnifferPacket[] = []
  const interfaces = new Set<string>()
  let broken = 0
  let current: { time: number; absolute: boolean; iface: string | null; direction: 'in' | 'out' | null; data: number[]; ok: boolean } | null = null

  const flush = () => {
    if (!current) return
    if (current.ok && current.data.length > 0) {
      const { bytes, added } = withEthernet(Uint8Array.from(current.data))
      packets.push({ time: current.time, absolute: current.absolute, iface: current.iface, direction: current.direction, bytes, addedEthernet: added })
      if (current.iface) interfaces.add(current.iface)
    } else {
      broken++
    }
    current = null
  }

  for (const rawLine of text.split(/\r?\n/)) {
    if (packets.length >= MAX_SNIFFER_PACKETS) break
    const line = rawLine.replace(/\s+$/, '')
    const hex = line.match(HEX_ROW)
    if (hex && current) {
      const offset = parseInt(hex[1], 16)
      if (offset !== current.data.length) current.ok = false
      for (const group of hex[2].split(' ')) {
        for (let i = 0; i < group.length; i += 2) current.data.push(parseInt(group.slice(i, i + 2), 16))
      }
      continue
    }
    const head = line.trim().match(HEADER)
    if (head && /(->|>)/.test(head[8])) {
      flush()
      let time: number
      let absolute: boolean
      if (head[1]) {
        const [y, mo, d] = head[1].split('-').map(Number)
        time = Date.UTC(y, mo - 1, d, Number(head[2]), Number(head[3]), Number(head[4])) / 1000 + Number(head[5] ?? 0)
        absolute = true
      } else {
        time = Number(head[6]) + Number(head[7] ?? 0)
        absolute = false
      }
      // Verbosity 6: "<iface> <in|out|--> <src> -> <dst>: ..."; verbosity 3 starts at the source.
      const rest = head[8].match(/^(\S+)\s+(in|out|--)\s+\S+\s+->/)
      current = {
        time,
        absolute,
        iface: rest ? rest[1].slice(0, 40) : null,
        direction: rest && rest[2] !== '--' ? (rest[2] as 'in' | 'out') : null,
        data: [],
        ok: true,
      }
    }
  }
  flush()
  return { packets, broken, interfaces: [...interfaces] }
}

/**
 * Classic little-endian pcap (LINKTYPE_ETHERNET). Relative times are placed
 * after `base` (epoch seconds) so the capture does not start in 1970.
 */
export function toPcap(packets: SnifferPacket[], base = 0): Uint8Array<ArrayBuffer> {
  const total = 24 + packets.reduce((sum, p) => sum + 16 + p.bytes.length, 0)
  const out = new Uint8Array(total)
  const view = new DataView(out.buffer)
  view.setUint32(0, 0xa1b2c3d4, true)
  view.setUint16(4, 2, true)
  view.setUint16(6, 4, true)
  view.setUint32(16, 262144, true)
  view.setUint32(20, 1, true)
  let at = 24
  for (const packet of packets) {
    const time = packet.absolute ? packet.time : base + packet.time
    const sec = Math.floor(time)
    const usec = Math.min(999_999, Math.round((time - sec) * 1_000_000))
    view.setUint32(at, sec >>> 0, true)
    view.setUint32(at + 4, usec, true)
    view.setUint32(at + 8, packet.bytes.length, true)
    view.setUint32(at + 12, packet.bytes.length, true)
    out.set(packet.bytes, at + 16)
    at += 16 + packet.bytes.length
  }
  return out
}
