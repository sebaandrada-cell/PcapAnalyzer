import type { AnalysisResult, Issue, PacketRow, Severity, TcpConversation, UdpConversation } from '../api'
import { formatBytes, formatDecimal, formatDuration, formatNumber } from '../format'
import { conversationFilter } from '../displayFilter'
import { useSettings } from '../settings'
import { useState } from 'react'
import FlowGraph from './FlowGraph'
import StreamGraphPanel from './StreamGraphPanel'
import { issueStreamId } from './IssuesList'

export type Selection =
  | { view: 'host'; address: string }
  | { view: 'conv'; streamId: number }

interface Props {
  result: AnalysisResult
  selection: Selection
  onNavigate: (selection: Selection) => void
  onClose: () => void
  /** Close the modal and show these packets in the packet list. */
  onShowPackets?: (filter: string) => void
}

function KV({ k, v }: { k: string; v: string }) {
  return (
    <div>
      <div className="k">{k}</div>
      <div className="v">{v}</div>
    </div>
  )
}

function ConversationDetail({
  conv,
  issues,
  packets,
  sessionId,
  onShowPackets,
}: {
  conv: TcpConversation
  issues: Issue[]
  packets: PacketRow[]
  sessionId?: string
  onShowPackets?: (filter: string) => void
}) {
  const { t } = useSettings()
  const [copied, setCopied] = useState(false)
  const filter = `tcp.stream eq ${conv.stream_id}`
  const addressFilter = conversationFilter(
    { src: conv.src, dst: conv.dst, sport: conv.src_port, dport: conv.dst_port },
    'tcp',
  )
  const copyFilter = async () => {
    try {
      await navigator.clipboard.writeText(addressFilter)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1500)
    } catch {
      /* clipboard blocked */
    }
  }
  // Counters added with the Wireshark TCP-analysis support; absent in older results.
  const analysisCounters: [string, number | undefined][] = [
    ['modal.dupAcks', conv.dup_acks],
    ['modal.outOfOrder', conv.out_of_order],
    ['modal.lostSegments', conv.lost_segments],
    ['modal.windowFull', conv.window_full],
    ['modal.resetsMid', conv.resets_midstream],
  ]
  const severityLabel = (severity: Severity) => t(`issues.${severity}`)
  return (
    <>
      <div className="kv-grid">
        <KV k={t('modal.packets')} v={formatNumber(conv.packets)} />
        <KV k={t('modal.totalBytes')} v={formatBytes(conv.bytes)} />
        <KV k={t('modal.c2s')} v={formatBytes(conv.bytes_src_to_dst)} />
        <KV k={t('modal.s2c')} v={formatBytes(conv.bytes_dst_to_src)} />
        <KV k={t('modal.duration')} v={formatDuration(conv.duration_seconds)} />
        <KV
          k={t('modal.retrans')}
          v={`${formatNumber(conv.retransmissions)} (${formatDecimal(conv.retransmission_pct, 1)}%)`}
        />
        <KV k={t('modal.zeroWin')} v={formatNumber(conv.zero_window_events)} />
        <KV k={t('modal.mssClient')} v={conv.mss_client != null ? `${conv.mss_client} B` : '—'} />
        <KV k={t('modal.mssServer')} v={conv.mss_server != null ? `${conv.mss_server} B` : '—'} />
        <KV
          k={t('modal.rtt')}
          v={conv.handshake_rtt_ms != null ? `${formatDecimal(conv.handshake_rtt_ms, 1)} ms` : '—'}
        />
        {analysisCounters
          .filter(([, value]) => value !== undefined)
          .map(([key, value]) => (
            <KV key={key} k={t(key)} v={formatNumber(value ?? 0)} />
          ))}
        {conv.rtt_avg_ms != null && (
          <KV k={t('modal.rttAvg')} v={`${formatDecimal(conv.rtt_avg_ms, 1)} ms`} />
        )}
        {conv.rtt_max_ms != null && (
          <KV k={t('modal.rttMax')} v={`${formatDecimal(conv.rtt_max_ms, 1)} ms`} />
        )}
      </div>
      <div className="modal-actions">
        {onShowPackets && (
          <button className="chip small" onClick={() => onShowPackets(filter)} title={filter}>
            {t('modal.showPackets')}
          </button>
        )}
        <button className="chip small" onClick={copyFilter} title={addressFilter}>
          {copied ? t('modal.copied') : t('modal.copyFilter')}
        </button>
      </div>
      {issues.length > 0 && (
        <>
          <div className="section-label">{t('modal.convProblems')}</div>
          {issues.map((issue) => (
            <div className="issue" key={issue.id}>
              <span className={`badge ${issue.severity}`}>{severityLabel(issue.severity)}</span>
              <div>
                <div className="title">{issue.title}</div>
                <div className="detail">{issue.detail}</div>
              </div>
            </div>
          ))}
        </>
      )}
      {sessionId && <StreamGraphPanel key={conv.stream_id} sessionId={sessionId} stream={conv.stream_id} />}
      <FlowGraph packets={packets} endpoints={[conv.src, conv.dst]} />
    </>
  )
}

function HostDetail({
  result,
  address,
  onNavigate,
}: {
  result: AnalysisResult
  address: string
  onNavigate: (selection: Selection) => void
}) {
  const { t } = useSettings()
  const tcp = result.conversations.tcp.filter((c) => c.src === address || c.dst === address)
  const udp = result.conversations.udp.filter((c) => c.src === address || c.dst === address)
  return (
    <>
      {tcp.length > 0 && (
        <>
          <div className="section-label">{t('modal.tcpConvs')}</div>
          <ul className="row-list">
            {tcp.map((conv) => (
              <li
                key={conv.stream_id}
                className="clickable"
                title={t('modal.viewDetail')}
                onClick={() => onNavigate({ view: 'conv', streamId: conv.stream_id })}
              >
                <span className="mono">
                  {conv.src}:{conv.src_port} ⇄ {conv.dst}:{conv.dst_port}
                  {conv.retransmissions > 0 && <span className="warn-mark">⚠</span>}
                </span>
                <span className="bytes">{formatBytes(conv.bytes)}</span>
              </li>
            ))}
          </ul>
        </>
      )}
      {udp.length > 0 && (
        <>
          <div className="section-label">{t('modal.udpConvs')}</div>
          <ul className="row-list">
            {udp.map((conv: UdpConversation) => (
              <li key={conv.stream_id}>
                <span className="mono">
                  {conv.src}:{conv.src_port} ⇄ {conv.dst}:{conv.dst_port}
                </span>
                <span className="bytes">{formatBytes(conv.bytes)}</span>
              </li>
            ))}
          </ul>
        </>
      )}
    </>
  )
}

export default function ConversationModal({ result, selection, onNavigate, onClose, onShowPackets }: Props) {
  const { t } = useSettings()
  let title: string
  let body: React.ReactNode
  if (selection.view === 'conv') {
    const conv = result.conversations.tcp.find((c) => c.stream_id === selection.streamId)
    if (!conv) return null
    title = `${conv.src}:${conv.src_port} ⇄ ${conv.dst}:${conv.dst_port}`
    const related = result.issues.filter((issue) => issueStreamId(issue) === conv.stream_id)
    const packets = result.packet_list.rows.filter((row) => row.stream === conv.stream_id)
    body = (
      <ConversationDetail
        conv={conv}
        issues={related}
        packets={packets}
        sessionId={result.session?.id}
        onShowPackets={onShowPackets}
      />
    )
  } else {
    title = t('modal.hostTitle', { addr: selection.address })
    body = <HostDetail result={result} address={selection.address} onNavigate={onNavigate} />
  }

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal" onClick={(event) => event.stopPropagation()}>
        <div className="modal-head">
          <h2 className="mono">{title}</h2>
          <button onClick={onClose} aria-label={t('common.close')}>
            ✕
          </button>
        </div>
        {body}
      </div>
    </div>
  )
}
