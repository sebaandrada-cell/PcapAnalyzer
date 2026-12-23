import { useEffect, useRef, useState } from 'react'
import { requestDiagnosis, type AnalysisResult } from '../api'
import { useSettings } from '../settings'
import EvidenceText from './EvidenceText'

interface Props {
  result: AnalysisResult
  model: string
  knownProtocols: ReadonlySet<string>
  onShowPackets: (filter: string) => void
  onSelectPacket: (n: number) => void
  onReportText: (text: string | null) => void
}

// Local AI mode (LLM_LOCAL_URL): a single diagnosis on the user's own machine.
// It can keep the computer busy for minutes, so it waits for a click.
export default function LocalDiagnosis({
  result, model, knownProtocols, onShowPackets, onSelectPacket, onReportText,
}: Props) {
  const { t, lang } = useSettings()
  const [text, setText] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [startedAt, setStartedAt] = useState<number | null>(null)
  const [seconds, setSeconds] = useState(0)
  const mounted = useRef(true)

  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
    }
  }, [])

  useEffect(() => {
    if (startedAt === null) return
    const timer = window.setInterval(() => setSeconds(Math.floor((Date.now() - startedAt) / 1000)), 1000)
    return () => window.clearInterval(timer)
  }, [startedAt])

  const run = async () => {
    setError(null)
    setSeconds(0)
    setStartedAt(Date.now())
    try {
      const answer = await requestDiagnosis(result, lang)
      if (!mounted.current) return
      setText(answer.diagnosis)
      onReportText(answer.diagnosis)
    } catch (err) {
      if (mounted.current) setError(err instanceof Error ? err.message : String(err))
    } finally {
      if (mounted.current) setStartedAt(null)
    }
  }

  const running = startedAt !== null
  return (
    <>
      <p className="card-sub ai-notice">{t('localAi.notice', { model })}</p>
      {text !== null && (
        <EvidenceText text={text} knownProtocols={knownProtocols} onShowPackets={onShowPackets} onSelectPacket={onSelectPacket} />
      )}
      {error !== null && <p className="turn-error" role="alert">{error}</p>}
      <p>
        <button className="primary" disabled={running} onClick={() => void run()}>
          {running ? t('localAi.running') : t(text === null ? 'localAi.run' : 'localAi.again')}
        </button>
      </p>
      {running && <p className="turn-note" aria-live="off">{t('localAi.wait', { s: seconds })}</p>}
      <p className="blocked-note">{t('localAi.only')}</p>
    </>
  )
}
