// Where the access token comes from when nobody pastes it.
//
// 1. The start script opens `/#login=<code>`: a code that works once and for a
//    few minutes (backend/app/login_link.py). It is exchanged for the token.
//    The fragment is never sent to a server nor in a Referer header, and it is
//    removed from the address bar before anything renders.
// 2. A new tab asks the tabs of this app that are already open. The token stays
//    in memory and sessionStorage; it is never written to localStorage.

export type TokenSource = 'link' | 'tab'
type Listener = (token: string, source: TokenSource) => void

const CHANNEL = 'pcap.token'
const CODE_RE = /^#login=([0-9a-f]{64})$/

export function loginCode(hash: string): string | null {
  return CODE_RE.exec(hash)?.[1] ?? null
}

/** The token in a message from another tab, or null when it is something else. */
export function tokenFromMessage(data: unknown): string | null {
  if (typeof data !== 'object' || data === null) return null
  const token = (data as { token?: unknown }).token
  return typeof token === 'string' && token !== '' ? token : null
}

export async function exchangeCode(
  code: string,
  base: string,
  fetcher: typeof fetch = fetch,
): Promise<string | null> {
  try {
    const response = await fetcher(`${base}/login/exchange`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code }),
    })
    return response.ok ? tokenFromMessage(await response.json()) : null
  } catch {
    return null // the token field is still there to paste it
  }
}

let pending: Promise<string | null> = Promise.resolve(null)

/** Call once, before the first render. */
export function startLogin(): void {
  const code = loginCode(window.location.hash)
  if (!window.location.hash.startsWith('#login=')) return
  window.history.replaceState(null, '', window.location.pathname + window.location.search)
  if (code) pending = exchangeCode(code, (import.meta.env.VITE_API_URL as string | undefined) ?? '')
}

/** Calls `listener` with the token of the link and with those other tabs send. */
export function onLoginToken(listener: Listener): () => void {
  let active = true
  void pending.then((token) => {
    if (active && token) listener(token, 'link')
  })
  if (typeof BroadcastChannel === 'undefined') return () => { active = false }
  const channel = new BroadcastChannel(CHANNEL)
  channel.onmessage = (event: MessageEvent<unknown>) => {
    const token = tokenFromMessage(event.data)
    if (token) listener(token, 'tab')
  }
  channel.postMessage('request')
  return () => {
    active = false
    channel.close()
  }
}

/** Answers the tabs that ask for the token while this one has it. */
export function shareToken(current: () => string | null): () => void {
  if (typeof BroadcastChannel === 'undefined') return () => {}
  const channel = new BroadcastChannel(CHANNEL)
  channel.onmessage = (event: MessageEvent<unknown>) => {
    const token = event.data === 'request' ? current() : null
    if (token) channel.postMessage({ token })
  }
  return () => channel.close()
}
