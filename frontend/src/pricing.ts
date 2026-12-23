// Rough cost of a session from the usage the backend reports. Prices are USD
// per million tokens and are an estimate shown as such. Pure module.
export interface Usage {
  input_tokens: number
  output_tokens: number
  cache_read_tokens: number
  // Total cache writes as the API reports them; the two fields below split it
  // by TTL. Writes the backend could not split are priced at the 5m rate.
  cache_write_tokens: number
  cache_write_5m_tokens: number
  cache_write_1h_tokens: number
}

interface Price {
  input: number
  output: number
  cacheRead: number
  cacheWrite5m: number
  cacheWrite1h: number
}

// ---------------------------------------------------------------------------
// PRICE TABLE: USD per million tokens, Claude API (first party).
// Last checked: 2026-12-23 against https://platform.claude.com/docs/en/about-claude/pricing
// If a price is wrong or a model is missing, a pull request fixing this table is welcome.
// Columns: input, output, cache read (hit/refresh), cache write 5m, cache write 1h.
// Longest matching prefix wins, so "claude-opus-5-5" matches before "claude-opus-5".
// Haiku 5.5 uses its tier for prompts up to 100K tokens (longer prompts cost 5x).
// ---------------------------------------------------------------------------
const PRICES: Array<[string, Price]> = [
  ['claude-fable-5-2',  { input: 8,    output: 40,   cacheRead: 0.2,   cacheWrite5m: 10,    cacheWrite1h: 16 }],
  ['claude-mythos-5-2', { input: 8,    output: 40,   cacheRead: 0.2,   cacheWrite5m: 10,    cacheWrite1h: 16 }],
  ['claude-fable-5-1',  { input: 10,   output: 50,   cacheRead: 0.25,  cacheWrite5m: 12.5,  cacheWrite1h: 20 }],
  ['claude-mythos-5-1', { input: 10,   output: 50,   cacheRead: 0.25,  cacheWrite5m: 12.5,  cacheWrite1h: 20 }],
  ['claude-fable-5',    { input: 10,   output: 50,   cacheRead: 1,     cacheWrite5m: 12.5,  cacheWrite1h: 20 }],
  ['claude-mythos-5',   { input: 10,   output: 50,   cacheRead: 1,     cacheWrite5m: 12.5,  cacheWrite1h: 20 }],
  ['claude-opus-5-6',   { input: 4,    output: 20,   cacheRead: 0.2,   cacheWrite5m: 5,     cacheWrite1h: 8 }],
  ['claude-opus-5-5',   { input: 4,    output: 20,   cacheRead: 0.2,   cacheWrite5m: 5,     cacheWrite1h: 8 }],
  ['claude-opus-5',     { input: 5,    output: 25,   cacheRead: 0.5,   cacheWrite5m: 6.25,  cacheWrite1h: 10 }],
  ['claude-opus-4-8',   { input: 5,    output: 25,   cacheRead: 0.5,   cacheWrite5m: 6.25,  cacheWrite1h: 10 }],
  ['claude-opus-4-7',   { input: 5,    output: 25,   cacheRead: 0.5,   cacheWrite5m: 6.25,  cacheWrite1h: 10 }],
  ['claude-opus-4-6',   { input: 5,    output: 25,   cacheRead: 0.5,   cacheWrite5m: 6.25,  cacheWrite1h: 10 }],
  ['claude-opus-4-5',   { input: 5,    output: 25,   cacheRead: 0.5,   cacheWrite5m: 6.25,  cacheWrite1h: 10 }],
  ['claude-opus-4',     { input: 15,   output: 75,   cacheRead: 1.5,   cacheWrite5m: 18.75, cacheWrite1h: 30 }], // 4 and 4.1
  ['claude-sonnet-5-6', { input: 2,    output: 10,   cacheRead: 0.1,   cacheWrite5m: 2.5,   cacheWrite1h: 4 }],
  ['claude-sonnet-5-5', { input: 2,    output: 10,   cacheRead: 0.1,   cacheWrite5m: 2.5,   cacheWrite1h: 4 }],
  ['claude-sonnet-5',   { input: 2,    output: 10,   cacheRead: 0.2,   cacheWrite5m: 2.5,   cacheWrite1h: 4 }],
  ['claude-sonnet-4',   { input: 3,    output: 15,   cacheRead: 0.3,   cacheWrite5m: 3.75,  cacheWrite1h: 6 }], // 4, 4.5, 4.6
  ['claude-haiku-5-5',  { input: 0.1,  output: 0.5,  cacheRead: 0.01,  cacheWrite5m: 0.125, cacheWrite1h: 0.2 }],
  ['claude-haiku-4',    { input: 1,    output: 5,    cacheRead: 0.1,   cacheWrite5m: 1.25,  cacheWrite1h: 2 }], // 4.5
]

export const EMPTY_USAGE: Usage = {
  input_tokens: 0,
  output_tokens: 0,
  cache_read_tokens: 0,
  cache_write_tokens: 0,
  cache_write_5m_tokens: 0,
  cache_write_1h_tokens: 0,
}

export function addUsage(a: Usage, b: Partial<Usage>): Usage {
  return {
    input_tokens: a.input_tokens + (b.input_tokens ?? 0),
    output_tokens: a.output_tokens + (b.output_tokens ?? 0),
    cache_read_tokens: a.cache_read_tokens + (b.cache_read_tokens ?? 0),
    cache_write_tokens: a.cache_write_tokens + (b.cache_write_tokens ?? 0),
    cache_write_5m_tokens: a.cache_write_5m_tokens + (b.cache_write_5m_tokens ?? 0),
    cache_write_1h_tokens: a.cache_write_1h_tokens + (b.cache_write_1h_tokens ?? 0),
  }
}

export function estimateCostUsd(usage: Usage, model: string): number | null {
  const match = PRICES.filter(([prefix]) => model.startsWith(prefix)).sort((a, b) => b[0].length - a[0].length)[0]
  if (!match) return null
  const p = match[1]
  const split = usage.cache_write_5m_tokens + usage.cache_write_1h_tokens
  const unsplit = Math.max(0, usage.cache_write_tokens - split)
  const usd =
    (usage.input_tokens * p.input +
      usage.output_tokens * p.output +
      usage.cache_read_tokens * p.cacheRead +
      (usage.cache_write_5m_tokens + unsplit) * p.cacheWrite5m +
      usage.cache_write_1h_tokens * p.cacheWrite1h) /
    1_000_000
  return Math.round(usd * 10_000) / 10_000
}
