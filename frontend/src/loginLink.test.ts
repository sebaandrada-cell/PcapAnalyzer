import { test } from 'node:test'
import assert from 'node:assert/strict'
import { exchangeCode, loginCode, tokenFromMessage } from './loginLink.ts'

const CODE = 'a1'.repeat(32)

test('only a well-formed code is read from the address', () => {
  assert.equal(loginCode(`#login=${CODE}`), CODE)
  for (const hash of ['', '#demo', '#login=', '#login=short', `#login=${CODE}0`, `#x&login=${CODE}`, `#login=${CODE.toUpperCase()}`]) {
    assert.equal(loginCode(hash), null, hash)
  }
})

test('the code goes in the body, never in the URL', async () => {
  let seen: { url: string; init: RequestInit } | null = null
  const fake = (async (url: string, init: RequestInit) => {
    seen = { url, init }
    return new Response(JSON.stringify({ token: 'secret' }), { status: 200 })
  }) as unknown as typeof fetch
  assert.equal(await exchangeCode(CODE, '', fake), 'secret')
  assert.equal(seen!.url, '/login/exchange')
  assert.equal(seen!.init.body, JSON.stringify({ code: CODE }))
})

test('a used link, a broken answer or no network leave the token empty', async () => {
  const answer = (body: string, status: number) =>
    (async () => new Response(body, { status })) as unknown as typeof fetch
  assert.equal(await exchangeCode(CODE, '', answer('{"detail":"used"}', 401)), null)
  assert.equal(await exchangeCode(CODE, '', answer('<html>', 200)), null)
  assert.equal(await exchangeCode(CODE, '', (async () => { throw new Error('offline') }) as unknown as typeof fetch), null)
})

test('messages between tabs that are not a token are ignored', () => {
  assert.equal(tokenFromMessage({ token: 'secret' }), 'secret')
  for (const data of [null, 'request', {}, { token: '' }, { token: 5 }]) assert.equal(tokenFromMessage(data), null)
})
