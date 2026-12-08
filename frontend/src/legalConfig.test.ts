import { test } from 'node:test'
import assert from 'node:assert/strict'
import { isComplete, readLegalOwner } from './legalConfig.ts'

test('reads and trims the owner details', () => {
  const owner = readLegalOwner({
    VITE_LEGAL_OWNER: '  Ana Pérez ',
    VITE_LEGAL_EMAIL: 'hola@example.com',
    VITE_LEGAL_ID: '',
  })
  assert.deepEqual(owner, { name: 'Ana Pérez', email: 'hola@example.com', taxId: null, address: null })
  assert.equal(isComplete(owner), true)
})

test('without variables nothing is invented', () => {
  const owner = readLegalOwner({})
  assert.deepEqual(owner, { name: null, email: null, taxId: null, address: null })
  assert.equal(isComplete(owner), false)
})

test('a malformed email is dropped', () => {
  const owner = readLegalOwner({ VITE_LEGAL_OWNER: 'Ana', VITE_LEGAL_EMAIL: 'no es un correo' })
  assert.equal(owner.email, null)
  assert.equal(isComplete(owner), false)
})
