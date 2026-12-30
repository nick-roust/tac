import { test } from 'node:test'
import assert from 'node:assert/strict'
import { validatePolicy } from '@roust/tac'

const unlimited = { ttlMs: null, quotaUnits: null, requests: null, issuance: null }
const finite = {
  ttlMs: 86_400_000, quotaUnits: 30,
  requests: { limit: 30, windowMs: 60_000 },
  issuance: { limit: 1, activeLimit: 1, windowMs: 86_400_000 }
}

function invalid(input: unknown) {
  assert.deepEqual(validatePolicy(input), { kind: 'failure', code: 'CONFIG', writeOutcome: 'none' })
}

test('explicit null limits, independent dimensions and exact upper bound', () => {
  for (const value of [unlimited, finite, { ...unlimited, quotaUnits: Number.MAX_SAFE_INTEGER }]) {
    assert.deepEqual(validatePolicy(value), { kind: 'success', value })
  }
})

test('nested policy snapshot survives mutations to the caller input', () => {
  const input = structuredClone(finite)
  const result = validatePolicy(input)
  assert.equal(result.kind, 'success')
  input.requests.limit = 999
  input.issuance.activeLimit = 999
  assert.deepEqual(result.value, finite)
  for (const part of [result.value, result.value.requests, result.value.issuance]) {
    assert.ok(Object.isFrozen(part))
  }
})

test('every numeric limit rejects coercion, fractions and unsafe integers', () => {
  for (const bad of [-1, 0, 0.1, Infinity, NaN, 2 ** 53, '1', true, {}, undefined]) {
    invalid({ ...finite, quotaUnits: bad })
    invalid({ ...finite, ttlMs: bad })
    for (const section of ['requests', 'issuance'] as const) {
      for (const field of Object.keys(finite[section])) {
        invalid({ ...finite, [section]: { ...finite[section], [field]: bad } })
      }
    }
  }
})

test('exact data fields at both levels, no accessors or inherited policy', () => {
  for (const bad of [undefined, null, [], Object.create(finite), { ...finite, extra: 0 },
    { ...finite, [Symbol()]: 1 }, { ...finite, issuance: finite.requests },
    { ...finite, requests: finite.issuance }, { ...finite, requests: {} },
    new Proxy(finite, { ownKeys() { throw Error('unexpected trap') } }),
    { ...finite, get ttlMs() { throw Error('unexpected getter') } }]) invalid(bad)
  for (const field of Object.keys(finite)) {
    const input = { ...finite }
    Reflect.deleteProperty(input, field)
    invalid(input)
  }
})
