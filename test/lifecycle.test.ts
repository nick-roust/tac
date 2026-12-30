import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  initialGrant, checkGrant, checkTime, revokeGrant, revokeCredential, rotate, checkProofConstraints
} from '@roust/tac'
import type { GrantId, CredentialId, Result } from '@roust/tac'

const first = '1'.repeat(32) as CredentialId
const second = '2'.repeat(32) as CredentialId
const expected = { grantId: 'a'.repeat(32) as GrantId, credentialId: first, generation: 1 }
const policy = { ttlMs: 10, quotaUnits: 2, requests: null, issuance: null }
const ids = { grantId: expected.grantId, credentialId: first }
function value<T>(result: Result<T>): T {
  assert.equal(result.kind, 'success')
  return result.value
}
const grant = value(initialGrant(ids, policy, 100))

test('rotation preserves identity and original deadline, stale version cannot win again', () => {
  const next = value(rotate(grant, expected, second, 109))
  assert.deepEqual(next, { ...grant, credentialId: second, generation: 2 })
  assert.deepEqual(next.policy, grant.policy)
  assert.ok(Object.isFrozen(next))
  assert.equal(grant.credentialId, first)
  assert.deepEqual(value(revokeCredential(next, first)), next)
  for (const mismatch of [expected, { ...expected, credentialId: second },
    { ...expected, generation: 2 }, { ...expected, generation: 2, credentialId: second,
      grantId: 'b'.repeat(32) as GrantId }]) {
    assert.deepEqual(rotate(next, mismatch, first, 109), { kind: 'denied', reason: 'STALE' })
  }
  assert.deepEqual(checkGrant(next, 110), { kind: 'denied', reason: 'EXPIRED' })
})

test('terminal retirement, grant revocation and idempotent repeats', () => {
  const retired = value(revokeCredential(grant, first))
  assert.equal(retired.credentialId, null)
  assert.equal(retired.generation, 2)
  assert.deepEqual(value(revokeCredential(retired, first)), retired)
  for (const state of [retired, value(revokeGrant(retired)), value(revokeGrant(grant))]) {
    assert.deepEqual(rotate(state, expected, second, 105), { kind: 'denied', reason: 'REVOKED' })
    const revoked = value(revokeGrant(state))
    assert.equal(revoked.revoked, true)
    assert.equal(revoked.credentialId, null)
    assert.deepEqual(value(revokeGrant(revoked)), revoked)
  }
})

test('malformed or unchanged replacement and generation overflow fail closed', () => {
  const badId = 'F'.repeat(32) as CredentialId
  assert.equal(initialGrant({ ...ids, credentialId: badId }, policy, 0).kind, 'denied')
  assert.equal(rotate(grant, expected, badId, 100).kind, 'denied')
  assert.deepEqual(rotate(grant, expected, first, 100), { kind: 'denied', reason: 'CONFLICT' })
  const generation = Number.MAX_SAFE_INTEGER
  assert.equal(rotate({ ...grant, generation }, { ...expected, generation }, second, 100).kind, 'failure')
  assert.equal(revokeGrant({ ...grant, generation }).kind, 'failure')
})

test('corrupt snapshots cannot extend a grant or allow rotation', () => {
  for (const invalid of [
    { ...grant, expiresAt: null }, { ...grant, expiresAt: 111 },
    { ...grant, generation: 0 }, { ...grant, revoked: true },
    { ...grant, policy: { ...policy, quotaUnits: 0 } }
  ]) {
    assert.deepEqual(checkGrant(invalid, 105), { kind: 'failure', code: 'CORRUPT', writeOutcome: 'none' })
    assert.equal(rotate(invalid, expected, second, 105).kind, 'failure')
    assert.equal(revokeGrant(invalid).kind, 'failure')
  }
})

test('inclusive creation and exclusive expiry without cleanup', () => {
  assert.equal(checkGrant(grant, 99).kind, 'failure')
  for (const now of [100, 109]) assert.equal(checkGrant(grant, now).kind, 'success')
  for (const now of [110, 111]) {
    assert.deepEqual(checkGrant(grant, now), { kind: 'denied', reason: 'EXPIRED' })
    assert.equal(rotate(grant, expected, second, now).kind, 'denied')
  }
})

test('safe addition, clock high-water mark and unlimited lifetime', () => {
  const max = Number.MAX_SAFE_INTEGER
  assert.equal(value(initialGrant(ids, policy, max - 10)).expiresAt, max)
  assert.equal(initialGrant(ids, policy, max - 9).kind, 'failure')
  const permanent = value(initialGrant(ids, { ...policy, ttlMs: null }, 0))
  assert.equal(permanent.expiresAt, null)
  assert.equal(checkGrant(permanent, max).kind, 'success')
  assert.equal(value(checkTime(0, 0)), 0)
  assert.equal(value(checkTime(101, 100)), 101)
  assert.equal(checkTime(100, 101).kind, 'failure')
  for (const bad of [-1, NaN, Infinity, max + 1, 0.5]) {
    assert.equal(checkTime(bad, 0).kind, 'failure')
    assert.equal(checkTime(100, bad).kind, 'failure')
    assert.equal(initialGrant(ids, policy, bad).kind, 'failure')
  }
})

test('wrong method denied, earliest request or proof deadline applies', () => {
  const required = { requiredMethod: 'hmacSha256', notAfter: 101 } as const
  assert.deepEqual(checkProofConstraints('direct', 100, required, 100),
    { kind: 'denied', reason: 'INVALID' })
  assert.equal(checkProofConstraints('hmacSha256', 100, required, 100).kind, 'success')
  assert.equal(checkProofConstraints('hmacSha256', 100, required, 101).kind, 'denied')
  const later = { ...required, notAfter: 50_000 }
  assert.equal(checkProofConstraints('hmacSha256', 0, later, 29_999).kind, 'success')
  assert.equal(checkProofConstraints('hmacSha256', 0, later, 30_000).kind, 'denied')
  const max = Number.MAX_SAFE_INTEGER
  assert.equal(checkProofConstraints('hmacSha256', max, later, max).kind, 'failure')
})

test('transitions detach policy from mutable input, including no-op revocation', () => {
  const base = value(initialGrant(ids, {
    ttlMs: 10, quotaUnits: 30,
    requests: { limit: 5, windowMs: 1000 },
    issuance: { activeLimit: 1, limit: 2, windowMs: 2000 }
  }, 100))
  for (const current of [base, value(revokeGrant(base)), value(revokeCredential(base, first))]) {
    const input = {
      ...structuredClone(current),
      policy: {
        ...current.policy,
        requests: { limit: 5, windowMs: 1000 },
        issuance: { activeLimit: 1, limit: 2, windowMs: 2000 }
      }
    }
    const results = [
      value(revokeCredential(input, first)), value(revokeCredential(input, second)),
      value(revokeGrant(input))
    ]
    if (current === base) results.push(value(rotate(input, expected, second, 101)))
    input.policy.quotaUnits = null
    input.policy.requests.limit = 99
    input.policy.issuance.activeLimit = 99
    input.generation = 999
    for (const state of results) {
      assert.deepEqual(state.policy, base.policy)
      assert.notEqual(state.generation, 999)
      for (const part of [state, state.policy, state.policy.requests, state.policy.issuance]) {
        assert.ok(Object.isFrozen(part))
      }
    }
  }
})
