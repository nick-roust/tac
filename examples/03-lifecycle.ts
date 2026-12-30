import { test } from 'node:test'
import assert from 'node:assert/strict'
import { setTimeout as sleep } from 'node:timers/promises'
import type { Issued } from '@roust/tac'
import { finite, ok, sandbox, usingTac, sign } from './support.js'

test('rotate with stable identity, revoke and observe expiration', () => sandbox(o => usingTac(o, async t => {
  const message = Buffer.from('lifecycle')
  const verify = (c: Issued) => t.verifier.verifyHmacSha256(c.credentialId, message, sign(c.secret, message))
  const first = ok(await t.admin.issue(finite))
  const next = ok(await t.admin.rotate(first.grantId, first.credentialId, first.generation))
  assert.equal(next.grantId, first.grantId)
  assert.equal(next.generation, first.generation + 1)
  assert.notEqual(next.credentialId, first.credentialId)
  assert.equal(next.expiresAt, first.expiresAt)
  assert.equal((await verify(first)).kind, 'denied')
  assert.equal(ok(await t.admin.revokeCredential(first.credentialId)), 'alreadyRetired')
  ok(await verify(next))
  ok(await t.admin.revokeGrant(next.grantId))
  assert.equal((await verify(next)).kind, 'denied')
  const other = ok(await t.admin.issue(finite))
  ok(await t.admin.revokeCredential(other.credentialId))
  assert.equal(ok(await t.admin.inspect(other.grantId)).state, 'retired')
  const short = ok(await t.admin.issue({ ...finite, ttlMs: 250 }))
  assert(short.expiresAt !== null)
  while (Date.now() < short.expiresAt) await sleep(20)
  assert.equal(ok(await t.admin.inspect(short.grantId)).state, 'expired')
  assert.equal((await verify(short)).kind, 'denied')
})))
