import assert from 'node:assert/strict'
import { test } from 'node:test'
import { openTac, type Issued } from '@roust/tac'
import { existing, ok, sandbox, sign, unlimited } from './support.js'

test('provision, issue, verify raw HMAC, drain and reopen', () => sandbox(async options => {
  const t = ok(await openTac(options))
  let issued: Issued
  try {
    issued = ok(await t.admin.issue(unlimited))
    const message = Buffer.from('sample-v1\nread\n42', 'utf8')
    const tag = sign(issued.secret, message)
    const proof = ok(await t.verifier.verifyHmacSha256(issued.credentialId, message, tag))
    assert.equal(proof.grantId, issued.grantId)
    // Verification alone grants no access. Example 04 adds host replay protection.
  } finally { ok(await t.lifecycle.close()) }

  const reopened = ok(await openTac(existing(options)))
  try {
    const current = ok(await reopened.admin.inspect(issued.grantId))
    assert.equal(current.credentialId, issued.credentialId)
    assert.equal(current.state, 'active')
    assert(!('secret' in current))
  } finally { ok(await reopened.lifecycle.close()) }
}))
