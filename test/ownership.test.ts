import { test } from 'node:test'
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { openTac, type IssuanceIntent, type IssuanceId, type IssuanceBindingId } from '@roust/tac'
import { sandbox, existing, ok, finite } from '../examples/support.ts'

test('recovery never discloses a secret or transfers an existing claim', () =>
  sandbox(async base => {
    const config = { ...base, bounds: { ...base.bounds, issuanceDecisions: 64 } }
    function request(): IssuanceIntent {
      return {
        issuanceId: randomBytes(16).toString('hex') as IssuanceId,
        bindingId: randomBytes(16).toString('hex') as IssuanceBindingId,
        installation: base.store.installation, namespace: base.namespace, policy: finite
      }
    }
    const intent = request()
    const t = ok(await openTac(config))
    const issued = await t.admin.issueCorrelated(intent)
    try {
      assert.equal(issued.kind, 'success')
    } finally { ok(await t.lifecycle.close()) }

    const peer = ok(await openTac(existing(config)))
    try {
      const original = ok(issued)
      const conflict = { kind: 'denied', reason: 'CONFLICT' }
      const committed = { state: 'COMMITTED', grantId: original.grantId,
        initialCredentialId: original.credentialId }
      const altered = { ...intent, bindingId: request().bindingId }
      assert.deepEqual(await peer.admin.issueCorrelated(altered), conflict)
      assert.deepEqual(await peer.admin.reconcileIssue(altered), conflict)
      assert.deepEqual(await peer.admin.issueCorrelated(intent), conflict)
      assert.deepEqual(ok(await peer.admin.reconcileIssue(intent)), committed)
      const missing = request()
      assert.deepEqual(ok(await peer.admin.reconcileIssue(missing)), { state: 'ABORTED' })
      assert.deepEqual(await peer.admin.issueCorrelated(missing), conflict)
      const proof = ok(await peer.verifier.validateCredential(original.credentialId, original.secret))
      assert.equal(proof.grantId, original.grantId)
      assert.deepEqual(ok(await peer.admin.reconcileIssue(intent)), committed)
    } finally { ok(await peer.lifecycle.close()) }
  }))
