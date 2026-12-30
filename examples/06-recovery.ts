import assert from 'node:assert/strict'
import { test } from 'node:test'
import { openTac, type OperationId, type IssueResult, type OperationBinding, type Result, type Reservation } from '@roust/tac'
import { existing, finite, ok, sandbox, usingTac } from './support.js'
import { binding, host, operationId } from './host.js'

// Test-only transport model. Discard a real success and retain only the information
// available on an uncertain reply. These are synthetic failures, not injected store faults.
function lostIssue(reply: IssueResult): IssueResult {
  if (reply.kind !== 'success') return reply
  return { kind: 'failure', code: 'STORE', writeOutcome: 'unknown', recovery: {
    attemptedGrantId: reply.value.grantId, attemptedCredentialId: reply.value.credentialId
  } }
}
function lostReserve(reply: Result<Reservation & { firstAdmission: boolean }>): typeof reply {
  return reply.kind === 'success' ? { kind: 'failure', code: 'STORE', writeOutcome: 'unknown' } : reply
}

test('deny safely, drain, correlate lost issue and keep unresolved reservations held', () =>
  sandbox(async (o, dir) => {
    const missing = await openTac(existing(o))
    assert(missing.kind === 'failure' && missing.writeOutcome === 'none')
    let id: OperationId
    const t = ok(await openTac(o))
    const client = host(dir)
    let issue: IssueResult
    let intent: OperationBinding
    try {
      const c = ok(await t.admin.issue(finite))
      const denied = await t.verifier.verifyHmacSha256(c.credentialId, Buffer.of(1), Buffer.alloc(32))
      assert(denied.kind === 'denied' && denied.reason === 'INVALID')
      const { proof, constraints } = await client.request(t, c, 'write')
      // Keep this intent durably in a real host before attempting the reservation.
      id = operationId()
      intent = { grantId: c.grantId, credentialId: c.credentialId, generation: c.generation,
        opaqueScope: 'scope_B', units: 1 }
      const result = lostReserve(await t.access.reserve(proof, constraints, id, intent.opaqueScope, intent.units))
      assert(result.kind === 'failure' && result.writeOutcome === 'unknown')
      assert(!('recovery' in result))
      // No effect, no retry. This second scenario is an independent issuance.
      issue = lostIssue(await t.admin.issue(finite))
      assert(issue.kind === 'failure' && issue.writeOutcome === 'unknown')
    } finally {
      client.close()
      ok(await t.lifecycle.close())
    }

    const { attemptedGrantId, attemptedCredentialId } = issue.recovery
    await usingTac(existing(o), async recovered => {
      const record = ok(await recovered.admin.inspect(attemptedGrantId))
      assert.equal(record.credentialId, attemptedCredentialId)
      assert(!('secret' in record))
      // A complete ID match can still describe another owner's credential.
      // Quarantine this request. Never retry, rotate or revoke on this evidence.
      assert.equal(record.state, 'active')

      const row = ok(await recovered.recovery.lookup(id))
      assert(row && row.state === 'held')
      assert.deepEqual(binding(row), intent)
      const page = ok(await recovered.recovery.pending(null, 10))
      assert(page.items.some(item => item.operationId === id))
      assert.equal(page.nextCursor, null)
      assert.equal(ok(await recovered.admin.inspect(intent.grantId)).held, 1)
      // Simulate later authoritative proof that the host durably fenced the operation.
      // A missing result, elapsed timeout or held row alone must never trigger this.
      const evidence = { operationId: id, binding: intent, durableAbortFence: true }
      if (evidence.durableAbortFence && evidence.operationId === row.operationId) {
        assert.deepEqual(evidence.binding, binding(row))
        const settled = ok(await recovered.recovery.settle(id, evidence.binding, 'aborted'))
        assert.equal(settled.state, 'aborted')
      }
      const after = ok(await recovered.admin.inspect(intent.grantId))
      assert.equal(after.held, 0)
      assert.equal(after.consumed, 0)
    })
  }))
