import assert from 'node:assert/strict'
import { test } from 'node:test'
import { randomBytes } from 'node:crypto'
import type { Outcome } from '@roust/tac'
import { finite, ok, sandbox, usingTac } from './support.js'
import { binding, host, operationId } from './host.js'

test('claim nonce, admit a read, reserve once and settle from synthetic evidence', () => sandbox((o, dir) =>
  usingTac(o, async t => {
    const c = ok(await t.admin.issue(finite))
    const client = host(dir)
    try {
      const nonce = randomBytes(16).toString('hex')
      const read = await client.request(t, c, 'read', nonce)
      ok(await t.access.admit(read.proof, read.constraints))
      assert.equal((await t.access.admit(read.proof, read.constraints)).kind, 'denied')
      await assert.rejects(client.request(t, c, 'read', nonce), /replayed/)

      const write = await client.request(t, c, 'write')
      // Persist the host intent, scope, units and independent ID before reserve in a real application.
      const id = operationId()
      async function duplicateRequest(scope: string) {
        const { proof, constraints } = await client.request(t, c, 'write')
        return t.access.reserve(proof, constraints, id, scope, 2)
      }
      const first = ok(await t.access.reserve(write.proof, write.constraints, id, 'scope_A', 2))
      assert(first.firstAdmission && first.state === 'held')
      const original = binding(first)
      assert.deepEqual(original, { grantId: c.grantId, credentialId: c.credentialId,
        generation: c.generation, opaqueScope: 'scope_A', units: 2 })
      // Only this branch could start a fenced host operation. No external effect in this example.
      const duplicate = ok(await duplicateRequest('scope_A'))
      assert.equal(duplicate.firstAdmission, false)
      assert.deepEqual(await duplicateRequest('scope_B'), { kind: 'denied', reason: 'CONFLICT' })
      assert.equal(ok(await t.admin.inspect(c.grantId)).held, 2)

      const outcome: Outcome = 'committed' // simulated durable host receipt
      for (let i = 0; i < 2; i++) {
        assert.equal(ok(await t.recovery.settle(id, original, outcome)).state, 'committed')
      }
      const totals = ok(await t.admin.inspect(c.grantId))
      assert.equal(totals.held, 0)
      assert.equal(totals.consumed, 2)
      const next = await client.request(t, c, 'write')
      assert.deepEqual(await t.access.reserve(next.proof, next.constraints, operationId(), 'scope_A', 1),
        { kind: 'denied', reason: 'QUOTA' })
    } finally { client.close() }
  })))
