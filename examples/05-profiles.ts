import { test } from 'node:test'
import assert from 'node:assert/strict'
import { validatePolicy, type Policy } from '@roust/tac'
import { ok, sandbox, usingTac } from './support.js'
import { host } from './host.js'

const profiles: Record<string, Policy> = {
  'Unlimited sandbox': { ttlMs: null, quotaUnits: null, requests: null, issuance: null },
  'Integration test': {
    ttlMs: 3_600_000, quotaUnits: 200, requests: { limit: 60, windowMs: 60_000 }, issuance: null
  },
  'Public demo': {
    ttlMs: 86_400_000, quotaUnits: 30, requests: { limit: 30, windowMs: 60_000 },
    issuance: { activeLimit: 1, limit: 1, windowMs: 86_400_000 }
  }
}

for (const [name, policy] of Object.entries(profiles)) {
  test(name + ' requires signed admission', () => sandbox((o, dir) => usingTac(o, async t => {
    const rules = ok(validatePolicy(policy))
    // Operator for the first two profiles. The host runs this automatically for the demo.
    const source = rules.issuance ? 'synthetic_opaque_source' : undefined
    const c = ok(await t.admin.issue(rules, source))
    if (source) {
      const second = await t.admin.issue(rules, source)
      assert(second.kind === 'denied' && second.reason === 'ISSUANCE_LIMIT')
    }
    const client = host(dir)
    try {
      const { proof, constraints } = await client.request(t, c, 'read')
      const admitted = ok(await t.access.admit(proof, constraints))
      assert.equal(admitted.grantId, c.grantId)
      assert.equal(admitted.admittedAt < constraints.notAfter, true)
    } finally { client.close() }
  })))
}
