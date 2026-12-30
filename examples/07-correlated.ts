import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import type { IssuanceIntent, IssuanceId, IssuanceBindingId } from '@roust/tac'
import { existing, finite, ok, sandbox, usingTac } from './support.js'

// Two synthetic requests in a single trusted installation. This separate host
// journal models one owner. No snapshot restore or real delivery occurs here.
test('v5 recovery without attempted IDs and cancellation before entry', () =>
  sandbox(async (base, dir) => {
    const D = 64
    const options = { ...base, bounds: { ...base.bounds, issuanceDecisions: D } }
    const file = join(dir, 'requests.db')
    const nonce = () => randomBytes(16).toString('hex')
    const host = new DatabaseSync(file)
    host.exec(`PRAGMA synchronous=FULL;
      CREATE TABLE requests (request TEXT PRIMARY KEY, token TEXT UNIQUE,
        payload TEXT, state TEXT, lease TEXT, outcome TEXT) STRICT`)
    try {
      await usingTac(options, async t => {
        const issue = t.admin.issueCorrelated
        for (const request of ['lost', 'delayed']) {
          const i: IssuanceIntent = {
            issuanceId: nonce() as IssuanceId, bindingId: nonce() as IssuanceBindingId,
            installation: base.store.installation, namespace: base.namespace, policy: finite
          }
          assert.notEqual(String(i.issuanceId), String(i.bindingId))
          // A single conditional INSERT owns the logical request and ticket.
          // A duplicate or a failed commit must not dispatch.
          const saved = host.prepare(`INSERT INTO requests
            SELECT ?,?,?,'prepared',NULL,NULL
            WHERE (SELECT count(*) FROM requests WHERE state!='closed') < 8
              AND (SELECT count(*) FROM requests WHERE state='closed') < ?`)
            .run(request, i.issuanceId, JSON.stringify(i), D - 8)
          assert.equal(saved.changes, 1)
          const claim = host.prepare(`UPDATE requests SET state='dispatch',lease=?
            WHERE request=? AND state='prepared'`).run(nonce(), request)
          assert.equal(claim.changes, 1)
          if (request === 'lost') {
            // Drop the entire real response. Do not send or persist the secret.
            await issue(i)
          }
        }
      })
    } finally { host.close() }

    // Old dispatcher has drained. The journal and installation are current.
    const recovery = new DatabaseSync(file)
    try {
      recovery.exec('PRAGMA synchronous=FULL')
      await usingTac(existing(options), async t => {
        const reconcile = t.admin.reconcileIssue
        for (const request of ['lost', 'delayed']) {
          const lease = nonce()
          const row = recovery.prepare(`UPDATE requests SET state='recovering',lease=?
            WHERE request=? AND state='dispatch' RETURNING payload`).get(lease, request)
          assert(row)
          // Read only this fixture's own protected snapshot.
          const original = JSON.parse(String(row.payload)) as IssuanceIntent
          const answer = await reconcile(original)
          if (answer.kind !== 'success') throw new Error('Keep request quarantined')
          const decision = answer.value
          assert.equal(decision.state, request === 'lost' ? 'COMMITTED' : 'ABORTED')
          assert(!('secret' in decision))
          assert.deepEqual(ok(await reconcile(original)), decision)
          const done = recovery.prepare(`UPDATE requests SET state='closed',outcome=?
            WHERE request=? AND state='recovering' AND lease=?`)
            .run(JSON.stringify(decision), request, lease)
          assert.equal(done.changes, 1)
        }
      })
    } finally { recovery.close() }
  }))
