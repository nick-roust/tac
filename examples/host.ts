import { DatabaseSync } from 'node:sqlite'
import { randomBytes } from 'node:crypto'
import { join } from 'node:path'
import type { Issued, OperationId, Tac, Reservation, OperationBinding } from '@roust/tac'
import { authenticate } from './support.js'

export function operationId(): OperationId {
  // Brand only a locally generated 16-byte value encoded as 32 lowercase hex characters.
  return randomBytes(16).toString('hex') as OperationId
}

export function binding(r: Reservation): OperationBinding {
  const { grantId, credentialId, generation, opaqueScope, units } = r
  return { grantId, credentialId, generation, opaqueScope, units }
}

// Synthetic host replay store. A real deployment must share claims across all workers.
export function host(dir: string) {
  const db = new DatabaseSync(join(dir, 'data', 'replay.db'))
  db.exec('CREATE TABLE IF NOT EXISTS claims (cid TEXT, nonce TEXT, PRIMARY KEY(cid,nonce)) STRICT')
  const claim = db.prepare('INSERT INTO claims VALUES (?,?) ON CONFLICT DO NOTHING')
  return {
    close: () => db.close(),
    async request(t: Tac, c: Issued, action: 'read' | 'write', nonce = randomBytes(16).toString('hex')) {
      // The sample client signs a timestamp. The host fixes the allowed lifetime.
      const signedAt = Date.now()
      const message = Buffer.from(JSON.stringify([action, c.credentialId, nonce, signedAt]), 'utf8')
      const proof = await authenticate(t, c, message)
      const notAfter = signedAt + 10_000
      const now = Date.now()
      // The test owner permits these two actions for this grant only.
      if (proof.grantId !== c.grantId || !['read', 'write'].includes(action)) throw new Error('Forbidden')
      if (!Number.isSafeInteger(notAfter) || signedAt > now || now >= notAfter || claim.run(c.credentialId, nonce).changes !== 1) {
        throw new Error('Expired or replayed')
      }
      return { proof, constraints: { requiredMethod: 'hmacSha256', notAfter } as const }
    }
  }
}
