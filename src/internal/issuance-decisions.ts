import type { DatabaseSync } from 'node:sqlite'
import type { CredentialId, GrantId, IssuanceDecision } from '../types.ts'
import type { Correlation } from './issuance-intent.ts'
import { id, requireState } from './store.ts'

export const fenceSlots = 8
export const validLimit = (n: unknown): n is number =>
  typeof n === 'number' && Number.isSafeInteger(n) && n >= 64 && n <= 1048576

// Use the same ALTER sequence on initial provision and on exclusive upgrade.
const columns = [
  'decisionLimit INTEGER NOT NULL DEFAULT 64 CHECK(decisionLimit BETWEEN 64 AND 1048576)',
  'decisionCount INTEGER NOT NULL DEFAULT 0 CHECK(decisionCount BETWEEN 0 AND decisionLimit)',
  'positiveCount INTEGER NOT NULL DEFAULT 0 CHECK(positiveCount BETWEEN 0 AND decisionCount)'
]
const table = `CREATE TABLE issuance_decisions(
  issuanceId TEXT PRIMARY KEY CHECK(length(issuanceId)=32 AND issuanceId NOT GLOB '*[^0-9a-f]*' AND instr(issuanceId,char(0))=0),
  format INTEGER NOT NULL CHECK(format=1), digest BLOB NOT NULL CHECK(length(digest)=32),
  decided INTEGER NOT NULL CHECK(decided BETWEEN 0 AND 9007199254740991),
  state TEXT NOT NULL, gid TEXT UNIQUE, cid TEXT UNIQUE, generation INTEGER,
  CHECK((state='ABORTED' AND gid IS NULL AND cid IS NULL AND generation IS NULL)
     OR (state='COMMITTED' AND gid IS NOT NULL AND cid IS NOT NULL AND generation IS 1)),
  FOREIGN KEY(gid,cid,generation) REFERENCES credentials(gid,cid,generation)) STRICT`

export function decisionSchema(existing: string[]) {
  return [...existing.map(sql => sql.startsWith('CREATE TABLE installation(')
    ? sql.replace(') STRICT',', ' + columns.join(', ') + ') STRICT') : sql),table]
}

export function installDecisions(db: DatabaseSync, limit: number | undefined) {
  requireState(validLimit(limit),'CONFIG')
  for (const column of columns) db.exec('ALTER TABLE installation ADD COLUMN ' + column)
  requireState(db.prepare('UPDATE installation SET decisionLimit=?').run(limit).changes === 1)
  db.exec(table)
}

export function auditDecisions(db: DatabaseSync, watermark: number) {
  const meta = db.prepare('SELECT decisionLimit,decisionCount,positiveCount FROM installation').get()
  const totals = db.prepare('SELECT count(*) n,count(gid) positives FROM issuance_decisions').get()
  requireState(meta && totals && validLimit(meta.decisionLimit) &&
    totals.n === meta.decisionCount && totals.positives === meta.positiveCount)
  requireState(!db.prepare(`SELECT 1 FROM issuance_decisions d
    LEFT JOIN credentials c ON c.cid=d.cid LEFT JOIN grants g ON g.gid=d.gid
    WHERE d.decided>? OR (d.state='COMMITTED' AND
      (c.gid IS NOT d.gid OR c.generation IS NOT 1 OR c.issued IS NOT d.decided OR g.created IS NOT d.decided))
    LIMIT 1`).get(watermark))
}

export function checkSlot(db: DatabaseSync, fence: boolean) {
  requireState(db.prepare('SELECT 1 FROM installation WHERE decisionCount < decisionLimit - ?')
    .get(fence ? 0 : fenceSlots),'CAPACITY')
}

// The caller holds BEGIN IMMEDIATE from this lookup through the terminal insert.
export function priorDecision(db: DatabaseSync, key: Correlation): IssuanceDecision | 'conflict' | null {
  const row = db.prepare('SELECT digest,state,gid,cid FROM issuance_decisions WHERE issuanceId=?')
    .get(key.issuanceId)
  if (!row) return null
  requireState(row.digest instanceof Uint8Array && row.digest.length === 32)
  if (Buffer.from(row.digest).toString('hex') !== key.digest) return 'conflict'
  if (row.state === 'ABORTED') return { state: 'ABORTED' }
  requireState(row.state === 'COMMITTED' && id(row.gid) && id(row.cid))
  return { state:'COMMITTED', grantId: row.gid as GrantId, initialCredentialId: row.cid as CredentialId }
}

export function recordDecision(db: DatabaseSync, key: Correlation, now: number, result: IssuanceDecision) {
  const issued = result.state === 'COMMITTED'
  requireState(db.prepare('INSERT INTO issuance_decisions VALUES(?,1,?,?,?,?,?,?)')
    .run(key.issuanceId,Buffer.from(key.digest,'hex'),now,result.state,
      issued ? result.grantId : null,issued ? result.initialCredentialId : null,issued ? 1 : null).changes === 1)
  requireState(db.prepare(`UPDATE installation SET decisionCount=decisionCount+1,
    positiveCount=positiveCount+?`).run(issued ? 1 : 0).changes === 1)
}
