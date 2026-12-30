import type { DatabaseSync } from 'node:sqlite'
import { denied, failure, success } from '../errors.ts'
import type { Grant, OperationBinding } from '../types.ts'
import { requireState } from './store.ts'
import type { Balance, Limits, Reserve, WireReply } from './store.ts'
import { lookup, matches } from './recovery.ts'

export const ledgerDDL = [
  'CREATE UNIQUE INDEX credential_binding ON credentials(gid,cid,generation)',
  `CREATE TABLE balances(gid TEXT PRIMARY KEY REFERENCES grants(gid),
    consumed INTEGER NOT NULL CHECK(consumed BETWEEN 0 AND 9007199254740991),
    held INTEGER NOT NULL CHECK(held BETWEEN 0 AND 9007199254740991),
    CHECK(consumed+held<=9007199254740991)) STRICT`,
  `CREATE TABLE operations(
    operationId TEXT PRIMARY KEY CHECK(length(operationId)=32 AND operationId NOT GLOB '*[^0-9a-f]*'
      AND instr(operationId,char(0))=0),
    gid TEXT NOT NULL REFERENCES balances(gid), cid TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK(generation BETWEEN 1 AND 9007199254740991),
    opaqueScope TEXT NOT NULL CHECK(length(opaqueScope) BETWEEN 1 AND 128
      AND opaqueScope NOT GLOB '*[^A-Za-z0-9_-]*' AND instr(opaqueScope,char(0))=0),
    units INTEGER NOT NULL CHECK(units BETWEEN 1 AND 9007199254740991),
    admittedAt INTEGER NOT NULL CHECK(admittedAt BETWEEN 0 AND 9007199254740991),
    state TEXT NOT NULL CHECK(state IN ('held','committed','aborted')),
    FOREIGN KEY(gid,cid,generation) REFERENCES credentials(gid,cid,generation)) STRICT`,
  'CREATE INDEX pending_operations ON operations(state,operationId)',
  'CREATE INDEX grant_operations ON operations(gid)'
]

export function balance(db: DatabaseSync, grant: Grant): Balance {
  const row = db.prepare('SELECT consumed,held FROM balances WHERE gid=?').get(grant.grantId)
  requireState(row && typeof row.consumed === 'number' && typeof row.held === 'number')
  const { consumed, held } = row
  requireState(consumed >= 0 && held >= 0 && Number.isSafeInteger(consumed + held) &&
    (grant.policy.quotaUnits === null || consumed + held <= grant.policy.quotaUnits))
  return { consumed, held }
}

export function auditLedger(db: DatabaseSync, g: Grant, watermark: number) {
  const totals = balance(db,g)
  let consumed = 0, held = 0
  const rows = db.prepare(`SELECT o.state,o.units,o.admittedAt,c.issued,c.retired FROM operations o
    JOIN credentials c USING(gid,cid,generation) WHERE o.gid=?`)
  for (const row of rows.iterate(g.grantId)) {
    const at = Number(row.admittedAt)
    requireState((g.policy.quotaUnits === null || Number(row.units) <= g.policy.quotaUnits) &&
      at >= Number(row.issued) && at <= watermark &&
      (row.retired === null || at <= Number(row.retired)) && (g.expiresAt === null || at < g.expiresAt))
    if (row.state === 'held') held += Number(row.units)
    if (row.state === 'committed') consumed += Number(row.units)
    requireState(Number.isSafeInteger(held + consumed))
  }
  requireState(totals.consumed === consumed && totals.held === held)
}

export function counts(db: DatabaseSync) {
  const row = db.prepare(`SELECT (SELECT count(*) FROM operations) AS total,
    (SELECT count(*) FROM operations WHERE state='held') AS open`).get()!
  return { open: Number(row.open), total: Number(row.total) }
}

export function reserve(db: DatabaseSync, g: Grant, now: number, c: Reserve, limits: Limits): WireReply {
  const { operationId, units, opaqueScope } = c
  const { grantId, credentialId, generation } = c.facts.pin
  const binding: OperationBinding = { grantId, credentialId, generation, opaqueScope, units }
  const prior = lookup(db,operationId)
  if (prior) {
    if (!matches(prior,binding)) return denied('CONFLICT')
    return success({ op: 'reserve', value: { ...prior, firstAdmission: false } })
  }
  if (!limits.pending || !limits.terminal) return failure('CONFIG')
  const { open, total } = counts(db)
  if (open >= limits.pending || total >= limits.terminal) return failure('CAPACITY')
  const { consumed, held } = balance(db,g)
  const ceiling = g.policy.quotaUnits
  if (ceiling !== null && units > ceiling - consumed - held) return denied('QUOTA')
  if (!Number.isSafeInteger(consumed + held + units)) return failure('CAPACITY')
  db.prepare("INSERT INTO operations VALUES(?,?,?,?,?,?,?,'held')")
    .run(operationId,grantId,credentialId,generation,opaqueScope,units,now)
  requireState(db.prepare('UPDATE balances SET held=held+? WHERE gid=?').run(units,grantId).changes === 1)
  return success({ op: 'reserve', value: { operationId, ...binding, admittedAt: now,
    state: 'held', firstAdmission: true } })
}
