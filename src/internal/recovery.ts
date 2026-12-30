import type { DatabaseSync } from 'node:sqlite'
import { denied, success } from '../errors.ts'
import { exactRecord, positive } from '../policy.ts'
import type { OperationBinding, OperationId, Reservation } from '../types.ts'
import { id, requireState } from './store.ts'
import type { LedgerCommand, LedgerData, Page, Settlement, WireReply } from './store.ts'

export function scope(value: unknown): value is string {
  return typeof value === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(value)
}

const fields = ['grantId','credentialId','generation','opaqueScope','units']
export function validBinding(b: OperationBinding) {
  return exactRecord(b,fields) && validFields(b)
}
function validFields(b: OperationBinding) {
  return id(b.grantId) && id(b.credentialId) && positive(b.generation) && scope(b.opaqueScope) && positive(b.units)
}
export function matches(a: OperationBinding, b: OperationBinding) {
  return a.grantId === b.grantId && a.credentialId === b.credentialId &&
    a.generation === b.generation && a.opaqueScope === b.opaqueScope && a.units === b.units
}

function validate(r: Reservation, first = false) {
  requireState(exactRecord(r,[...fields,'operationId','admittedAt','state',...(first ? ['firstAdmission'] : [])])
    && validFields(r) && id(r.operationId) && (r.admittedAt === 0 || positive(r.admittedAt))
    && ['held','committed','aborted'].includes(r.state))
  return Object.freeze(r)
}

export const projection = 'operationId, gid AS grantId, cid AS credentialId, generation, opaqueScope, units, admittedAt, state'
export function lookup(db: DatabaseSync, operationId: OperationId) {
  const row = db.prepare('SELECT '+projection+' FROM operations WHERE operationId=?').get(operationId)
  return row ? validate(row as Reservation) : null
}
export function pending(db: DatabaseSync, cursor: OperationId | null, size: number): Page {
  const rows = db.prepare('SELECT '+projection+
    " FROM operations WHERE state='held' AND operationId>? ORDER BY operationId LIMIT ?")
    .all(cursor ?? '',size+1)
  const items = rows.slice(0,size).map(row => validate(row as Reservation))
  return { items, nextCursor: rows.length > size ? items[size-1]!.operationId : null }
}

// Only the trusted recovery caller supplies a proven operation outcome. No inference
// from time, credential status, absence or an unavailable consumer.
export function settle(db: DatabaseSync, c: Settlement): WireReply {
  const prior = lookup(db,c.operationId)
  if (!prior) return denied('NOT_FOUND')
  if (!matches(prior,c.binding)) return denied('CONFLICT')
  if (prior.state === c.outcome) return success({ op: 'settle', value: prior })
  if (prior.state !== 'held') return denied('CONFLICT')
  requireState(db.prepare("UPDATE operations SET state=? WHERE operationId=? AND state='held'")
    .run(c.outcome,c.operationId).changes === 1)
  requireState(db.prepare('UPDATE balances SET held=held-?,consumed=consumed+? WHERE gid=? AND held>=?')
    .run(prior.units,c.outcome === 'committed' ? prior.units : 0,prior.grantId,prior.units).changes === 1)
  return success({ op: 'settle', value: { ...prior, state: c.outcome } })
}

// Structured clone removes frozen descriptors. Validate the reply against the
// original command before allowing any reservation or recovery data to escape.
export function freezeLedger(c: LedgerCommand, data: LedgerData) {
  requireState(data.op === c.op && exactRecord(data,['op','value']))
  switch (data.op) {
    case 'reserve': {
      const r = data.value
      requireState(c.op === 'reserve' && r.operationId === c.operationId &&
        matches(r,{ ...c.facts.pin, opaqueScope: c.opaqueScope, units: c.units }) &&
        typeof r.firstAdmission === 'boolean' && (!r.firstAdmission || r.state === 'held'))
      validate(r,true)
      break
    }
    case 'settle':
      requireState(c.op === 'settle' && data.value.operationId === c.operationId &&
        matches(data.value,c.binding) && data.value.state === c.outcome)
      validate(data.value)
      break
    case 'find':
      if (data.value !== null) {
        requireState(c.op === 'find' && data.value.operationId === c.operationId)
        validate(data.value)
      }
      break
    case 'pending': {
      const page = data.value
      requireState(c.op === 'pending' && exactRecord(page,['items','nextCursor']) &&
        Array.isArray(page.items) && page.items.length <= c.size)
      let last: string = c.cursor ?? ''
      for (const item of page.items) {
        requireState(validate(item).state === 'held' && item.operationId > last)
        last = item.operationId
      }
      requireState(page.nextCursor === null || (page.items.length === c.size && page.nextCursor === last))
      Object.freeze(page.items)
      Object.freeze(page)
    }
  }
  Object.freeze(data)
}
