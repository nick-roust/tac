import type { DatabaseSync } from 'node:sqlite'
import type { Grant } from '../types.ts'
import { failure, success } from '../errors.ts'
import type { Result } from '../errors.ts'
import { requireState } from './store.ts'

export const windowDDL = `CREATE TABLE request_window(
  gid TEXT PRIMARY KEY REFERENCES grants(gid),
  bucket INTEGER NOT NULL CHECK(bucket BETWEEN 0 AND 9007199254740991),
  count INTEGER NOT NULL CHECK(count BETWEEN 0 AND 9007199254740991)) STRICT`

function index(now: number, width: number) {
  return Number(BigInt(now) / BigInt(width))
}

export function initialize(db: DatabaseSync, g: Grant) {
  const rule = g.policy.requests
  if (rule) db.prepare('INSERT INTO request_window VALUES(?,?,0)')
    .run(g.grantId,index(g.createdAt,rule.windowMs))
}

export function windowState(db: DatabaseSync, g: Grant, watermark: number) {
  const row = db.prepare('SELECT bucket,count FROM request_window WHERE gid=?').get(g.grantId)
  const rule = g.policy.requests
  if (!rule) {
    requireState(!row)
    return null
  }
  requireState(row && typeof row.bucket === 'number' && typeof row.count === 'number')
  const { bucket, count } = row
  const first = index(g.createdAt,rule.windowMs)
  requireState(Number.isSafeInteger(bucket) && bucket >= first && bucket <= index(watermark,rule.windowMs)
    && Number.isSafeInteger(count) && count >= 0 && count <= rule.limit
    && (count > 0 || bucket === first)
    && (g.expiresAt === null || bucket <= index(g.expiresAt - 1,rule.windowMs)))
  return { bucket, count }
}

// Called once inside the writer after successful key comparison and live pin recheck.
export function charge(db: DatabaseSync, g: Grant, now: number, watermark: number): Result<void> {
  if (!Number.isSafeInteger(now + 30_000)) return failure('CLOCK')
  const prior = windowState(db,g,watermark)
  const rule = g.policy.requests
  if (!rule || !prior) return success(undefined)
  const bucket = index(now,rule.windowMs)
  const used = prior.bucket === bucket ? prior.count : 0
  if (used === rule.limit) {
    const retryAt = (bucket + 1) * rule.windowMs
    if (!Number.isSafeInteger(retryAt)) return failure('CLOCK')
    return { kind: 'denied', reason: 'RATE_LIMIT', retryAt }
  }
  requireState(db.prepare('UPDATE request_window SET bucket=?, count=? WHERE gid=?')
    .run(bucket,used + 1,g.grantId).changes === 1)
  return success(undefined)
}
