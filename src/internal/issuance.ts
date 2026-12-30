import type { DatabaseSync } from 'node:sqlite'
import { denied, failure, success, type Result } from '../errors.ts'
import { positive } from '../policy.ts'
import type { Grant } from '../types.ts'
import type { Correlation } from './issuance-intent.ts'
import { recordDecision } from './issuance-decisions.ts'
import { requireState } from './store.ts'

const token = `sourceToken TEXT NOT NULL CHECK(length(sourceToken) BETWEEN 1 AND 128
    AND sourceToken NOT GLOB '*[^A-Za-z0-9_-]*' AND instr(sourceToken,char(0))=0)`

export const issuanceDDL = [
  `CREATE TABLE issuance_window(singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    windowMs INTEGER NOT NULL CHECK(windowMs BETWEEN 1 AND 9007199254740991)) STRICT`,
  `CREATE TABLE source_window(${token} PRIMARY KEY,
    bucket INTEGER NOT NULL CHECK(bucket BETWEEN 0 AND 9007199254740991),
    count INTEGER NOT NULL CHECK(count BETWEEN 1 AND 9007199254740991)) STRICT`,
  `CREATE TABLE grant_source(gid TEXT PRIMARY KEY REFERENCES grants(gid),
    ${token}) STRICT`,
  'CREATE INDEX by_source ON grant_source(sourceToken,gid)'
]

function bucket(now: number, width: number) {
  return Number(BigInt(now) / BigInt(width))
}

const live = `g.revoked=0 AND g.cid IS NOT NULL AND (g.expires IS NULL OR g.expires>?)`
const history = 'grant_source s JOIN grants g ON g.gid=s.gid'

// The binding survives compaction. Check the most recent successful bucket
// against immutable issue times, including grants subsequently retired.
function sourceState(db: DatabaseSync, source: string, width: number, now: number, mark: number) {
  const window = db.prepare('SELECT bucket,count FROM source_window WHERE sourceToken=?').get(source)
  const facts = db.prepare(`SELECT max(g.created) AS latest,
    count(*) FILTER (WHERE ${live}) AS active FROM ${history} WHERE s.sourceToken=?`).get(now,source)!
  const active = Number(facts.active)
  if (facts.latest === null) {
    requireState(!window)
    return { active, window: null }
  }
  const latest = Number(facts.latest)
  requireState(latest <= mark)
  const last = bucket(latest,width)
  if (!window) {
    requireState(!active && last < bucket(mark,width))
    return { active, window: null }
  }
  const count = db.prepare(`SELECT count(*) AS n FROM ${history}
    WHERE s.sourceToken=? AND g.created / CAST(? AS INTEGER)=?`).get(source,width,last)!.n
  requireState(window.bucket === last && positive(window.count) && window.count === count)
  return { active, window: { bucket: last, count: window.count } }
}

export function auditIssuance(db: DatabaseSync, watermark: number) {
  const width = db.prepare('SELECT windowMs FROM issuance_window').get()?.windowMs
  const hasSources = !!db.prepare('SELECT 1 FROM grant_source LIMIT 1').get()
  requireState(hasSources ? positive(width) : width === undefined)
  requireState(!db.prepare(`SELECT 1 FROM grants g LEFT JOIN grant_source s ON g.gid=s.gid
    WHERE (json_extract(g.policy,'$.issuance') IS NULL) != (s.gid IS NULL)
      OR json_extract(g.policy,'$.issuance.windowMs') != ? LIMIT 1`).get(width ?? null))
  requireState(!db.prepare(`SELECT 1 FROM source_window w WHERE NOT EXISTS
    (SELECT 1 FROM grant_source s WHERE s.sourceToken=w.sourceToken) LIMIT 1`).get())
  if (positive(width)) {
    for (const row of db.prepare('SELECT DISTINCT sourceToken FROM grant_source').iterate()) {
      sourceState(db,String(row.sourceToken),width,watermark,watermark)
    }
  }
}

// Reclaim at most one obsolete slot, only on pressure and in the same commit
// as its replacement. Never remove grant_source or an active dependency.
function makeRoom(db: DatabaseSync, limit: number, current: number, now: number) {
  const size = Number(db.prepare('SELECT count(*) AS n FROM source_window').get()!.n)
  if (size < limit) return true
  if (size > limit) return false
  return db.prepare(`DELETE FROM source_window WHERE sourceToken=(
    SELECT w.sourceToken FROM source_window w WHERE w.bucket<? AND NOT EXISTS
      (SELECT 1 FROM ${history} WHERE s.sourceToken=w.sourceToken AND ${live})
    ORDER BY w.bucket,w.sourceToken LIMIT 1)`).run(current,now).changes === 1
}

// Called under BEGIN IMMEDIATE after ID and policy checks. All denials precede
// source mutations. Any later error rolls back this charge and the entire issue.
export function chargeIssue(db: DatabaseSync, grant: Grant, source: string,
  cap: number, mark: number, correlation?: Correlation): Result<void> {
  const rule = grant.policy.issuance
  requireState(rule && positive(cap),'CONFIG')
  const { windowMs, limit, activeLimit } = rule
  const now = grant.createdAt
  const pinned = db.prepare('SELECT windowMs FROM issuance_window').get()
  if (pinned && pinned.windowMs !== windowMs) return failure('CONFIG')
  if (!pinned) requireState(!db.prepare('SELECT 1 FROM grant_source LIMIT 1').get())
  const { active, window } = sourceState(db,source,windowMs,now,mark)
  const current = bucket(now,windowMs)
  const count = window?.bucket === current ? window.count : 0
  // Only a confirmed policy denial creates a negative decision.
  function limited(retryAt?: number): Result<void> {
    if (correlation) recordDecision(db,correlation,now,{ state:'ABORTED' })
    return retryAt === undefined ? denied('ISSUANCE_LIMIT')
      : { kind:'denied',reason:'ISSUANCE_LIMIT',retryAt }
  }
  if (active >= activeLimit) return limited()
  if (count >= limit) {
    const retryAt = (current + 1) * windowMs
    if (!Number.isSafeInteger(retryAt)) return failure('CLOCK')
    return limited(retryAt)
  }
  if (!window && !makeRoom(db,cap,current,now)) return failure('CAPACITY')
  if (!pinned) db.prepare('INSERT INTO issuance_window VALUES(1,?)').run(windowMs)
  db.prepare(`INSERT INTO source_window VALUES(?,?,?)
    ON CONFLICT(sourceToken) DO UPDATE SET bucket=excluded.bucket,count=excluded.count`)
    .run(source,current,count+1)
  return success(undefined)
}
