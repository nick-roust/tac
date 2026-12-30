import { checkSlot, priorDecision, recordDecision } from './issuance-decisions.ts'
import { lstatSync } from 'node:fs'
import { dirname } from 'node:path'
import { chargeIssue } from './issuance.ts'
import { balance, reserve } from './ledger.ts'
import { lookup, pending, settle } from './recovery.ts'
import { admit } from './admission.ts'
import { charge, initialize } from './rate.ts'
import type { DatabaseSync } from 'node:sqlite'
import { denied, failure, success } from '../errors.ts'
import { checkGrant, checkTime, initialGrant, revokeCredential, revokeGrant, rotate } from '../lifecycle.ts'
import { assertRoots, audit, auditBounds, disk, checkCommitBudget, openDatabase } from './schema.ts'
import { decode, keyStamp, requireState, StoreFault, validSource } from './store.ts'
import type { Command, Data, WireReply, Request, Startup } from './store.ts'
import type { Grant } from '../types.ts'

export function classify(error: unknown) {
  if (error instanceof StoreFault) return error.code
  const code = Number((error as { errcode?: number })?.errcode) & 255
  if (code === 5 || code === 6) return 'BUSY'
  if (code === 13) return 'CAPACITY'
  if (code === 11 || code === 26) return 'CORRUPT'
  return 'STORE'
}

function read(db: DatabaseSync, gid: string, now: number): Data | null {
  const row = db.prepare(`SELECT g.*, c.version FROM grants g LEFT JOIN credentials c
    ON c.gid=g.gid AND g.cid=c.cid AND c.retired IS NULL AND g.generation=c.generation
    WHERE g.gid=?`).get(gid)
  if (!row) return null
  requireState((row.cid === null) === (row.version === null))
  return { grant: decode(row), version: row.version as number | null, now }
}

function persist(db: DatabaseSync, grant: Grant, now: number, version: number, old?: Grant) {
  if (!old) {
    db.prepare('INSERT INTO grants VALUES(?,?,?,?,?,?,0)').run(grant.grantId,
      grant.credentialId, grant.generation, now, grant.expiresAt, JSON.stringify(grant.policy))
    db.prepare('INSERT INTO balances VALUES(?,0,0)').run(grant.grantId)
    initialize(db,grant)
  } else {
    if (old.credentialId) {
      const reason = grant.revoked ? 'grant' : grant.credentialId ? 'rotation' : 'credential'
      requireState(db.prepare(`UPDATE credentials SET retired=?,reason=?
        WHERE cid=? AND retired IS NULL`).run(now,reason,old.credentialId).changes === 1)
    }
    requireState(db.prepare(`UPDATE grants SET cid=?, generation=?, revoked=?
      WHERE gid=? AND generation=? AND cid IS ?`).run(grant.credentialId,grant.generation,
        Number(grant.revoked),grant.grantId,old.generation,old.credentialId).changes === 1)
  }
  if (grant.credentialId) {
    db.prepare('INSERT INTO credentials VALUES(?,?,?,?,?,NULL,NULL)').run(
      grant.credentialId,grant.grantId,grant.generation,now,version)
  }
  const stored = read(db,grant.grantId,now)
  requireState(stored && stored.grant.credentialId === grant.credentialId)
  return success(stored)
}

export function connect({ options: o, test }: Startup) {
  const schema = o.limits.issuanceDecisions === undefined ? 4 : 5
  const { db, epoch, verifyPath } = openDatabase(o,test)
  let version: number | undefined
  let oldest: number | null = null
  const minHeld = db.prepare("SELECT min(admittedAt) AS oldest FROM operations WHERE state='held'")
  function held() {
    const value = minHeld.get()!.oldest
    requireState(value === null || (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0))
    return value
  }
  const identities = new Map<string,string>()
  function checkFiles() {
    verifyPath()
    if (!o.protectedFiles) return
    for (const file of o.protectedFiles) requireState(keyStamp(file.path) === file.stamp,'KEY')
    const parent = lstatSync(dirname(o.path))
    requireState(parent.uid === process.getuid?.() && (parent.mode & 0o377) === 0o300,'STORE')
    disk(o.path)
    for (const suffix of ['', '-wal', '-shm']) {
      const stat = lstatSync(o.path + suffix,{ bigint: true })
      const identity = [stat.dev,stat.ino].join('/')
      requireState((stat.mode & 0o600n) === 0o600n &&
        (!identities.has(suffix) || identities.get(suffix) === identity),'STORE')
      identities.set(suffix,identity)
    }
  }
  // Audit the same locked snapshot we will use after any external commit.
  function revalidate() {
    const current = Number(db.prepare('PRAGMA data_version').get()!.data_version)
    if (current === version) return
    audit(db,schema)
    auditBounds(db,o,schema)
    requireState(Number(db.prepare('SELECT count(*) n FROM grants').get()!.n) <= o.limits.grants &&
      Number(db.prepare('SELECT count(*) n FROM credentials').get()!.n) <= o.limits.credentials,'CONFIG')
    version = current
  }
  if (o.protectedFiles) {
    try {
      db.exec('BEGIN IMMEDIATE')
      checkFiles()
      revalidate()
      requireState(assertRoots(db,o) === epoch,'KEY')
      const mark = Number(db.prepare('SELECT watermark FROM installation').get()?.watermark)
      requireState(checkTime(Date.now(),mark).kind === 'success','CLOCK')
      // Allow recovery-only headroom. Ordinary decisions pay the full margin.
      if (schema === 4) checkCommitBudget(db,o,'admin')
      oldest = held()
      db.exec('COMMIT')
    } catch (error) {
      db.close()
      throw error
    }
  }
  const changes = db.prepare('SELECT total_changes() AS n')
  const admin = (c: Command) => ['revokeGrant','revokeCredential','retire','settle'].includes(c.op)
  function decide(c: Command, now: number, mark: number): WireReply {
    if (c.op === 'close') return success(null)
    if (c.op === 'switch' || c.op === 'retire') {
      requireState(epoch < Number.MAX_SAFE_INTEGER, 'CAPACITY')
      if (c.op === 'switch') {
        const r = c.root
        if (r.version <= o.active || db.prepare('SELECT 1 FROM roots WHERE fingerprint=?').get(r.fingerprint)) {
          return denied('CONFLICT')
        }
        db.exec("UPDATE roots SET status='verify' WHERE status='active'")
        db.prepare("INSERT INTO roots VALUES(?,?,?,'active')").run(r.version,r.check,r.fingerprint)
        db.prepare('UPDATE installation SET active=?,epoch=epoch+1').run(r.version)
      } else {
        if (c.version === o.active || db.prepare(
          'SELECT 1 FROM credentials WHERE version=? AND retired IS NULL').get(c.version)) {
          return denied('CONFLICT')
        }
        if (!db.prepare("UPDATE roots SET status='retired' WHERE version=? AND status='verify'")
          .run(c.version).changes) return denied('NOT_FOUND')
        db.exec('UPDATE installation SET epoch=epoch+1')
      }
      return success(null)
    }
    if (c.op === 'reconcile') {
      checkSlot(db,true)
      const value = { state: 'ABORTED' } as const
      recordDecision(db,c.correlation,now,value)
      return success({ op:'reconcile', correlation:c.correlation, value })
    }
    if (c.op === 'issue' && c.correlation) checkSlot(db,false)
    if (c.op === 'issue' || c.op === 'rotate') {
      const cid = c.op === 'issue' ? c.credentialId : c.replacement
      if (db.prepare('SELECT 1 FROM credentials WHERE cid=?').get(cid)) return success({ op:'collision' })
      if (Number(db.prepare('SELECT count(*) AS n FROM credentials').get()?.n) >= o.limits.credentials) {
        return failure('CAPACITY')
      }
    }
    if (c.op === 'issue') {
      if (!validSource(c.policy,c.sourceToken,o.limits.sourceBuckets)) return failure('CONFIG')
      if (db.prepare('SELECT 1 FROM grants WHERE gid=?').get(c.grantId)) return success({ op:'collision' })
      if (Number(db.prepare('SELECT count(*) AS n FROM grants').get()?.n) >= o.limits.grants) {
        return failure('CAPACITY')
      }
      const grant = initialGrant({ grantId: c.grantId, credentialId: c.credentialId },c.policy,now)
      if (grant.kind !== 'success') return grant
      if (c.sourceToken !== undefined) {
        const charge = chargeIssue(db,grant.value,c.sourceToken,o.limits.sourceBuckets!,mark,c.correlation)
        if (charge.kind !== 'success') return charge
        if (test?.fault === 'afterCharge') process.exit(43)
      }
      const issued = persist(db,grant.value,now,o.active)
      if (c.sourceToken !== undefined) {
        db.prepare('INSERT INTO grant_source VALUES(?,?)').run(c.grantId,c.sourceToken)
      }
      if (test?.fault === 'afterGrant') process.exit(44)
      if (c.correlation) recordDecision(db,c.correlation,now,{
        state:'COMMITTED',grantId:c.grantId,initialCredentialId:c.credentialId
      })
      if (test?.fault === 'afterDecision') process.exit(45)
      return issued
    }
    if (c.op === 'find') return success({ op: 'find', value: lookup(db,c.operationId) })
    if (c.op === 'pending') return success({ op: 'pending', value: pending(db,c.cursor,c.size) })
    if (c.op === 'settle') return settle(db,c)
    if (c.op === 'admit' || c.op === 'reserve') {
      const checked = admit(read(db,c.facts.pin.grantId,now),c.facts,c.constraints)
      if (checked.kind !== 'success' || c.op === 'admit') return checked
      return reserve(db,checked.value.grant,now,c,o.limits)
    }
    const gid = 'credentialId' in c
      ? db.prepare('SELECT gid FROM credentials WHERE cid=?').get(c.credentialId)?.gid
      : c.op === 'rotate' ? c.expected.grantId : c.op === 'confirm' ? c.pin.grantId : c.grantId
    const data = typeof gid === 'string' ? read(db,gid,now) : null
    if (!data) return denied(c.op === 'lookup' || c.op === 'confirm' ? 'INVALID' : 'NOT_FOUND')
    const g = data.grant
    if (c.op === 'inspect') return success({ ...data, balance: balance(db,g) })
    if (c.op === 'lookup' || c.op === 'confirm') {
      const cid = c.op === 'lookup' ? c.credentialId : c.pin.credentialId
      if (g.credentialId !== cid || g.revoked || !data.version) return denied('INVALID')
      if (c.op === 'confirm') {
        if (data.version !== c.pin.version || g.generation !== c.pin.generation) return denied('INVALID')
        const active = checkGrant(g,now)
        if (active.kind !== 'success') return active
        const rate = charge(db,g,now,mark)
        if (rate.kind !== 'success') return rate
      }
      return success(data)
    }
    const next = c.op === 'rotate' ? rotate(g,c.expected,c.replacement,now)
      : c.op === 'revokeGrant' ? revokeGrant(g) : revokeCredential(g,c.credentialId)
    if (next.kind !== 'success') return next
    if (next.value.generation === g.generation) return success({ ...data, changed: false })
    const stored = persist(db,next.value,now,o.active,g)
    return success({ ...stored.value, changed: true })
  }

  function execute({ command: c, deadline }: Request): WireReply {
    if (c.op === 'close') return success(null)
    const write = !['inspect','lookup','find','pending'].includes(c.op)
    const inject = test?.target && test.target !== c.op ? undefined : test
    let begun = false
    try {
      checkFiles()
      const budget = Math.min(100, Math.floor(deadline - performance.now()))
      if (budget <= 0) return failure('BUSY')
      db.exec('PRAGMA busy_timeout=' + budget)
      if (inject?.beforeLock && write) Atomics.store(inject.beforeLock,0,1)
      const start = performance.now()
      try { db.exec(write ? 'BEGIN IMMEDIATE' : 'BEGIN') }
      finally { waitMs = performance.now() - start }
      begun = true
      requireState(performance.now() < deadline, 'BUSY')
      if (o.protectedFiles) {
        try {
          revalidate()
          requireState(assertRoots(db,o) === epoch,'KEY')
        } catch (error) {
          if (classify(error) === 'CONFIG') throw new StoreFault('CORRUPT')
          throw error
        }
      }
      const now = test?.clock ? Number(Atomics.load(test.clock,0)) : Date.now()
      if (!o.protectedFiles) requireState(assertRoots(db,o) === epoch,'KEY')
      const mark = Number(db.prepare('SELECT watermark FROM installation').get()?.watermark)
      if (write || o.protectedFiles) {
        requireState(checkTime(now,mark).kind === 'success','CLOCK')
        // Arbitration precedes watermark movement and budget checks. Even a full
        // receipt table can confirm an existing decision without allocating.
        if (c.op === 'issue' || c.op === 'reconcile') {
          requireState((schema === 5) === !!c.correlation,'CONFIG')
          if (c.correlation) {
            const previous = priorDecision(db,c.correlation)
            if (previous) {
              checkFiles()
              db.exec('COMMIT')
              return c.op === 'reconcile' && previous !== 'conflict'
                ? success({ op:'reconcile', correlation:c.correlation, value:previous })
                : denied('CONFLICT')
            }
          }
        }
        if (write && now > mark) db.prepare('UPDATE installation SET watermark=?').run(now)
      }
      // Only mutations made by the decision itself can qualify for headroom.
      // Sample after advancing time so a replay cannot promote a watermark write.
      const before = write ? changes.get()!.n : null
      const result = decide(c,now,mark)
      if (write && inject?.barrier) {
        const gate = inject.barrier
        Atomics.store(gate,0,1)
        Atomics.notify(gate,0)
        requireState(Atomics.wait(gate,0,1,5000) !== 'timed-out','BUSY')
      }
      if (write && inject?.fault === 'beforeCommit') process.exit(41)
      if (write && inject?.fault === 'disk') throw new StoreFault('CAPACITY')
      if (write && inject?.fault === 'rollback') throw new StoreFault('STORE')
      if (result.kind === 'failure') {
        db.exec('ROLLBACK')
        return { ...result, writeOutcome: 'rolledBack' }
      }
      checkFiles()
      if (write) {
        const changed = changes.get()!.n !== before
        if (o.protectedFiles || changed || now > mark) {
          const lane = changed && admin(c) && result.kind === 'success' ? 'admin'
            : c.op === 'reconcile' ? 'fence' : 'ordinary'
          checkCommitBudget(db,o,lane)
        }
      }
      const ageSample = o.protectedFiles ? held() : null
      db.exec('COMMIT')
      oldest = ageSample
      if (write && inject?.fault === 'afterCommit') process.exit(42)
      return result
    } catch (error) {
      const code = classify(error)
      if (!begun) return failure(code)
      try {
        if (inject?.fault === 'rollback') throw new StoreFault('STORE')
        db.exec('ROLLBACK')
        return { kind: 'failure', code, writeOutcome: 'rolledBack' }
      } catch {
        return { kind: 'failure', code, writeOutcome: 'unknown' }
      }
    }
  }
  let waitMs = 0
  return {
    oldest,
    run(request: Request) {
      waitMs = 0
      const result = execute(request)
      return { op: request.command.op, id: request.id, result, waitMs, oldest }
    },
    close() { db.close() }
  }
}
