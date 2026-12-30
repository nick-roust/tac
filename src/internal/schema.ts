import { installDecisions, decisionSchema, auditDecisions, fenceSlots } from './issuance-decisions.ts'
import { issuanceDDL, auditIssuance } from './issuance.ts'
import { ledgerDDL, auditLedger, counts } from './ledger.ts'
import { windowDDL, windowState } from './rate.ts'
import { DatabaseSync } from 'node:sqlite'
import { closeSync, lstatSync, openSync, realpathSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { timingSafeEqual } from 'node:crypto'
import { positive } from '../policy.ts'
import { checkTime } from '../lifecycle.ts'
import { decode, requireState, StoreFault } from './store.ts'
import type { StoreOptions, TestControls } from './store.ts'

const definitions = [
  `CREATE TABLE roots(version INTEGER PRIMARY KEY CHECK(version>0),
    checkValue TEXT NOT NULL, fingerprint TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL CHECK(status IN ('active','verify','retired'))) STRICT`,
  `CREATE UNIQUE INDEX one_active ON roots(status) WHERE status='active'`,
  `CREATE TABLE installation(singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    namespace TEXT NOT NULL, identity TEXT NOT NULL, active INTEGER NOT NULL REFERENCES roots(version),
    epoch INTEGER NOT NULL CHECK(epoch>0), watermark INTEGER NOT NULL CHECK(watermark>=0)) STRICT`,
  `CREATE TABLE grants(gid TEXT PRIMARY KEY, cid TEXT, generation INTEGER NOT NULL CHECK(generation>0),
    created INTEGER NOT NULL CHECK(created>=0), expires INTEGER, policy TEXT NOT NULL,
    revoked INTEGER NOT NULL CHECK(revoked IN (0,1)), CHECK(revoked=0 OR cid IS NULL),
    FOREIGN KEY(gid,cid) REFERENCES credentials(gid,cid) DEFERRABLE INITIALLY DEFERRED) STRICT`,
  `CREATE TABLE credentials(cid TEXT PRIMARY KEY, gid TEXT NOT NULL REFERENCES grants(gid),
    generation INTEGER NOT NULL CHECK(generation>0), issued INTEGER NOT NULL,
    version INTEGER NOT NULL REFERENCES roots(version), retired INTEGER,
    reason TEXT CHECK(reason IN ('rotation','credential','grant')),
    CHECK((retired IS NULL)=(reason IS NULL)), CHECK(retired IS NULL OR retired>=issued),
    UNIQUE(gid,cid), UNIQUE(gid,generation)) STRICT`,
  `CREATE UNIQUE INDEX one_live ON credentials(gid) WHERE retired IS NULL`
]

export function disk(path: string): number {
  let total = 0
  for (const suffix of ['', '-wal', '-shm', '-journal']) {
    const stat = lstatSync(path + suffix, { throwIfNoEntry: false })
    if (!stat && suffix) continue
    requireState(stat && stat.isFile() && stat.nlink === 1 && stat.uid === process.getuid?.()
      && (stat.mode & 0o077) === 0, 'STORE')
    total += stat.size
  }
  return total
}

// With spill disabled, the dirty pages stay in memory until COMMIT. Budget even
// a full rewrite, with no credit for WAL reuse or truncation. Allow a checkpoint
// to extend the main file and reserve additional WAL index regions.
export function checkCommitBudget(db: DatabaseSync, o: StoreOptions, lane: 'ordinary' | 'admin' | 'fence') {
  const admin = lane === 'admin'
  const pages = Number(db.prepare('PRAGMA page_count').get()?.page_count)
  const pageSize = Number(db.prepare('PRAGMA page_size').get()?.page_size)
  requireState(positive(pages) && positive(pageSize))
  const mainGrowth = Math.max(0, pages * pageSize - lstatSync(o.path).size)
  const walGrowth = 32 + pages * (pageSize + 24)
  const indexGrowth = 32768 * (1 + Math.ceil(pages / 4000))
  // Leave room beyond the administrative margin for state/index and balance
  // growth. Count the new hold in the transaction that creates it.
  const pending = !admin && Number(db.prepare('PRAGMA user_version').get()?.user_version) >= 3
    ? counts(db).open : 0
  const reserve = admin ? 0 : 262144 + pending * 16 * (pageSize + 24)
  const fences = o.limits.issuanceDecisions !== undefined && lane !== 'fence'
    ? fenceSlots * 32 * (pageSize + 24) : 0
  const ceiling = disk(o.path) + mainGrowth + walGrowth + indexGrowth + reserve + fences
  requireState(Number.isSafeInteger(ceiling) && ceiling <= o.limits.diskBytes, 'CAPACITY')
}

export function prepareFile({ path, provision }: StoreOptions) {
  const dir = dirname(path)
  const parent = lstatSync(dir)
  requireState(resolve(path) === path && realpathSync(dir) === dir && parent.isDirectory()
    && parent.uid === process.getuid?.() && !(parent.mode & 0o077), 'CONFIG')
  if (provision) {
    for (const suffix of ['-wal','-shm','-journal']) {
      requireState(!lstatSync(path + suffix, { throwIfNoEntry: false }), 'STORE')
    }
    closeSync(openSync(path, 'wx', 0o600))
  }
  disk(path)
  requireState(provision || lstatSync(path).size > 0, 'STORE')
  const original = lstatSync(path,{ bigint: true })
  return () => {
    const current = lstatSync(path,{ bigint: true })
    requireState(current.dev === original.dev && current.ino === original.ino &&
      realpathSync(dir) === dir, 'STORE')
  }
}

export function assertRoots(db: DatabaseSync, o: StoreOptions) {
  const meta = db.prepare('SELECT * FROM installation WHERE singleton=1').get()
  requireState(meta && meta.namespace === o.namespace && meta.identity === o.installation, 'CONFIG')
  requireState(positive(meta.epoch))
  requireState(meta.active === o.active, 'KEY')
  const live = db.prepare("SELECT * FROM roots WHERE status!='retired'").all()
  requireState(live.length === o.roots.length, 'KEY')
  for (const root of o.roots) {
    const row = live.find(r => r.version === root.version)
    requireState(row && row.status === (root.version === o.active ? 'active' : 'verify'), 'KEY')
    for (const [actual, expected] of [[row.checkValue, root.check], [row.fingerprint, root.fingerprint]]) {
      const a = Buffer.from(String(actual)), b = Buffer.from(String(expected))
      requireState(a.length === b.length && timingSafeEqual(a,b), 'KEY')
    }
  }
  return meta.epoch
}

export function audit(db: DatabaseSync, version: 1 | 2 | 3 | 4 | 5 = 4) {
  const base = version === 1 ? definitions : [...definitions, windowDDL, ...(version >= 3 ? ledgerDDL : []),
    ...(version >= 4 ? issuanceDDL : [])]
  const expected = version === 5 ? decisionSchema(base) : base
  requireState(db.prepare('PRAGMA application_id').get()?.application_id === 0x54414331)
  requireState(db.prepare('PRAGMA user_version').get()?.user_version === version)
  const sql = db.prepare('SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL').all()
  requireState(sql.length === expected.length && expected.every(s => sql.some(r => r.sql === s)))
  requireState(db.prepare('PRAGMA integrity_check').get()?.integrity_check === 'ok')
  requireState(!db.prepare('PRAGMA foreign_key_check').get())
  const watermark = Number(db.prepare('SELECT watermark FROM installation').get()?.watermark)
  for (const row of db.prepare('SELECT * FROM grants').iterate()) {
    const grant = decode(row)
    if (version < 4) requireState(grant.policy.issuance === null)
    if (version >= 3) auditLedger(db,grant,watermark)
    else requireState(grant.policy.quotaUnits === null)
    if (version === 1) requireState(grant.policy.requests === null)
    else windowState(db,grant,watermark)
  }
  if (version >= 4) auditIssuance(db,watermark)
  if (version === 5) auditDecisions(db,watermark)
  requireState(!db.prepare(`SELECT 1 FROM credentials c JOIN grants g USING(gid)
    JOIN roots r ON c.version=r.version CROSS JOIN installation i
    WHERE length(c.cid)!=32 OR c.cid GLOB '*[^a-f0-9]*'
    OR c.issued<g.created OR c.issued>i.watermark OR c.retired>i.watermark
    OR c.generation>g.generation
    OR (c.retired IS NULL AND (c.cid IS NOT g.cid OR c.generation!=g.generation OR r.status='retired'))
    OR (c.retired IS NOT NULL AND c.cid IS g.cid) LIMIT 1`).get())
  requireState(!db.prepare(`SELECT 1 FROM grants g WHERE NOT EXISTS
    (SELECT 1 FROM credentials c WHERE c.gid=g.gid AND c.generation=1 AND c.issued=g.created)`).get())
  // Each rotation retires exactly its predecessor at the successor's issue
  // time. A terminal credential revoke may be followed by a grant revoke.
  requireState(!db.prepare(`SELECT 1 FROM credentials c JOIN grants g USING(gid)
    LEFT JOIN credentials n ON n.gid=c.gid AND n.generation=c.generation+1
    WHERE CASE
      WHEN n.cid IS NOT NULL THEN c.reason IS NOT 'rotation' OR c.retired IS NOT n.issued
      WHEN c.reason IS NULL THEN c.cid IS NOT g.cid OR c.generation!=g.generation
      WHEN c.reason='credential' THEN g.cid IS NOT NULL OR g.generation!=c.generation+1+g.revoked
      WHEN c.reason='grant' THEN g.cid IS NOT NULL OR g.revoked!=1 OR g.generation!=c.generation+1
      ELSE 1 END LIMIT 1`).get())
}

export function auditBounds(db: DatabaseSync, o: StoreOptions, version: number) {
  if (version === 5) {
    requireState(db.prepare('SELECT decisionLimit FROM installation').get()?.decisionLimit ===
      o.limits.issuanceDecisions,'CONFIG')
  }
  if (version >= 4) {
    const sources = Number(db.prepare('SELECT count(*) AS n FROM source_window').get()!.n)
    requireState(sources <= (o.limits.sourceBuckets ?? 0),'CONFIG')
  }
  if (version >= 3) {
    const { open, total } = counts(db)
    requireState(open <= (o.limits.pending ?? 0) && total <= (o.limits.terminal ?? 0),'CONFIG')
    if (!o.limits.pending) requireState(!db.prepare(
      "SELECT 1 FROM grants WHERE json_extract(policy,'$.quotaUnits') IS NOT NULL LIMIT 1").get(),'CONFIG')
  }
}

export function openDatabase(o: StoreOptions, test?: TestControls, version: 2 | 3 | 4 | 5 = o.limits.issuanceDecisions === undefined ? 4 : 5) {
  const verifyPath = prepareFile(o)
  const db = new DatabaseSync(o.path, { allowExtension: false, enableForeignKeyConstraints: true })
  try {
    verifyPath()
    db.exec('PRAGMA trusted_schema=OFF; PRAGMA busy_timeout=100')
    if (!o.provision) requireState(db.prepare('PRAGMA user_version').get()?.user_version === version &&
      db.prepare('PRAGMA application_id').get()?.application_id === 0x54414331)
    requireState(db.prepare('PRAGMA journal_mode=WAL').get()?.journal_mode === 'wal', 'CONFIG')
    db.exec('PRAGMA synchronous=FULL; PRAGMA wal_autocheckpoint=32; PRAGMA cache_spill=OFF')
    requireState(db.prepare('PRAGMA cache_spill').get()?.cache_spill === 0,'CONFIG')
    requireState(db.prepare('PRAGMA synchronous').get()?.synchronous === 2 &&
      db.prepare('PRAGMA foreign_keys').get()?.foreign_keys === 1, 'CONFIG')
    db.exec('BEGIN IMMEDIATE')
    if (o.provision) {
      requireState(o.roots.length === 1, 'KEY')
      for (const ddl of [...definitions, windowDDL, ...ledgerDDL, ...issuanceDDL]) db.exec(ddl)
      db.exec('PRAGMA application_id=0x54414331; PRAGMA user_version=' + version)
      const root = o.roots[0]!
      db.prepare("INSERT INTO roots VALUES(?,?,?,'active')").run(root.version,root.check,root.fingerprint)
      db.prepare('INSERT INTO installation VALUES(1,?,?,?,1,0)').run(o.namespace,o.installation,o.active)
      if (version === 5) installDecisions(db,o.limits.issuanceDecisions)
      if (test?.fault === 'provision') throw new StoreFault('STORE')
    }
    audit(db,version)
    auditBounds(db,o,version)
    const epoch = assertRoots(db,o)
    const watermark = Number(db.prepare('SELECT watermark FROM installation').get()?.watermark)
    const now = test?.clock ? Number(Atomics.load(test.clock,0)) : Date.now()
    requireState(checkTime(now,watermark).kind === 'success','CLOCK')
    requireState(disk(o.path) < o.limits.diskBytes, 'CAPACITY')
    if (o.provision) checkCommitBudget(db,o,'ordinary')
    verifyPath()
    db.exec('COMMIT')
    return { db, epoch, verifyPath }
  } catch (error) {
    db.close()
    throw error
  }
}
