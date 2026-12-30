import { createHmac, randomBytes } from 'node:crypto'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { openTac, type OpenTacOptions, type Tac, type Policy, type Result, type IssueResult, type Issued } from '@roust/tac'

export const unlimited: Policy = { ttlMs: null, quotaUnits: null, requests: null, issuance: null }
export const finite: Policy = {
  ttlMs: 600_000, quotaUnits: 2, requests: { limit: 20, windowMs: 60_000 }, issuance: null
}

// Stop on unexpected results without logging credentials. See example 06 for recovery.
export function ok<T>(r: Result<T> | Exclude<IssueResult, { kind: "success" }>): T {
  if (r.kind === 'denied') throw new Error(r.reason)
  if (r.kind === 'failure') throw new Error(r.code + '/' + r.writeOutcome)
  return r.value
}

export function decode32(text: string): Buffer {
  if (!/^[A-Za-z0-9_-]{43}$/.test(text)) throw new Error('Invalid encoding')
  const bytes = Buffer.from(text, 'base64url')
  if (bytes.length !== 32 || bytes.toString('base64url') !== text) throw new Error('Noncanonical encoding')
  return bytes
}

// Client side only. The verifier receives a tag, never the client's secret.
export function sign(secret: string, message: Uint8Array) {
  const key = decode32(secret)
  try { return createHmac('sha256', key).update(message).digest() }
  finally { key.fill(0) }
}

export async function authenticate(t: Tac, c: Issued, message: Buffer) {
  const tag = sign(c.secret, message)
  return ok(await t.verifier.verifyHmacSha256(c.credentialId, message, tag))
}

// A disposable installation. Do not generate a new root or installation ID on restart.
export async function sandbox(run: (o: OpenTacOptions, dir: string) => Promise<void>) {
  const dir = mkdtempSync(join(realpathSync(tmpdir()), 'access-example-'))
  try {
    for (const folder of ['data', 'keys']) mkdirSync(join(dir, folder), { mode: 0o700 })
    const path = join(dir, 'keys', 'root')
    writeFileSync(path, randomBytes(32), { mode: 0o600, flag: 'wx' })
    await run({
      store: { path: join(dir, 'data', 'access.db'), installation: randomBytes(16).toString('hex'), mode: 'provision' },
      keys: { active: 1, sources: [{ version: 1, path }] },
      clock: 'system', namespace: 'example',
      bounds: { queue: 64, verify: 8, grants: 2000, credentials: 4000,
        diskBytes: 33_554_432, timeoutMs: 5000, pending: 100, terminal: 1000, sourceBuckets: 2000 }
    }, dir)
  } finally { rmSync(dir, { recursive: true, force: true }) }
}

export function existing(o: OpenTacOptions): OpenTacOptions {
  return { ...o, store: { ...o.store, mode: 'existing' } }
}

export async function usingTac(o: OpenTacOptions, run: (t: Tac) => Promise<void>) {
  const handle = ok(await openTac(o))
  try { await run(handle) } finally { ok(await handle.lifecycle.close()) }
}
