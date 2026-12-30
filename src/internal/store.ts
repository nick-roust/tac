import type { Correlation } from './issuance-intent.ts'
import type { IssuanceDecision } from '../types.ts'
import { lstatSync, realpathSync } from 'node:fs'
import { dirname } from 'node:path'
import type { OperationId, OperationBinding, Outcome, Reservation } from '../types.ts'
import type { Facts } from './proof.ts'
import type { Constraints } from '../types.ts'
import type { Binding, CredentialId, Grant, GrantId, Policy } from '../types.ts'
import { checkGrant } from '../lifecycle.ts'
import { validatePolicy } from '../policy.ts'
import type { FailureCode, Result } from '../errors.ts'

export type Limits = Readonly<{
  queue: number, verify: number, grants: number, credentials: number,
  diskBytes: number, timeoutMs: number, pending?: number, terminal?: number, sourceBuckets?: number, issuanceDecisions?: number
}>
export type RootCheck = { version: number, check: string, fingerprint: string }
export type StoreOptions = {
  path: string, namespace: string, installation: string, active: number,
  protectedFiles?: ProtectedFile[]
  roots: RootCheck[], limits: Limits, provision: boolean
}
export type Pin = Binding & { version: number }
export type Reserve = { op: 'reserve', facts: Facts, constraints: Constraints,
  operationId: OperationId, opaqueScope: string, units: number }
export type Settlement = { op: 'settle', operationId: OperationId, binding: OperationBinding, outcome: Outcome }
export type LedgerCommand = Reserve | Settlement
  | { op: 'find', operationId: OperationId }
  | { op: 'pending', cursor: OperationId | null, size: number }
export type Reserved = Reservation & { readonly firstAdmission: boolean }
export type Page = Readonly<{ items: readonly Reservation[], nextCursor: OperationId | null }>
export type LedgerValues = { reserve: Reserved, settle: Reservation, find: Reservation | null, pending: Page }
export type LedgerData = {
  [K in keyof LedgerValues]: { op: K, value: LedgerValues[K] }
}[keyof LedgerValues]
export type Command =
  | LedgerCommand
  | { op: 'inspect', grantId: GrantId }
  | { op: 'revokeGrant', grantId: GrantId }
  | { op: 'lookup', credentialId: CredentialId }
  | { op: 'revokeCredential', credentialId: CredentialId }
  | { op: 'reconcile', correlation: Correlation }
  | { op: 'issue', correlation?: Correlation, grantId: GrantId, credentialId: CredentialId, policy: Policy, sourceToken: string | undefined }
  | { op: 'rotate', expected: Binding, replacement: CredentialId }
  | { op: 'admit', facts: Facts, constraints: Constraints }
  | { op: 'confirm', pin: Pin }
  | { op: 'switch', root: RootCheck }
  | { op: 'retire', version: number }
  | { op: 'close' }
export type Data = { grant: Grant, version: number | null, now: number, changed?: boolean, balance?: Balance }
export type Balance = Readonly<{ consumed: number, held: number }>
export type DecisionData = { op: 'reconcile', correlation: Correlation, value: IssuanceDecision }
export type WireReply = Result<Data | LedgerData | DecisionData | { op: 'collision' } | null>
export type Reply = Result<Data | null>
export type Request = { id: number, command: Command, deadline: number }
export type Response = { op: Command['op'] | 'ready', id: number, result: WireReply, waitMs: number, oldest?: number | null }

// Private test controls are not part of configuration or of any request.
export type TestControls = {
  clock?: BigInt64Array
  fault?: 'beforeCommit' | 'afterCommit' | 'afterCharge' | 'afterGrant' | 'afterDecision' | 'rollback' | 'disk' | 'provision'
  target?: 'issue' | 'reconcile' | 'confirm' | 'admit' | 'reserve' | 'settle'
  beforeLock?: Int32Array
  barrier?: Int32Array
}
export type Startup = { options: StoreOptions, test?: TestControls }

export class StoreFault extends Error {
  readonly code: FailureCode
  constructor(code: FailureCode) {
    super(code)
    this.code = code
  }
}
export function requireState(ok: unknown, code: FailureCode = 'CORRUPT'): asserts ok {
  if (!ok) throw new StoreFault(code)
}
export function id(value: unknown): value is string {
  return typeof value === 'string' && /^[a-f0-9]{32}$/.test(value)
}

export function validSource(policy: Policy, token: unknown, cap: number | undefined): boolean {
  if (policy.issuance === null) return token === undefined
  return cap !== undefined && typeof token === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(token)
}

// Structured clone loses property descriptors. Rebuild every level, even for no-ops.
export function freezeGrant(grant: Grant): Grant {
  const policy = validatePolicy(grant.policy)
  requireState(policy.kind === 'success')
  const snapshot = Object.freeze({ ...grant, policy: policy.value })
  requireState(checkGrant(snapshot, snapshot.createdAt).kind !== 'failure')
  return snapshot
}

export function decode(row: Record<string, unknown>): Grant {
  requireState(id(row.gid) && (row.cid === null || id(row.cid)))
  requireState(row.revoked === 0 || row.revoked === 1)
  const policy = validatePolicy(JSON.parse(String(row.policy)))
  requireState(policy.kind === 'success')
  return freezeGrant({
    grantId: row.gid as GrantId, credentialId: row.cid as CredentialId | null,
    generation: row.generation as number, revoked: row.revoked === 1,
    createdAt: row.created as number, expiresAt: row.expires as number | null,
    policy: policy.value
  })
}

// Never open a second descriptor for SQLite files. Closing it could release
// another connection's process-wide writer lock.
export type ProtectedFile = { path: string, stamp: string }
export function keyStamp(path: string) {
  try {
    const dir = dirname(path)
    const parent = lstatSync(dir)
    const file = lstatSync(path,{ bigint: true })
    requireState(realpathSync(dir) === dir && parent.isDirectory() && parent.uid === process.getuid?.()
      && !(parent.mode & 0o077) && (parent.mode & 0o100) && file.isFile() && file.size === 32n &&
      file.nlink === 1n && Number(file.uid) === process.getuid?.() && !(file.mode & 0o077n) &&
      (file.mode & 0o400n),'KEY')
    return [file.dev,file.ino,file.ctimeNs,file.mtimeNs].join('/')
  } catch { throw new StoreFault('KEY') }
}
