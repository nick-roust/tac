import { denied, failure, success } from './errors.ts'
import type { Result } from './errors.ts'
import { exactRecord, positive, validatePolicy } from './policy.ts'
import type { Binding, Constraints, CredentialId, Grant, Method, Policy } from './types.ts'

function timestamp(value: unknown): value is number {
  return value === 0 || positive(value)
}

function validId(value: unknown): boolean {
  return typeof value === 'string' && /^[0-9a-f]{32}$/.test(value)
}

/** The caller owns the shared high-water mark and persists it even on time denials. */
export function checkTime(now: number, watermark: number): Result<number> {
  if (!timestamp(now) || !timestamp(watermark) || now < watermark) return failure('CLOCK')
  return success(now)
}

/** A pure initial state from preallocated identifiers. No credential material is created. */
export function initialGrant(
  ids: Pick<Binding, 'grantId' | 'credentialId'>, input: Policy, createdAt: number
): Result<Grant> {
  if (!exactRecord(ids, ['grantId', 'credentialId']) ||
      !validId(ids.grantId) || !validId(ids.credentialId)) return denied('INVALID')
  if (!timestamp(createdAt)) return failure('CLOCK')
  const policy = validatePolicy(input)
  if (policy.kind !== 'success') return policy
  const ttl = policy.value.ttlMs
  const expiresAt = ttl === null ? null : createdAt + ttl
  if (expiresAt !== null && !timestamp(expiresAt)) return failure('CONFIG')
  return success(Object.freeze({
    grantId: ids.grantId, credentialId: ids.credentialId, generation: 1,
    createdAt, expiresAt, revoked: false, policy: policy.value
  }))
}

// A snapshot is never proof of authority. Reject inconsistent lifecycle data even
// when a caller supplies an object from outside this module.
function snapshot(grant: Grant): Grant | null {
  if (!exactRecord(grant, [
    'grantId', 'credentialId', 'generation', 'createdAt', 'expiresAt', 'revoked', 'policy'
  ])) return null
  if (!validId(grant.grantId) || !positive(grant.generation) ||
      !timestamp(grant.createdAt) || typeof grant.revoked !== 'boolean') return null
  if (grant.credentialId !== null && (grant.revoked || !validId(grant.credentialId))) return null
  const policy = validatePolicy(grant.policy)
  if (policy.kind !== 'success') return null
  const ttl = policy.value.ttlMs
  if (ttl !== null && !positive(grant.createdAt + ttl)) return null
  if (grant.expiresAt !== (ttl === null ? null : grant.createdAt + ttl)) return null
  // Always detach the validated policy, including on idempotent transitions.
  return Object.freeze({ ...grant, policy: policy.value })
}

export function checkGrant(input: Grant, now: number): Result<void> {
  const grant = snapshot(input)
  return grant ? checkActive(grant, now) : failure('CORRUPT')
}

function checkActive(grant: Grant, now: number): Result<void> {
  const time = checkTime(now, grant.createdAt)
  if (time.kind !== 'success') return time
  if (grant.revoked || grant.credentialId === null) return denied('REVOKED')
  if (grant.expiresAt !== null && now >= grant.expiresAt) return denied('EXPIRED')
  return success(undefined)
}

function advance(grant: Grant, credentialId: CredentialId | null, revoked: boolean): Result<Grant> {
  if (grant.generation === Number.MAX_SAFE_INTEGER) {
    return failure('CAPACITY')
  }
  return success(Object.freeze({ ...grant, credentialId, revoked, generation: grant.generation + 1 }))
}

/** Compare against the current snapshot. Global ID uniqueness and serialization belong to storage. */
export function rotate(
  input: Grant, expected: Binding, replacement: CredentialId, now: number
): Result<Grant> {
  const grant = snapshot(input)
  if (!grant) return failure('CORRUPT')
  const active = checkActive(grant, now)
  if (active.kind !== 'success') return active
  if (expected.grantId !== grant.grantId || expected.credentialId !== grant.credentialId ||
      expected.generation !== grant.generation) return denied('STALE')
  if (!validId(replacement)) return denied('INVALID')
  if (replacement === grant.credentialId) return denied('CONFLICT')
  return advance(grant, replacement, false)
}

export function revokeCredential(input: Grant, id: CredentialId): Result<Grant> {
  const grant = snapshot(input)
  if (!grant) return failure('CORRUPT')
  if (!validId(id)) return denied('INVALID')
  return grant.credentialId === id ? advance(grant, null, grant.revoked) : success(grant)
}

export function revokeGrant(input: Grant): Result<Grant> {
  const grant = snapshot(input)
  if (!grant) return failure('CORRUPT')
  return grant.revoked ? success(grant) : advance(grant, null, true)
}

/**
 * Pure predicate over trusted verification facts, never an admission or verifier.
 * Authenticity, single use, state recheck and commit require the future trusted runtime.
 */
export function checkProofConstraints(
  method: Method, verifiedAt: number, constraints: Constraints, now: number
): Result<void> {
  if (!exactRecord(constraints, ['requiredMethod', 'notAfter']) ||
      (method !== 'direct' && method !== 'hmacSha256') ||
      method !== constraints.requiredMethod) return denied('INVALID')
  const { notAfter } = constraints
  if (notAfter !== null && !timestamp(notAfter)) return failure('CONFIG')
  const time = checkTime(now, verifiedAt)
  if (time.kind !== 'success') return time
  const proofExpiry = verifiedAt + 30_000
  if (!timestamp(proofExpiry)) return failure('CLOCK')
  if (now >= proofExpiry || (notAfter !== null && now >= notAfter)) return denied('STALE')
  return success(undefined)
}
