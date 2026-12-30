import type { GrantId, CredentialId, Issued } from './types.ts'

export type DenialReason =
  | 'INVALID' | 'EXPIRED' | 'REVOKED' | 'STALE' | 'RATE_LIMIT'
  | 'ISSUANCE_LIMIT' | 'QUOTA' | 'CONFLICT' | 'NOT_FOUND'
export type FailureCode =
  | 'CONFIG' | 'CAPACITY' | 'CLOCK' | 'KEY' | 'STORE' | 'BUSY' | 'CORRUPT' | 'CLOSED'
export type WriteOutcome = 'none' | 'rolledBack' | 'unknown'

export type Success<T> = Readonly<{ kind: 'success', value: T }>
export type Denied = Readonly<{ kind: 'denied', reason: DenialReason, retryAt?: number }>
export type Failure<W extends WriteOutcome = WriteOutcome> = Readonly<{
  kind: 'failure', code: FailureCode, writeOutcome: W, recovery?: never
}>
export type Result<T> = Success<T> | Denied | Failure

export type IssueResult = Success<Issued> | Denied | Failure<'none' | 'rolledBack'> | Readonly<{
  kind: 'failure'
  code: FailureCode
  writeOutcome: 'unknown'
  recovery: Readonly<{ attemptedGrantId: GrantId, attemptedCredentialId: CredentialId }>
}>

export function success<T>(value: T): Success<T> {
  return { kind: 'success', value }
}

export function denied(reason: DenialReason): Denied {
  return { kind: 'denied', reason }
}

export function failure(code: FailureCode): Failure<'none'> {
  return { kind: 'failure', code, writeOutcome: 'none' }
}
