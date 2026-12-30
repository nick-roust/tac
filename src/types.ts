import type { IssueResult, Result } from './errors.ts'

declare const identity: unique symbol
type Id<K extends string> = string & { readonly [identity]: K }
export type GrantId = Id<'grant'>
export type CredentialId = Id<'credential'>
export type OperationId = Id<'operation'>

export type RequestLimit = Readonly<{ limit: number, windowMs: number }>
export type IssuanceLimit = RequestLimit & Readonly<{ activeLimit: number }>
export type Policy = Readonly<{
  ttlMs: number | null
  quotaUnits: number | null
  requests: RequestLimit | null
  issuance: IssuanceLimit | null
}>

export type Grant = Readonly<{
  grantId: GrantId
  credentialId: CredentialId | null
  generation: number
  createdAt: number
  expiresAt: number | null
  revoked: boolean
  policy: Policy
}>

export type Binding = Readonly<{
  grantId: GrantId
  credentialId: CredentialId
  generation: number
}>
export type Issued = Binding & Readonly<{ expiresAt: number | null, secret: string }>
export type Method = 'direct' | 'hmacSha256'
export type Constraints<M extends Method = Method> = Readonly<{
  requiredMethod: M
  notAfter: number | null
}>

declare const verifiedMethod: unique symbol
export type Proof<M extends Method = Method> = Binding & Readonly<{
  verifiedAt: number
  [verifiedMethod]: M
}>
export type Admission = Binding & Readonly<{ admittedAt: number }>
export type OperationBinding = Binding & Readonly<{ opaqueScope: string, units: number }>
export type Outcome = 'committed' | 'aborted'
export type Reservation = OperationBinding & Readonly<{
  operationId: OperationId
  admittedAt: number
  state: 'held' | Outcome
}>
export type Inspection = Pick<Grant, 'credentialId' | 'generation' | 'expiresAt'> & Readonly<{
  state: 'active' | 'expired' | 'retired' | 'revoked'
  consumed: number
  held: number
}>

type Reply<T> = Promise<Result<T>>

// Only the trusted composition root receives the complete set.
export type IssuanceId = Id<'issuance'>
export type IssuanceBindingId = Id<'issuance-binding'>
export type IssuanceIntent = Readonly<{
  issuanceId: IssuanceId
  bindingId: IssuanceBindingId
  installation: string
  namespace: string
  policy: Policy
  sourceToken?: string
}>
export type IssuanceDecision =
  | Readonly<{ state: 'COMMITTED', grantId: GrantId, initialCredentialId: CredentialId }>
  | Readonly<{ state: 'ABORTED' }>

export interface Admin {
  issueCorrelated(intent: IssuanceIntent): Promise<IssueResult>
  reconcileIssue(intent: IssuanceIntent): Promise<Result<IssuanceDecision>>
  issue(policy: Policy, sourceToken?: string): Promise<IssueResult>
  rotate(id: GrantId, expected: CredentialId, generation: number): Reply<Issued>
  revokeCredential(id: CredentialId): Reply<'retired' | 'alreadyRetired'>
  revokeGrant(id: GrantId): Reply<'revoked' | 'alreadyRevoked'>
  inspect(id: GrantId): Reply<Inspection>
}

export interface Verifier {
  validateCredential(id: CredentialId, secret: string): Reply<Proof<'direct'>>
  verifyHmacSha256(id: CredentialId, message: Uint8Array, tag: Uint8Array): Reply<Proof<'hmacSha256'>>
}

export interface Access {
  admit<M extends Method>(proof: Proof<M>, constraints: Constraints<NoInfer<M>>): Reply<Admission>
  reserve<M extends Method>(
    proof: Proof<M>, constraints: Constraints<NoInfer<M>>,
    operationId: OperationId, opaqueScope: string, units: number
  ): Reply<Reservation & Readonly<{ firstAdmission: boolean }>>
}

export interface Recovery {
  lookup(id: OperationId): Reply<Reservation | null>
  pending(cursor: OperationId | null, size: number): Reply<Readonly<{
    items: readonly Reservation[], nextCursor: OperationId | null
  }>>
  settle(id: OperationId, binding: OperationBinding, outcome: Outcome): Reply<Reservation>
}

export type Tac = Readonly<{
  admin: Admin
  verifier: Verifier
  access: Access
  recovery: Recovery
  lifecycle: { close(): Reply<void> }
}>

export type OpenTacOptions = Readonly<{
  store: Readonly<{ path: string, installation: string, mode: 'provision' | 'existing' }>
  keys: Readonly<{ active: number, sources: readonly Readonly<{ version: number, path: string }>[] }>
  clock: 'system'
  namespace: string
  bounds: Readonly<{
    issuanceDecisions?: number
    queue: number, verify: number, grants: number, credentials: number,
    diskBytes: number, timeoutMs: number, pending: number, terminal: number, sourceBuckets: number
  }>
}>
