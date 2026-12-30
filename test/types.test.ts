import { test } from 'node:test'
import assert from 'node:assert/strict'
import * as tac from '@roust/tac'
import type { Access, GrantId, CredentialId, IssueResult, OperationId, Proof, Result } from '@roust/tac'

// Compile-only checks. Never construct a runtime proof or call a live handle.
function checkTypes(access: Access, direct: Proof<'direct'>, hmac: Proof<'hmacSha256'>,
  op: OperationId, grant: GrantId, credential: CredentialId) {
  const required = { requiredMethod: 'hmacSha256', notAfter: 100 } as const
  void access.admit(hmac, required)
  void access.reserve(hmac, required, op, 'fixture', 1)
  // @ts-expect-error direct verification does not satisfy an HMAC-only admit
  void access.admit(direct, required)
  // @ts-expect-error direct verification does not satisfy an HMAC-only reserve
  void access.reserve(direct, required, op, 'fixture', 1)
  // @ts-expect-error a grant cannot stand in for an operation ID
  void access.reserve(hmac, required, grant, 'fixture', 1)
  // @ts-expect-error a credential ID cannot stand in for a grant ID
  const wrong: GrantId = credential
  // @ts-expect-error a plain binding cannot stand in for a proof
  const forged: Proof = { grantId: grant, credentialId: credential, generation: 1, verifiedAt: 0 }
  const recovery = { attemptedGrantId: grant, attemptedCredentialId: credential }
  const unknown = { kind: 'failure', code: 'STORE', writeOutcome: 'unknown' } as const
  const issue: IssueResult = { ...unknown, recovery }
  // @ts-expect-error uncertain issue requires recovery metadata
  const incomplete: IssueResult = unknown
  // @ts-expect-error other operations cannot return recovery metadata
  const invalid: Result<void> = issue
  // @ts-expect-error confirmed rollback cannot carry recovery metadata
  const rolledBack: IssueResult = { ...unknown, writeOutcome: 'rolledBack', recovery }
  return [wrong, forged, invalid, incomplete, rolledBack]
}
void checkTypes

test('local ESM root exposes openTac and deterministic helpers', () => {
  assert.equal(process.versions.node.split('.')[0], '24')
  assert.deepEqual(Object.keys(tac).sort(), [
    'checkGrant', 'checkProofConstraints', 'checkTime', 'initialGrant', 'openTac',
    'revokeCredential', 'revokeGrant', 'rotate', 'validatePolicy'
  ])
})

function capabilities(options: tac.OpenTacOptions, root: tac.Tac, op: OperationId) {
  const result: Promise<Result<tac.Tac>> = tac.openTac(options)
  void root.admin.issue({ ttlMs: null, quotaUnits: null, requests: null, issuance: null })
  void root.recovery.lookup(op)
  // @ts-expect-error no error injection
  void tac.openTac({ ...options, test: {} })
  // @ts-expect-error no host callbacks
  void tac.openTac({ ...options, clock: Date.now })
  // @ts-expect-error verifier cannot issue
  void root.verifier.issue()
  // @ts-expect-error access cannot see recovery data
  void root.access.lookup(op)
  // @ts-expect-error no signing service
  void root.verifier.sign()
  // @ts-expect-error recovery has no authority to create grants
  void root.recovery.issue()
  // @ts-expect-error root cannot query raw storage
  void root.db
  return result
}
void capabilities

function correlation(admin: tac.Admin, intent: tac.IssuanceIntent, op: OperationId) {
  const issued: Promise<IssueResult> = admin.issueCorrelated(intent)
  const decision: Promise<Result<tac.IssuanceDecision>> = admin.reconcileIssue(intent)
  // @ts-expect-error independent issuance identity
  void admin.issueCorrelated({ ...intent, issuanceId: op })
  // @ts-expect-error binding and issuance identifiers are distinct
  void admin.reconcileIssue({ ...intent, bindingId: intent.issuanceId })
  // @ts-expect-error no secret on reconciliation
  void decision.then(r => r.kind === 'success' && r.value.secret)
  // @ts-expect-error no identifiers on an aborted decision
  void decision.then(r => r.kind === 'success' && r.value.state === 'ABORTED' && r.value.grantId)
  return issued
}
void correlation
