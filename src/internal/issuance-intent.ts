import { createHash } from 'node:crypto'
import type { IssuanceDecision, IssuanceId, IssuanceIntent } from '../types.ts'
import { exactRecord, validatePolicy } from '../policy.ts'
import { id, requireState, validSource } from './store.ts'

export type Correlation = Readonly<{ issuanceId: IssuanceId, digest: string }>

export function intentDigest(i: IssuanceIntent) {
  const { ttlMs, quotaUnits, requests: r, issuance: a } = i.policy
  const tuple = ['TAC/issuance',1,i.installation,i.namespace,i.issuanceId,i.bindingId,ttlMs,quotaUnits,
    r && [r.limit,r.windowMs],a && [a.limit,a.windowMs,a.activeLimit],i.sourceToken ?? null]
  return createHash('sha256').update(JSON.stringify(tuple),'utf8').digest('hex')
}

// Read descriptors before any payload. Only canonical scalar fields and a new
// policy snapshot survive across the first async boundary.
export function snapshotIntent(input: IssuanceIntent, installation: string, namespace: string,
  sourceBuckets: number | undefined) {
  const fields = ['issuanceId','bindingId','installation','namespace','policy'] as const
  const sourced = exactRecord(input,[...fields,'sourceToken'])
  if (!sourced && !exactRecord(input,fields)) return
  const { issuanceId, bindingId } = input
  if (!id(issuanceId) || !id(bindingId) || String(issuanceId) === bindingId ||
      input.installation !== installation || input.namespace !== namespace) return
  const policy = validatePolicy(input.policy)
  if (policy.kind !== 'success' || sourced !== (policy.value.issuance !== null)) return
  const sourceToken = sourced ? input.sourceToken : undefined
  if (!validSource(policy.value,sourceToken,sourceBuckets)) return
  const snapshot: IssuanceIntent = { issuanceId,bindingId,installation,namespace,policy: policy.value,
    ...(sourceToken === undefined ? {} : { sourceToken }) }
  return { policy: policy.value, sourceToken, correlation: { issuanceId,digest: intentDigest(snapshot) } }
}

export function freezeDecision(value: IssuanceDecision) {
  if (value.state === 'COMMITTED') {
    requireState(exactRecord(value,['state','grantId','initialCredentialId']) &&
      id(value.grantId) && id(value.initialCredentialId))
  } else requireState(exactRecord(value,['state']) && value.state === 'ABORTED')
  return Object.freeze(value)
}
