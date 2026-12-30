import { denied, success, type Result } from '../errors.ts'
import { checkGrant, checkProofConstraints } from '../lifecycle.ts'
import type { Constraints } from '../types.ts'
import type { Facts } from './proof.ts'
import type { Data } from './store.ts'

export function admit(data: Data | null, facts: Facts, constraints: Constraints): Result<Data> {
  if (!data) return denied('INVALID')
  const { grant, now, version } = data
  const { pin, method, verifiedAt } = facts
  const valid = checkProofConstraints(method,verifiedAt,constraints,now)
  if (valid.kind !== 'success') return valid
  const active = checkGrant(grant,now)
  if (active.kind !== 'success') return active
  if (grant.grantId !== pin.grantId || grant.credentialId !== pin.credentialId ||
      grant.generation !== pin.generation || version !== pin.version) return denied('STALE')
  return success(data)
}
