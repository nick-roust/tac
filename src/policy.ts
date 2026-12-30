import { types } from 'node:util'
import { failure, success } from './errors.ts'
import type { Result } from './errors.ts'
import type { Policy } from './types.ts'

export function positive(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0
}

// Inspect descriptors before reading any value. Never coerce input or invoke getters.
export function exactRecord<K extends string>(
  input: unknown, fields: readonly K[]
): input is Record<K, unknown> {
  if (input === null || typeof input !== 'object' || types.isProxy(input)) return false
  const prototype = Object.getPrototypeOf(input)
  if (prototype !== Object.prototype && prototype !== null) return false
  return Reflect.ownKeys(input).length === fields.length && fields.every(key => {
    const descriptor = Object.getOwnPropertyDescriptor(input, key)
    return descriptor?.enumerable === true && Object.hasOwn(descriptor, 'value')
  })
}

export function validatePolicy(input: unknown): Result<Policy> {
  if (!exactRecord(input, ['ttlMs', 'quotaUnits', 'requests', 'issuance'])) return failure('CONFIG')
  const { ttlMs, quotaUnits, requests, issuance } = input
  if (ttlMs !== null && !positive(ttlMs)) return failure('CONFIG')
  if (quotaUnits !== null && !positive(quotaUnits)) return failure('CONFIG')

  let requestLimit = null
  if (requests !== null) {
    if (!exactRecord(requests, ['limit', 'windowMs']) ||
        !positive(requests.limit) || !positive(requests.windowMs)) return failure('CONFIG')
    requestLimit = Object.freeze({ limit: requests.limit, windowMs: requests.windowMs })
  }
  let issuanceLimit = null
  if (issuance !== null) {
    if (!exactRecord(issuance, ['limit', 'windowMs', 'activeLimit']) ||
        !positive(issuance.limit) || !positive(issuance.windowMs) ||
        !positive(issuance.activeLimit)) return failure('CONFIG')
    issuanceLimit = Object.freeze({
      activeLimit: issuance.activeLimit, limit: issuance.limit, windowMs: issuance.windowMs
    })
  }
  return success(Object.freeze({ ttlMs, quotaUnits, requests: requestLimit, issuance: issuanceLimit }))
}
