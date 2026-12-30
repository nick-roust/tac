import type { Tac } from '../types.ts'
import type { IssueResult, Result } from '../errors.ts'

const readers = new WeakMap<Tac, () => Snapshot>()
type Gauges = Readonly<{
  maxPending: number, maxLockWaitMs: number, oldestHeldMs: number, exited: boolean
}>
type Snapshot = Gauges & Readonly<{
  success: number, denied: number, failure: number, conflicts: number,
  recoveryFailures: number, capacityFailures: number
}>

// Only internal instrumentation holding the complete root can sample this.
export function snapshot(root: Tac) { return readers.get(root)?.() }

export function instrument(root: Tac, gauges: () => Gauges) {
  const counts = { success: 0, denied: 0, failure: 0, conflicts: 0, recoveryFailures: 0, capacityFailures: 0 }
  function bump(key: keyof typeof counts) {
    if (counts[key] < Number.MAX_SAFE_INTEGER) counts[key]++
  }
  readers.set(root,() => Object.freeze({ ...gauges(), ...counts }))
  return (result: Result<unknown> | IssueResult, recovery: boolean) => {
    bump(result.kind)
    if (result.kind === 'denied' && result.reason === 'CONFLICT') bump('conflicts')
    if (result.kind === 'failure' && result.code === 'CAPACITY') bump('capacityFailures')
    if (recovery && result.kind !== 'success') bump('recoveryFailures')
  }
}
