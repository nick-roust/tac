import type { Method, Proof } from '../types.ts'
import type { Pin } from './store.ts'

export type Facts = Readonly<{ pin: Pin, method: Method, verifiedAt: number }>

// One registry per open handle. Only identity membership conveys provenance.
export class Proofs {
  #entries = new WeakMap<object, Facts>()

  mint<M extends Method>(pin: Pin, method: M, verifiedAt: number): Proof<M> {
    const { grantId, credentialId, generation } = pin
    const proof = Object.freeze({ grantId, credentialId, generation, verifiedAt }) as Proof<M>
    this.#entries.set(proof,Object.freeze({ pin: Object.freeze({ ...pin }), method, verifiedAt }))
    return proof
  }

  take(proof: unknown) {
    if (typeof proof !== 'object' || proof === null) return
    const facts = this.#entries.get(proof)
    this.#entries.delete(proof)
    return facts
  }

  clear() { this.#entries = new WeakMap() }
}
