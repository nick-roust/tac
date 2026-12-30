# Architecture

TAC is an embedded library. You open a handle inside an application and delegate a small set of functions to each trusted component. TAC never starts an HTTP listener. A handle owns a worker, a queue and short-lived verification proofs. The on-disk database is shared state for processes on one machine.

## What survives a restart?

| Object | Purpose | Lifetime |
|---|---|---|
| Grant | Stable identifier, policy, deadline and quota | Persists through rotation, expiry and revocation |
| Credential | One generation bound to a grant and root version | Replaced or retired. Inspect never returns a secret |
| Proof | Authentication result tied to a verification method | Single use on its originating handle, at most 30 seconds and subject to earlier deadlines |
| Reservation | A durable hold bound to one operation, identity, scope and unit count | Held until the recovery owner proves the outcome |
| Issuance decision | Original committed pair or a negative fence in correlated mode | Retained for the lifetime of the store |

## From request to effect

1. The host authenticates the issuer and selects a policy. TAC commits the grant, credential and applicable charge together. In correlated mode it records the decision in that same transaction. The live caller can receive the secret once. No secret lookup exists.
2. A verifier checks a direct secret or a signature over the exact bytes. The host authorizes the actual resource, checks freshness and claims replay identifiers. A proof alone cannot authorize an effect.
3. Choose one path for the operation. Use `admit` for an authorized unmetered action. For metered work use `reserve` with a stable host operation ID. The writer checks identity, generation and deadline again under the writer lock. A revoked or expired credential cannot create a new hold. Rotation preserves the grant's usage.
4. Wait for confirmed first admission before starting work. The host must make a durable effect and an abort fence mutually exclusive. Use the original binding to settle once evidence is available. Keep unresolved units held while the outcome is unknown. [Admission example](../examples/04-admission.ts) · [Recovery guide](OPERATIONS.md)

## Two independent recovery problems

**Credential delivery.** A decision can prove issuance without proving that a person received the secret. Drain writers and check authoritative history before reconciliation. A missing decision can become a permanent cancellation. [Correlated issuance](ISSUANCE.md)

**Application work.** SQLite serializes TAC writers using local WAL. It cannot make a separate resource update atomic with a quota write. An operation ID prevents a second first admission. The host protects its effect with a durable idempotency record. Timeouts and missing rows cannot establish rollback while a writer could still finish.

## Trust boundaries

Only the composition root should hold the complete handle. Give an authorized path the narrowest bound function it needs. Keep root material outside the store. Protect the database, sidecars and backups against tampering and rollback. The host controls authentication policy, resource ownership, message encoding, replay prevention, external outcomes, wall-clock trust and restore freshness. An untrusted client must never choose those controls. Code sharing this process is trusted. Capability boundaries help avoid accidental misuse.
