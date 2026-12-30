# API reference

Import named values and types from the package root. The package is ESM. All handle operations return promises. Check the result kind before reading any payload.

| Capability | Calls | Delegate to |
|---|---|---|
| openTac | Construct a handle from store, keys, namespace, clock and bounds. Check the result before serving traffic. | Trusted composition root |
| admin | issueCorrelated, reconcileIssue, issue, inspect, rotate, revokeCredential, revokeGrant | Separate bound functions for issuance, recovery and lifecycle owners |
| verifier | verifyHmacSha256, validateCredential | Authentication boundary |
| access | admit, reserve | Authorized request path |
| recovery | lookup, pending, settle | Trusted outcome workers |
| lifecycle | close | Shutdown owner |

The eight pure helpers are validatePolicy, checkTime, initialGrant, rotate, revokeGrant, revokeCredential, checkGrant and checkProofConstraints. They cannot issue a live credential or substitute for a runtime proof.

Use a verified proof once with a pinned method and exclusive deadline. Apply replay protection across all resources and workers before admission. Never infer permission from a grant identifier or from a successful lookup. A recoverable operation requires its own durable intent, stable operation ID and exact binding. A credential issuance intent has a separate identity. Never mix these protocols.

See [examples and result semantics](README.md), [issuance recovery](ISSUANCE.md) and [operational safeguards](OPERATIONS.md). Avoid sending key material, tokens, raw payloads or database copies with diagnostic reports.


## Opening a handle

`await openTac(options)` resolves to a result containing a `Tac` handle only on success. See [configuration](INSTALLATION.md#configure-an-installation) for the entire options object. Delegate bound functions separately. Delegate each function explicitly. Input records must have their exact declared data fields. Extra keys, accessors and explicit undefined for omitted optional fields are invalid.

| Method | Successful value and conditions |
|---|---|
| `admin.issue(policy, sourceToken?)` | In v4 return a new grant and one active credential. Include the opaque source only for finite issuance limits. |
| `admin.issueCorrelated(intent)` | In v5 issue against an immutable intent and return the initial pair and a one-time secret. A duplicate intent conflicts. |
| `admin.reconcileIssue(intent)` | In v5 confirm the original pair or durably cancel the intent. Use the [exact-intent protocol](ISSUANCE.md). No secret. |
| `admin.inspect(grantId)` | Current credential ID or null, generation, exclusive expiry, state and quota totals. No administrative discovery by user or source. |
| `admin.rotate(grantId, expectedCredentialId, generation)` | Replace the current live credential and return the new secret once. The prior generation cannot authorize new work. Expiry and prior use carry over. |
| `admin.revokeCredential(credentialId)` | Retire a credential. Repeating retirement leaves any replacement alone. |
| `admin.revokeGrant(grantId)` | Revoke the entire grant. Repeated revocation is idempotent. A prior reservation may still need settlement. |
| `verifier.validateCredential(credentialId, secret)` | Check the canonical encoded secret. Return a direct proof. Keep this path confidential. |
| `verifier.verifyHmacSha256(credentialId, message, tag)` | Pass ordinary Uint8Array views. TAC checks the exact supplied bytes (up to 8,192) against a 32-byte HMAC tag. The host enforces its own non-empty request envelope and replay rules. |
| `access.admit(proof, constraints)` | Consume one proof and recheck its binding, time and required method. Use this for an authorized action that costs no quota units. |
| `access.reserve(proof, constraints, operationId, opaqueScope, units)` | Return a durable reservation and firstAdmission. Only a confirmed first admission may start a new effect. A matching duplicate returns existing state. A changed binding conflicts. |
| `recovery.lookup(operationId)` | Reservation or null. Absence does not exclude a pending writer. |
| `recovery.pending(cursor, size)` | Page of held operations. Start with null, size 1–100, then use the returned nextCursor. Revisit earlier pages on subsequent scans. |
| `recovery.settle(operationId, binding, outcome)` | Confirm committed or aborted using reliable evidence. Repeat only with the same binding and outcome. A hold remains charged while in doubt. |
| `lifecycle.close()` | Stop and drain the handle. Check for uncertainty before reopening. Drop the closed handle and all its proofs. |

### Inputs and outcomes

`Policy` has four explicit fields. Set each dimension deliberately. A null dimension disables that limit. For example, `{ ttlMs: 600000, quotaUnits: 10, requests: { limit: 5, windowMs: 60000 }, issuance: null }` assigns ten minutes, ten total units and five successful verifications per minute. A quota per action still needs `reserve`. Issuance limits use `{ limit, activeLimit, windowMs }` with an installation-wide window width. See [policy examples](../examples/05-profiles.ts).

`Issued` contains grantId, credentialId, generation, expiresAt and secret. An operation binding contains exactly grantId, credentialId, generation, opaqueScope and units. Use an independently generated operationId, an opaque scope and positive integer units. Do not pass a whole reservation as a binding. A proof carries an in-process capability. Constraints select requiredMethod and notAfter in UTC milliseconds. A null request deadline leaves the proof and grant deadlines in force.

Switch on `kind`. Success carries value. A denial contains reason and sometimes retryAt. A failure carries code and writeOutcome. The possible write outcomes are none, rolledBack and unknown. Only an uncertain issuance may also carry the attempted pair. Route it to trusted recovery. See [all denial and failure actions](OPERATIONS.md#result-handling). Never treat an exception, denial, unresolved failure or successful inspection as a business authorization.

### Stateless helpers

These functions return a result immediately. They neither mutate storage nor replace the live handle.

| Function | Use |
|---|---|
| `validatePolicy(input)` | Check and detach a complete policy. |
| `initialGrant(ids, policy, createdAt)` | Model a new grant from preallocated IDs. No secret is generated. |
| `checkTime(now, watermark)` | Reject unsafe or regressing timestamps. |
| `checkGrant(grant, now)` | Check the snapshot against revocation, credentials and exclusive expiry. |
| `rotate(grant, binding, replacement, now)` | Calculate the next generation from an exact current binding. |
| `revokeCredential(grant, credentialId)` | Model retiring the named credential. |
| `revokeGrant(grant)` | Compute the terminal state. |
| `checkProofConstraints(method, verifiedAt, constraints, now)` | Validate the method and deadline, independently of authentication. |

See [the public types](../src/types.ts), [errors](../src/errors.ts) and [runnable examples](../examples/01-quick-start.ts). Numeric timestamps are Unix milliseconds. All identifiers are opaque and must be used in their intended role.
