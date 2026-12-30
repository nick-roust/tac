# Security model for hosted applications

A public demo can admit anonymous visitors while protecting each visitor's sandbox. The browser and the incoming request are untrusted. Treat the application process, administration path, key files, local store, clock and recovery authority as trusted. Keep grant ownership in a durable host record, independent of any ID a visitor supplies.

## Example: a public sandbox

Imagine a service that lets each visitor render up to ten previews during a short trial. A preview costs one unit. Looking at the result is free. Configure the policy at the trusted issuer:

```ts
import { validatePolicy } from '@roust/tac'

const trial = validatePolicy({
  ttlMs: 15 * 60_000,
  quotaUnits: 10,
  requests: { limit: 20, windowMs: 60_000 },
  issuance: { limit: 1, activeLimit: 1, windowMs: 86_400_000 }
})
if (trial.kind !== 'success') throw new Error('Bad trial policy')
```

This example allows one active grant and one successful issuance per trusted source per UTC day. Revocation frees an active slot without refunding the daily count. A visitor behind a shared gateway may share the limit with others. A visitor moving networks can change source. The source limits abuse and cannot identify a person.

| Step | What TAC enforces | What the host must supply |
|---|---|---|
| Issue | Source window, active limit, stored policy and one-time credential result | Validate trusted proxy information, derive a stable opaque source using a separate key, cap total issuance and concurrent work. Stop automatic issue if the source is uncertain. |
| Deliver | Secret in the original successful issue or rotation response only | Deliver once to the intended recipient over TLS. Use Cache-Control: no-store. Keep secrets out of URLs, analytics, logs and crash reports. |
| Verify | HMAC-SHA256 checks over supplied bytes or direct credential validation. New proofs are bound to the verified method and handle. | Agree on unambiguous bytes covering the action, resource, content, credential, time and nonce. Bound input size early. Never accept an attacker-selected fallback method. |
| Admit | Credential generation, activity, time and policy checks before new work. A quota hold accounts for the requested units. | Check ownership and permissions for the exact sandbox. Atomically claim a nonce across request handlers and replicas. Pin the method and deadline. Reserve once for a render. Use admit for an authorized read. |
| Finish | Matching operation replay cannot become another first admission. Durable holds and terminal outcomes survive reopen. | Fence duplicate effects using your operation journal. Confirm an outcome before settlement. Keep uncertain work held. |

Two identical signed requests can both verify. The host's nonce claim must reject the replay. An authenticated visitor can also sign a request for another user's resource. Check that resource against trusted ownership before admission. [Run the replay and quota example](../examples/04-admission.ts) and review its [host adapter](../examples/host.ts).

## Credential custody

TAC compares equal-length tags using Node’s timingSafeEqual. TAC derives per-credential material from a versioned protected root using HKDF-SHA256. A separate local file holds each root. A store read alone does not supply the signing key. Keep an OS boundary between the application and untrusted code. Anyone who controls a root or the application process can compromise the credentials it protects. Backups, diagnostics and secret delivery need their own safeguards.

Only the trusted issuer holds a bound issuance function. Keep retirement, reconciliation and settlement capabilities away from request handlers. A proof is single-use. Set the shortest applicable deadline and reject on expiry, stale state or unavailable prerequisites. Presence of an ID proves neither that issuance committed nor that a caller owns it.

## Handling failure

For a public issuance path that can lose the whole response, use the [durable intent procedure](ISSUANCE.md). Stop intake for an ambiguous request. Reconcile only the saved original binding after isolating writers and verifying state freshness. A committed decision returns the initial identifiers without a secret. Do not assume the original credential remains active. Never use attempted identifiers alone to retry, disclose or revoke.

When the store is busy, full, stale or unhealthy, deny the affected action until a trusted outcome is available. Expose a generic failure to the visitor. Keep typed diagnostics inside the trusted boundary. Follow [operational recovery](OPERATIONS.md) for held units or a failed restart. See [known limitations](LIMITS.md) and [vulnerability reporting](../SECURITY.md).
