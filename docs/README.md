# Integrating TAC with a Node.js application

For `@roust/tac@0.0.1`. Read [installation](INSTALLATION.md) and [deployment limits](LIMITS.md) first.

See the [public interface](API.md) for delegation and method boundaries.

**Decode the issued secret before signing.** It is 43 characters of unpadded Base64URL representing 32 key bytes. Pass the decoded bytes to HMAC-SHA256. Pass the exact message bytes and the raw 32-byte tag to the verifier. A valid signature yields a proof. The host still has to authorize and admit the operation.

**Choose the store mode before opening.** For new correlated issuance use schema v5 and start with the [issuance protocol](ISSUANCE.md) and [example 07](../examples/07-correlated.ts). Examples 01–06 intentionally use the v4 compatibility mode. Their signing, admission and lifecycle rules still apply to v5. Never fall back to v4 to bypass a failed v5 request.

## 1. Run the examples

Use the source release on Linux x64. From its root, run the following commands under Node.js 24:

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm run build
npm run examples
```

Expect nine passing checks across seven example files. Each example owns temporary storage and removes it on exit. To test the installed archive instead, follow the [isolated installation procedure](INSTALLATION.md#verify-the-archive-in-a-separate-project).

| Start here | What to observe |
|---|---|
| [07 Correlated issuance](../examples/07-correlated.ts) | Use v5 with a separate host journal, lose the entire response, reopen and recover the original decision or fence an unstarted operation. |
| [01 Quick start](../examples/01-quick-start.ts) | Await openTac, issue once, check a signature, close, reopen with existing, inspect without a secret. |
| [02 Encoding](../examples/02-encoding.ts) | Compare a fixed vector, then verify actual issued credentials and reject incorrect representations. |
| [03 Lifecycle](../examples/03-lifecycle.ts) | Replace, revoke and expire credentials. |
| [04 Admission](../examples/04-admission.ts) | Claim a nonce, deny replay, distinguish duplicate from first admission and commit units once. |
| [05 Profiles](../examples/05-profiles.ts) | Run the same public surface with three explicit policies. |
| [06 Recovery](../examples/06-recovery.ts) | Handle denial, failed open and two modeled lost replies against a real store. |

[Shared setup and client signing](../examples/support.ts) contains the complete OpenTacOptions object. [Host adapter](../examples/host.ts) illustrates replay claims with a separate local SQLite database. Both are teaching fixtures. The shortcut ok stops a test on unexpected results. Branch on the full result in production, especially for uncertain writes. See [operations](OPERATIONS.md) before using persistent storage.

## 2. Credential encoding and HMAC

| Value | Representation |
|---|---|
| Issued.secret | Canonical Base64URL without padding, 43 ASCII characters from A–Z, a–z, 0–9, underscore and hyphen. |
| Client key | Decode with `Buffer.from(secret, 'base64url')`. Require exactly 32 bytes and re-encode to the original string. Reject whitespace, padding, invalid alphabet and noncanonical final bits. Node decoding alone is permissive. |
| Message | A Uint8Array or Buffer of at most 8,192 bytes. Preserve byte order, encoding, separators, whitespace and final newline exactly. Use ordinary buffers without shared backing memory. |
| Calculation | `createHmac('sha256', key).update(message).digest()` from node:crypto. The key is neither the display string nor its hash. |
| Tag | Exactly 32 raw bytes. When a protocol specifies lowercase hex, validate 64 lowercase hex characters before decoding. When it specifies unpadded Base64URL, validate and round-trip 43 characters. Choose one protocol encoding and reject alternatives. |
| Verification | `verifier.verifyHmacSha256(credentialId, message, tag)` returns a result containing a proof on success. The host assembles canonical bytes and validates the wire format. The server needs no copy of the client secret. |

### Deterministic synthetic vector

The string below uses two LF bytes, UTF-8 for the euro sign, no byte order mark and no final newline. The displayed escape sequences represent actual line feeds. The example also checks a freshly issued credential because arbitrary vector keys cannot be imported into TAC.

| Field | Expected value |
|---|---|
| Secret | `4OHi4-Tl5ufo6err7O3u7_Dx8vP09fb3-Pn6-_z9_v8` |
| Key in hex | `e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff` |
| Message | `sample-v1\norder-42\n€` |
| Message in hex | `73616d706c652d76310a6f726465722d34320ae282ac` |
| Tag in hex | `f42d06959c6fe13334ad336815576977dbf276ddc78ffdc44c8eb1805e2d8192` |
| Same tag in Base64URL | `9C0GlZxv4TM0rTNoFVdpd9vydt3Hj_3ETI6xgF4tgZI` |

If verification fails, compare the vector locally first. Frequent causes are signing with the 43 text bytes, feeding encoded tag text to the verifier, decoding a value twice, changing LF to CRLF or serializing a body again after signing. Never log a live key, message containing sensitive data, tag or full issuance result. Clear temporary key buffers when possible. JavaScript strings cannot be reliably erased.

## 3. Lifecycle and authority

Only the trusted composition root receives the whole handle. Pass each caller the smallest capability it needs. Keep administration and recovery away from untrusted requests.

| Call | Guarantee and caller responsibility |
|---|---|
| admin.issueCorrelated(intent) | v5 only. The only successful issuer gets the generation-one pair and secret once. Commit the host mapping and consume the disclosure right before sending. |
| admin.reconcileIssue(intent) | v5 privileged write. Returns the committed original pair or a permanent negative decision. Never returns a secret. |
| admin.issue(policy, sourceToken?) | v4 only. A successful result returns grantId, credentialId, generation 1, expiresAt and a secret once. Deliver it once through a protected channel with caching disabled. Never place secrets in URLs, telemetry or retrievable history. |
| admin.inspect(grantId) | Current credential ID or null, generation, exclusive expiry or null, state, consumed and held. Persist your grant mapping separately. Inspection cannot recover a secret or authorize an operation. |
| admin.rotate(grantId, expectedCredentialId, generation) | Compare against the current live generation. One concurrent replacement wins. The prior key stops working. The new ID and secret replace it without a grace period. Grant ownership, policy, expiration, usage and source slot survive. |
| admin.revokeCredential(credentialId) | Retiring an old credential leaves a newer one intact. Retiring the current one leaves no live credential for rotation. |
| admin.revokeGrant(grantId) | Terminal revocation across credentials. Earlier confirmed holds still need authoritative settlement. |
| verifier.validateCredential(id, secret) | Direct verification accepts the canonical secret text. A direct proof cannot satisfy a signed operation. Never fall back to direct verification after HMAC failure. |

Authorize with an authenticated principal, the host resource boundary and a verified durable mapping to the stable grantId. A matching ID alone never establishes ownership. credentialId identifies a replaceable credential. Identifiers are opaque. Do not derive one from another. Expiration applies at and after expiresAt in UTC milliseconds, independent of cleanup. A policy change requires explicit lifecycle handling. The top-level pure functions initialGrant, rotate, revokeCredential, revokeGrant, checkTime, checkGrant and checkProofConstraints never persist state or establish runtime proof authority. Use handle methods for real operations.

Use plain objects with exactly the declared fields. For example, project a reservation into the five fields of OperationBinding before settlement. Passing the full reservation adds properties and can cause INVALID. Persist the original grant and credential identifiers as returned. At a host boundary validate external IDs as exactly 32 lowercase hexadecimal characters before assigning branded types. A TypeScript cast performs no validation.

## 4. Admission, quota and recovery

1. Validate the host protocol, exact bytes, timestamp and request size. Verify the tag. The authenticated request rate is charged at successful verification when configured even when a later check denies access.
2. Authorize the authenticated grant for the actual action, caller and resource. Atomically claim the unique pair (credentialId, nonce) across all relevant host workers. Keep the claim through the full validity window, including after failure and restart. A proof prevents reuse of that object only. Another verification of the same signature could produce a new proof.
3. Bind the original proof to this request on the same open handle. Never serialize, copy or share it across processes. Pin requiredMethod to hmacSha256 and derive a finite exclusive notAfter from the validated signed timestamp with checked arithmetic. The sample uses a ten-second lifetime. Never accept a caller-selected extension. The serialized decision must occur before the earliest of notAfter, verifiedAt + 30,000 ms and any grant expiry. Equality fails. Treat a proof as spent on every admission attempt.
4. Choose the trusted host policy. For an unmetered action use access.admit(proof, constraints) and require confirmed success. For a metered action first generate an independent 16-byte random operation ID encoded as 32 lowercase hex characters after the nonce claim. Choose a trusted opaque scope of 1–128 letters, digits, underscores or hyphens and positive safe integer units. Persist the ID, immutable route and intended binding before submission.
5. For that metered action call access.reserve(proof, constraints, operationId, opaqueScope, units). Never call both admission methods for one operation or bypass a required reservation on failure. Only a confirmed firstAdmission equal to true with matching binding and held state can enter the host's fenced execution path once.
6. Matching duplicates can return the prior state with firstAdmission false. Changed binding conflicts. Neither permits another effect. Distinct scopes draw from the same grant balance. While a finite quota applies, consumed plus held cannot exceed the limit. An unmetered read still requires authorization and may be rate limited.

The host must serialize its effect and durable outcome marker against a mutually exclusive abort fence using the same unique operation ID. Never infer a shared atomic commit between separate data stores. A delayed writer that finds a fence must stop. The synthetic host demonstrates the call sequence without implementing a production transaction manager.

The decision uses time sampled after acquiring the writer lock. A timely decision may commit after the deadline. Wait for confirmation even then. If revocation or rotation commits first, the old proof cannot authorize work. A confirmed earlier admission can complete only its original operation. It cannot authorize another effect.

The result of admit contains the checked grantId, credentialId, generation and admittedAt. A successful reserve adds operationId, opaqueScope, units, state and firstAdmission. Only reserve exposes firstAdmission. A persisted row from lookup or pending has no such permission.

Use recovery.lookup(id) after drain. A successful lookup may contain null. Check grantId, credentialId, generation, opaqueScope and units against the original intent. Pass exactly those five fields to recovery.settle(id, binding, outcome). A confirmed durable commit consumes the hold, even if a later downstream event fails. A proven abort fence releases it. Matching settlement is idempotent. Opposite outcomes conflict. Recovery must never start the original action. See [failure and recovery procedures](OPERATIONS.md).

## 5. Example policies

The examples use signed operations with a finite deadline, host authorization, replay protection and fail-closed readiness in every profile. Each application defines its own authority for issuance and the cost of an operation. These policies illustrate the choices for a [public demo](SECURITY.md#example-a-public-sandbox).

| Profile | Example in 05 | Host responsibility |
|---|---|---|
| Unlimited sandbox | ttlMs, quotaUnits, requests and issuance explicitly null | Authenticated operator issues credentials. Unlimited policy leaves authentication and infrastructure limits in force. |
| Integration test | One hour, 200 units, 60 authenticated requests per minute, issuance null | Operator issues with explicitly chosen finite or unlimited dimensions. |
| Public demo | 24 hours, 30 shared units, 30 authenticated requests per minute, one active grant and one issuance per source per UTC day | Automatic issue without accounts. No self-service replacement or rotation. Enforce trusted ingress and global issuance limits. |

These numbers are examples. validatePolicy requires all four fields. Finite durations, limits and units are positive safe integers. Windows are fixed UTC intervals aligned to the Unix epoch. Rotation preserves counters. Expiration or revocation frees an active slot without refunding a successful issuance in the current window.

Omit sourceToken when issuance is null. Otherwise supply a stable opaque token of 1–128 letters, digits, underscores or hyphens from a trusted normalized source and a separate pseudonymization key. Never submit raw addresses or trust arbitrary forwarding headers. Keep the source identity stable across windows and key changes while slots remain active. Reject issuance when the source cannot be established. Do not treat a source as proof of identity.

## 6. Error handling

Inspect kind first. A denial carries reason. A failure carries code and writeOutcome. A successful duplicate reservation still requires checking firstAdmission. Never automatically retry an uncertain mutation or repeat an effect. The [operations guide](OPERATIONS.md) covers each result family, initialization, capacity, key custody, shutdown and recovery.
