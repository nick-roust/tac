# Correlated issuance and recovery

Use this protocol for new installations that must recover even after losing the entire issuance response. Read [operations](OPERATIONS.md) for key protection and readiness. The [working example](../examples/07-correlated.ts) exercises two loss cases in a disposable single-host fixture.

## Select one mode per installation

| Setting in OpenTacOptions.bounds | Required schema | Available issuance methods |
|---|---|---|
| Omit issuanceDecisions | v4 | admin.issue |
| Supply issuanceDecisions as an integer from 64 through 1048576 | v5 | admin.issueCorrelated and admin.reconcileIssue |

All three methods exist in both modes. Calling the wrong one returns CONFIG with writeOutcome none. There is no automatic upgrade, downgrade, lookup by customer or fallback. Pin one capacity D for the lifetime of this store. Use the same namespace, installation, D, trusted keys and compatible client on every handle. Start with one root in provision mode for a fresh installation and use existing thereafter. Require healthy storage, trusted time, current history and authorized dependencies before dispatch. Unlimited policies still require host authentication on protected operations.

## Durable host protocol

1. Authenticate the issuer or establish trusted automatic eligibility. Choose scope, target, policy and any normalized source at the host. Use a unique logical request key across replicas. In a protected transaction bind it to immutable ownership and eligibility, the exact intent and one capacity ticket. On a repeat return the existing host status only after verifying ownership. Reject altered linkage. Never assign a second intent to that request.
2. Generate issuanceId and bindingId independently from 16 random bytes each, encoded as 32 lowercase hex characters. They must differ. They are host-generated, opaque and unrelated to quota operation IDs. Persist both before dispatch. IssuanceIntent has exactly issuanceId, bindingId, installation, namespace, policy and conditionally sourceToken. Match the open target exactly. Use the complete policy with explicit null limits. Require the original opaque source token only for finite issuance. Otherwise omit the property entirely. Keep the protected snapshot across source normalization changes. Do not log it.
3. Confirm the intent commit, then durably claim DISPATCHING once using a conditional update with a unique owner. Only that owner may call the bound issueCorrelated method, at most once. Never expose the full Admin handle to the request path. Never automatically retry a lost or denied issue.
4. On success verify the live lease, original intent and any known pair. Atomically persist the grant and credential mapping and consume the one disclosure right by changing DISPATCHING to DISCLOSURE_CLAIMED. Confirm this commit before sending the secret once through a protected channel. Never store the secret. If delivery or the claim acknowledgement is lost, reread the journal. A claimed right cannot be reopened. An issued secret is 32 bytes encoded as 43 unpadded Base64URL characters. See [signing](README.md).
5. On an ambiguous result suspend affected intake. Save attemptedGrantId and attemptedCredentialId if supplied. Neither is necessary for reconciliation. Exclusively claim RECOVERING instead of disclosure. A stale dispatcher must discard any late success. Drain or isolate old writers, check clock, roots, history and freshness, then use a verified handle. Delegate only the bound reconcileIssue method to a trusted recovery owner. Never let a caller select an arbitrary intent for cancellation.
6. Reconcile the exact stored snapshot. A missing receipt causes an irreversible ABORTED write. A delayed issuer then cannot win. This is a cancellation authority, not a status query. Record a confirmed decision conditionally against the same ownership and ticket. After a lost host commit acknowledgement reread the journal before further action. Only bounded authorized reconciliation of the same intent may be repeated after readiness checks. Retain UNKNOWN if proof is incomplete.

## Decision table

| Observation | Required action |
|---|---|
| issueCorrelated success | First grant, credential and applicable charge committed atomically. Only the current dispatcher can deliver once. |
| ISSUANCE_LIMIT | A confirmed policy denial records ABORTED without a charge. Observe retryAt if present. Do not resubmit the intent. |
| CONFLICT | Duplicate issue or changed binding. No secret or authoritative decision is conveyed. Check the journal and quarantine mismatches. |
| reconcileIssue success with COMMITTED | Verify grantId and initialCredentialId against ownership, attempted IDs and credential history. These are generation-one IDs even after rotation, expiry or revocation. Never infer current authorization, delivery or permission to revoke a successor. Remediate an inaccessible credential only with separate authority. |
| reconcileIssue success with ABORTED | No issuance for this intent, including in the future. Close that request. A new business decision requires fresh eligibility and a distinct intent. |
| Failure, missing reply, failed drain or uncertain commit | No effect may be inferred from an unsuccessful reconciliation. Only unknown issuance can carry attempted IDs. An uncertain reconciliation has no such metadata. For none or rolledBack the outcome applies only to that call. Freeze unresolved dispatch until authoritative resolution. Never use a stale handle or inspect as proof of absence. |

## Finite capacity

Choose D for lifetime volume including negative decisions. There is no expiry, recycling, automatic expansion or reset. Track the following independently.

- **Store.** At N retained decisions ordinary issue requires N < D − 8, including a potential denial. A new administrative fence requires N < D. At full capacity matching confirmations and duplicate conflicts can still resolve without allocation. When a new receipt hits the row ceiling inside a transaction, expect CAPACITY with writeOutcome rolledBack after confirmed rollback. A full intake queue returns CAPACITY with writeOutcome none before dispatch. Neither establishes ABORTED. Always read the actual writeOutcome, since physical storage failure can also produce unknown.
- **Host.** Under one shared transactional budget across all issuers, U counts open tickets from preparation through unknown outcomes. H counts permanently closed tickets including known non-issues. Require U < 8 and H < D − 8 before admitting a new ticket. Increment U atomically with intent persistence. Transfer U to H once only at verified terminal recording or confirmed disclosure claim. Never refund for expiry or lost delivery. Stop on missing or contradictory counts. For D=64 the ninth outstanding request is blocked and H=56 stops new intake.
- **Worker.** With queue Q, ordinary requests have Q slots. Recovery reads may use up to Q+1 total and existing administrative writes Q+2. One independent reconciliation lane brings the maximum to Q+3 excluding shutdown. Excess returns CAPACITY/none. The initial lock wait is bounded by 100 ms and the configured deadline. Stop ordinary intake before exhausting reserves.
- **Disk.** Minimum v5 diskBytes is 8388608. Allow for main, WAL, SHM and rollback journal, projected main growth, a full WAL rewrite and index growth. For page size P and page count L, add max(0, L×P − main bytes), 32 + L×(P+24) and 32768×(1+ceil(L/4000)) to those file sizes to obtain B. Allow A = 262144 + open holds × 16 × (P+24) and F = 8 × 32 × (P+24). Ordinary work, provisioning and migration require B+A+F. New fences require B+A. Changing settlement or revocation requires B+F. At 4096-byte pages and one hold A+F is 1382784 bytes. Account separately for backups and physical free space. No progress guarantee applies on unavailable media.

## Offline cutover and restore

The package has no public migration tool. Never edit the database or import internal modules. An existing v4 installation requires a separately authorized, supported offline conversion before v5 use. Stop and drain every writer. Establish an exclusive verified cut with a protected backup covering the database, required WAL state, installation, epoch, roots, counters, policies, request history, replay claims, host journal, ownership, disclosures and outcome witnesses. Maintain an independent protected off-volume freshness anchor and account for the complete subsequent tail.

Require verified backup integrity, preserved identity, time watermark, historical grants, credentials, balances, windows and holds. New v5 metadata starts with the chosen D and zero decisions. No legacy receipts may be invented. Preserve quarantine for unmatched historical requests. Verify integrity, foreign keys, host ticket initialization and every peer before intake. A failed conversion requires verification of a complete old or new schema. Never reset to repair it.

After v5 decisions become possible, prohibit return to v4 and loss of either positive or negative receipts. A structurally valid snapshot can be stale. Missing evidence, incomplete journal, lost tail, conflicting receipt or unverified freshness requires quarantine before reopening. Only a coordinated and verified current cut supports recovery.
