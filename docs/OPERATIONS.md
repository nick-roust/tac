# TAC · Operations and recovery

Companion to the [Integration guide](README.md). These are host procedures. The package has no public backup, migration, root-management, metrics or readiness endpoint.

## First installation and restart

1. Choose a trusted local user and a local filesystem with working SQLite locks and durable writes. Use a single private SQLite store per namespace shared by the relevant workers on one machine. Exclude network filesystems, in-memory substitutes and independent per-resource quota copies. Keep the worker modules in their installed relative locations.
2. Create separate data and key directories. Use canonical absolute paths, no symbolic links, service-user ownership and 0700 directories. Keep parent paths trusted. The data directory must allow the service to create and update files. Use 0600 for the database and sidecars. All must be regular, single-link files without group or other access. Protect the database name and its -wal, -shm and -journal paths from collisions or replacement.
3. Supply a protected, independent random 32-byte binary root per installation and version in a regular single-link 0600 file. Do not store a text encoding, trailing newline or the issued credential in that file. Keep roots outside the database, code, environment dumps and logs. Protect recovery copies separately. Separate root, source pseudonymization, operator and delivery keys.
4. Retain the installation ID (16 random bytes as 32 lowercase hex digits), namespace (1–128 ASCII letters, digits, underscores or hyphens), active root version and version-to-path mapping. Versions must be unique positive safe integers. The active version must be present. Provision with a single source. Existing stores require the matching version set, up to 64 entries. Use clock set to system and all bounds below.
5. Under exclusive control, call openTac with store.mode set to provision only for a new, absent database without sidecars. A pre-created empty file is invalid. On every subsequent start use existing and the same persistent identity. Never provision in response to a failed open. Quarantine partial initialization, schema mismatch or corruption. Perform any required migration separately under exclusive control with verified backup, rollback and post-migration checks.

The [setup module](../examples/support.ts) generates temporary material for each isolated example. A persistent process must load the original values on restart. The [quick start](../examples/01-quick-start.ts) reopens the same installation. A successful open starts the dedicated SQLite worker and validates the store and required keys. TAC uses WAL, synchronous FULL and serialized local writes. None of these establishes freshness of a restored snapshot.

### Readiness and shutdown

Keep issuance and protected traffic closed until the effective policies, trusted clock, writable store, keys, replay service and required host authorization and outcome stores are healthy. Require recovery reconciliation when applicable. Keep a separate host readiness flag. Process liveness does not grant access. Fail closed on lost dependencies in every profile. Do not silently choose another profile, key or authentication method.

Stop intake first. Track outstanding host calls and effects. Await lifecycle.close() once per handle, inspect the result and discard the old handle and proofs. A successful close drains that handle. It cannot settle host effects or confirm a separate maintenance checkpoint. An uncertain close requires independent confirmation that pending writers have stopped before reconciliation. Reopen explicitly with existing, verify dependencies and reconcile before restoring traffic.

## Capacity and observability

Use positive safe integers for every bounds field. The example values are deliberately small and require workload-specific sizing.

| Field | Example | Interpretation |
|---|---:|---|
| queue | 64 | Ordinary pending worker requests per handle. Recovery reads and administrative writes have limited additional intake. |
| verify | 8 | Concurrent verification ceiling per handle. Bound host concurrency and ingress separately. |
| grants | 2000 | Retained grants, including historical records. |
| credentials | 4000 | Retained credentials. Include retired generations when planning rotation. |
| pending | 100 | Simultaneous unresolved reservations. |
| terminal | 1000 | Allocation checks count all operation rows, including holds. Allow space for both open and settled records. |
| sourceBuckets | 2000 | Bounded source windows. Retain enough for the issuance window and live slots. |
| diskBytes | 33554432 | Logical storage ceiling in bytes, minimum 1048576 for v4 or 8388608 for v5. Include database, sidecars and projected write growth. |
| issuanceDecisions | 4096 for v5 only | Mandatory lifetime receipt ceiling for v5. Omit entirely for v4. See [capacity and cutover](ISSUANCE.md). |
| timeoutMs | 5000 | Worker response budget in milliseconds, maximum 2147483647. A timeout cannot establish rollback. |

Keep limits consistent across peers and above retained counts. For v5 also apply the additional recovery margins and host tickets in [the issuance protocol](ISSUANCE.md). Ordinary writes budget projected database, WAL and index growth plus 262144 bytes and 16 times (SQLite page bytes + 24) per open hold. This is logical headroom for bounded administrative progress on healthy media. It does not guarantee progress under arbitrary lock contention, device failure or physical exhaustion. Monitor physical free space separately. A long reader can pin WAL growth. Never delete sidecars or historical rows to bypass CAPACITY.

Track bounded outcome counts, latency, backlog, oldest held age, disk growth and failed reconciliation at the host. Alert before exhaustion. Avoid raw identifiers as metric labels. Protect recovery identifiers in an access-controlled audit trail. Never log root material, secrets, proofs or full request bodies. Throttle ingress, drain queued work and preserve capacity for lookup, settlement and revocation.

## Result handling

| Observation | Required action |
|---|---|
| success | Use only the returned capability or decision. A verified proof is still awaiting admission. Inspect reservation state and firstAdmission separately. |
| denied · INVALID, EXPIRED, REVOKED, STALE | Stop. Discard proof, check trusted time and lifecycle through authorized paths. Avoid revealing credential existence. |
| denied · RATE_LIMIT, ISSUANCE_LIMIT, QUOTA | Reject the attempt. Honor retryAt when supplied as an absolute UTC millisecond time. Never automatically reissue or replay a write. |
| denied · CONFLICT, NOT_FOUND | Inspect the expected generation, immutable binding and authoritative state. A missing result during an outstanding write is inconclusive. |
| failure · CONFIG, KEY, CLOCK, STORE, CORRUPT | Stop affected operations and fail readiness on dependency loss. Validate configuration, protected roots, clock and store before reopening. Preserve evidence. |
| failure · BUSY, CAPACITY | A full worker queue can return CAPACITY/none. A confirmed rollback at the receipt limit returns CAPACITY/rolledBack. Neither implies ABORTED. Apply backpressure. Inspect lock contention, intake, storage and outstanding holds. Preserve administrative capacity. |
| failure · CLOSED | Discard the handle. Check drain and write outcome before opening another handle. |

Always inspect writeOutcome on a failure, regardless of code. none means no write for that attempt. rolledBack means confirmed rollback. Neither permits a business effect. unknown means the write may have committed. A failed sync can still leave a new grant. Do not automatically repeat the mutation. A transport timeout or missing response also requires reconciliation. Never infer rollback from a missing row while another writer could still commit.

### Unknown outcomes

- **Correlated issue or reconciliation (v5).** Stop affected dispatch. Keep any attempted IDs and the exact durable intent. Follow [takeover and reconciliation](ISSUANCE.md), including when no reply arrived. Never infer an outcome from inspection.
- **Legacy issue (v4).** Only the unknown variant of IssueResult supplies recovery.attemptedGrantId and recovery.attemptedCredentialId. Capture both securely, stop issuance for the affected request and drain writers. Inspect by attempted grant ID. Compare the current ID, original intent and trustworthy history. If ownership or freshness is ambiguous, quarantine. A known lost disclosure cannot be retrieved. Revoke confirmed inaccessible credentials under authorized control. Never return a secret twice or create another grant automatically. If no reply reached the caller, attempted IDs may be unavailable. Escalate without guessing. Both attempted IDs can match an earlier grant. A match alone never establishes ownership or permission to act.
- **Rotate or revoke.** Persist original grant, credential and expected generation before calling. Inspect current state after drain. Reconcile with the operator record. A lost replacement secret requires explicit remediation. Never assume the former credential is still valid.
- **Admit or reserve.** No confirmed response means no new effect. A reservation carries no issue-style recovery IDs. Use the recorded operation ID and exact original binding. A visible held row cannot recreate the lost firstAdmission response. Never reuse the ID for new work. Recheck after drain for late commits.
- **Settlement.** Reconcile against a durable authoritative outcome for the exact operation and resource. Keep capacity held if the resource is offline, the outcome is uncertain or an abort fence is missing. A missing record or elapsed time is insufficient. An authorized recovery process may establish a durable abort fence under the same uniqueness rule as the original writer. It must never initiate the effect. Retry only an idempotent settlement with the same proven outcome and binding after reconciliation. Quarantine disagreements.

Use recovery.pending(null, size) with size from 1 through 100. Pass nextCursor unchanged until null. On restart and periodically, rescan from the beginning for late arrivals. Apply bounded backoff, alert unresolved holds and retain routes and terminal evidence. A grace interval can reduce contention but cannot prove an abort. The [recovery example](../examples/06-recovery.ts) deliberately hides two successful replies, supplies synthetic unknown results and models later fence evidence. Its reads and settlements use the real package. It does not inject a disk failure or implement a production fence.

## Coordinated backup and restore

**Backup.** Include all positive and negative issuance decisions, the host journal, ticket counts, disclosure ownership and external tail evidence in the same verified cut. Pause issuance, admissions, settlement and all related writers. Drain to a documented cut. Use a consistent SQLite backup procedure covering required WAL state. Copying a live main file alone can lose acknowledged writes. Capture installation and namespace, schema and key versions, protected root recovery references, policies, routes, irreversible outcome markers, abort fences, ownership and unexpired replay claims at that same cut. Record pending bindings, histories, counters and trusted time. Seal and authenticate the complete generation. Publish a separate protected latest-generation witness outside the restorable volume only after validation. Never promote a partial backup.

**Restore.** Keep traffic closed. Restore into isolated empty storage. Compare the generation, authenticated manifest and component digests against the trusted external witness. An old internally consistent database can pass integrity checks and still resurrect a credential, refund quota or reopen a replay window. Missing, stale, corrupt or mixed evidence means quarantine. Reconcile post-cut changes against independent authoritative records. If completeness cannot be established, stay closed.

**Reopen.** Verify schema and integrity, foreign keys, trusted time, root versions and permissions. Compare revocations, active generations, policy snapshots, usage and issuance windows, held and consumed balances, pending routes, outcomes and nonce state. Revalidate with existing and a fresh handle. Resume only after the host confirms reconciliation. Do not clear unresolved holds or invent outcomes to regain readiness.

**Root incident.** Stop affected admission and issuance. Treat credentials derived under the affected version as exposed. Coordinate controlled root replacement, peer invalidation, credential revocation or replacement and backup reconciliation. Retain required versions under protection until live dependencies are removed. Credential rotation alone does not remediate a compromised root. Never swap in an arbitrary replacement key on startup.
