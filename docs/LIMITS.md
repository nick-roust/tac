# Supported environments and known limitations

| Dimension | Scope for 0.0.1 |
|---|---|
| Platform | Linux x86-64. Node.js 24.x ESM. Reference runtime Node 24.15.0 with built-in SQLite 3.51.3. |
| Storage | One host, local SQLite WAL with reliable file locks and durable writes. Separate data and key directories owned by the service account. |
| Build | npm 11.12.1, TypeScript 5.9.3, strict NodeNext, Node type declarations 24.13.2. |
| Integration | Embedded in the application. The host can serve public or private clients. |

The table describes the build and execution environment checked for this version. The package declares Linux x64 and Node.js 24.x. Other patch levels need verification on the intended host. Worker loading, restricted files and local SQLite locks are required. The library does not supply distributed coordination for separate machines. A hosted application can expose a public API while keeping the store and TAC process private. No service-level guarantee or independent certification is claimed.

## Limits that change how you integrate

- **A valid proof authenticates one credential.** The host checks the resource, principal, request encoding and replay history. Bind the proof to the intended request and consume it on the same handle. Never authorize by a grant ID alone.
- **A lost secret cannot be recovered.** An uncertain issuance may report attempted identifiers that already belong to an unrelated record. Even a matching pair is insufficient to attribute issuance. Suspend work, drain all writers, establish current history and reconcile only the original journaled intent. In compatibility mode, quarantine anything that cannot be independently attributed. No automatic replacement, revocation or retry.
- **Storage modes are explicit.** A v4 store has no issuance decisions. A v5 store keeps receipts permanently, including negative decisions. Eight slots are reserved for recovery. Plan capacity before provisioning. There is no public migration or cleanup tool for receipts. A lost rotation reply has no issuance receipt.
- **A quota hold can outlive a credential.** Revocation cannot undo a confirmed external effect. Recovery needs durable evidence. Do not expire or refund an unresolved hold by elapsed time alone.
- **Time and storage are shared dependencies.** Window edges can permit adjacent bursts. A clock failure, exhausted disk, unavailable key or uncertain restore can stop service. A healthy SQLite file alone cannot prove it contains the latest state.
- **No protection from a compromised host.** The library cannot isolate itself from malicious code in the same runtime or restore missing root material. Keep operational keys and traces outside published materials.

See [issuance decisions](ISSUANCE.md), [safe restore](OPERATIONS.md#coordinated-backup-and-restore) and [the host boundary](ARCHITECTURE.md#trust-boundaries).
