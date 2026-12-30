# TAC · Temporary Access Control

**@roust/tac · 0.0.1** · TypeScript · Node.js ESM · MIT

Give a visitor ten minutes of access to a sandbox, limit requests and cap how many operations they can start. TAC runs in your Node.js process. A local SQLite database keeps grants, usage and outstanding reservations across restarts. No external service or runtime package dependency is required.

TAC is a general-purpose library for temporary access and resource limits. Embed it in a hosted demo, sandbox API, shared evaluation environment or development and test service. Your application decides **who may obtain a credential and which resources they may access**. TAC checks the credential and applies the policy you assign to its grant.

## What TAC checks

- Issue credentials with a fixed expiry, rotate them without resetting usage and revoke a credential or its grant.
- Verify a presented credential or an HMAC-SHA256 tag. Recheck the grant when admitting work. Keep the one-use proof on the handle that verified it.
- Bound new grants per source, requests per window and consumption per grant. Reserve units before an effect and settle them after the outcome is known.

**For a public hosted demo**, limit issuance at the trusted entry point, authorize each resource and reject replay before admission. TAC authenticates credentials and accounts for usage. Your application owns TLS, identity, replay claims, resource permissions and the work itself. Read the [security model and public demo walkthrough](https://github.com/nick-roust/tac/blob/v0.0.1/docs/SECURITY.md) before exposing an endpoint.

## Install from an archive

Use Linux x64, Node.js 24 and a local filesystem with SQLite locking. Obtain the tarball and a trusted digest from the same verified release. Replace the placeholder before running the commands in your application directory.

```sh
printf '%s  %s\n' '<trusted SHA-256>' 'roust-tac-0.0.1.tgz' | sha256sum -c -
npm install --offline --ignore-scripts --no-audit --no-fund ./roust-tac-0.0.1.tgz
```

Use the root ESM import. Keep the worker and the rest of the package together. [Installation and configuration](https://github.com/nick-roust/tac/blob/v0.0.1/docs/INSTALLATION.md) describes the persistent identity, key permissions, schema modes and resource limits.

## Run a short-lived session

Save this as `demo.mjs` and run `node demo.mjs`. It provisions a disposable store, issues a credential, admits a single authorized read and verifies revocation. All values stay in one synthetic process. A deployed application separates the administrator from the caller and protects delivery of the secret.

```js
import { randomBytes } from 'node:crypto'
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { openTac } from '@roust/tac'

function requireSuccess(result) {
  if (result.kind === 'success') return result.value
  if (result.kind === 'denied') throw new Error(result.reason)
  throw new Error(result.code + '/' + result.writeOutcome)
}

const dir = mkdtempSync(join(realpathSync(tmpdir()), 'trial-'))
try {
  const data = join(dir, 'data')
  const keys = join(dir, 'keys')
  for (const path of [data, keys]) {
    mkdirSync(path, { mode: 0o700 })
    chmodSync(path, 0o700)
  }
  const root = join(keys, 'root')
  writeFileSync(root, randomBytes(32), { flag: 'wx', mode: 0o600 })
  const tac = requireSuccess(await openTac({
    store: { path: join(data, 'access.db'), installation: randomBytes(16).toString('hex'), mode: 'provision' },
    keys: { active: 1, sources: [{ version: 1, path: root }] },
    clock: 'system', namespace: 'trial',
    bounds: { queue: 64, verify: 8, grants: 2000, credentials: 4000,
      diskBytes: 33554432, timeoutMs: 5000, pending: 100, terminal: 1000, sourceBuckets: 2000 }
  }))
  try {
    const issued = requireSuccess(await tac.admin.issue({
      ttlMs: 600000, quotaUnits: 2, requests: { limit: 20, windowMs: 60000 }, issuance: null
    }))
    const verify = () => tac.verifier.validateCredential(issued.credentialId, issued.secret)
    const proof = requireSuccess(await verify())
    // This private sandbox has one protected read and one authorized grant.
    if (proof.grantId !== issued.grantId) throw new Error('Unexpected owner')
    requireSuccess(await tac.access.admit(proof, { requiredMethod: 'direct', notAfter: Date.now() + 5000 }))
    requireSuccess(await tac.admin.revokeGrant(issued.grantId))
    if ((await verify()).kind !== 'denied') throw new Error('Expected denial')
    console.log('Read admitted. Revoked credential rejected.')
  } finally {
    requireSuccess(await tac.lifecycle.close())
  }
} finally {
  rmSync(dir, { recursive: true, force: true })
}
```

This uses the simple v4 mode and a direct credential check. Use signed requests with replay protection for an exposed API. For metered work use `reserve` instead of `admit`, then settle against durable evidence of the outcome. For issuance that must survive losing an entire response, choose v5 **before** provisioning.

## When a reply goes missing

Stop dispatching the affected request. A write can commit before the caller sees its result. Attempted IDs can belong to an earlier grant, even if both match. Never infer ownership, revoke someone else's access or automatically repeat issuance from those IDs. Keep ambiguous requests isolated. With a current v5 store and the original durable intent, a trusted recovery owner can reconcile once the original writer has drained. Recovery cannot retrieve a secret.

## Learn and run the examples

From a clean source checkout, use `npm ci --ignore-scripts` and `npm test`. This builds the package, checks its public types and runs the examples with disposable credentials. Start with [the first example](https://github.com/nick-roust/tac/blob/v0.0.1/examples/01-quick-start.ts) or [recover a lost response](https://github.com/nick-roust/tac/blob/v0.0.1/examples/07-correlated.ts).

| Guide | What it covers |
|---|---|
| [Architecture](https://github.com/nick-roust/tac/blob/v0.0.1/docs/ARCHITECTURE.md) | Trust boundaries, workers, transactions and durable state |
| [Integration guide](https://github.com/nick-roust/tac/blob/v0.0.1/docs/README.md) | Authentication, policy, admission and runnable examples |
| [API reference](https://github.com/nick-roust/tac/blob/v0.0.1/docs/API.md) | Public functions, capabilities, arguments and outcomes |
| [Issuance](https://github.com/nick-roust/tac/blob/v0.0.1/docs/ISSUANCE.md) | Correlation, one-time delivery and recovery |
| [Operations](https://github.com/nick-roust/tac/blob/v0.0.1/docs/OPERATIONS.md) | Storage, capacity, readiness, shutdown and restore |
| [Supported environments and limitations](https://github.com/nick-roust/tac/blob/v0.0.1/docs/LIMITS.md) | Tested platform and deployment boundaries |
| [Security](https://github.com/nick-roust/tac/blob/v0.0.1/SECURITY.md) | Reporting a suspected vulnerability safely |

The reference environment is Linux x64 with Node.js 24 and local SQLite. The package provides no HTTP server, distributed lock service or transaction coordinator. Pre-1.0 interfaces and storage requirements may change. Pin exact versions and check the [release notes](https://github.com/nick-roust/tac/blob/v0.0.1/CHANGELOG.md) before upgrading. MIT · Copyright (c) 2026 ROUST.US. See LICENSE.
