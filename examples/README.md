# Runnable examples

From the source root run `npm ci --ignore-scripts`, `npm run build` and `npm run examples`. Each file runs under Node's test runner and uses its own disposable store. Run one after compilation with `node --test out/07-correlated.js`.

| Example | Observe |
|---|---|
| [First issue](01-quick-start.ts) | Provision, sign a message, verify it and reopen the same grant. |
| [Encoding](02-encoding.ts) | Decode canonical Base64URL and reject malformed tags. |
| [Rotation](03-lifecycle.ts) | Preserve the grant, retire a credential and reject expired access. |
| [Admission](04-admission.ts) | Reject replay and prevent a duplicate reservation from repeating an effect. |
| [Profiles](05-profiles.ts) | Try different durations, quotas and request limits through the same API. |
| [Recovery](06-recovery.ts) | Reopen after simulated response loss and verify independent history. |
| [Correlated issuance](07-correlated.ts) | Commit an intent, lose the reply and reconcile from a separate journal without the secret. |

[Setup and client signing](support.ts) and [the local request adapter](host.ts) are teaching helpers. Replace the fixture's single-process authorization and replay assumptions with trusted services in your application. See the [integration guide](../docs/README.md) for the full request sequence.
