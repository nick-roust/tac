# Changelog

## 0.0.1 · Initial public release

- Provision a local installation, issue expiring credentials, rotate them while retaining usage and revoke a single credential or an entire grant.
- Validate direct credentials or HMAC-SHA256 requests. Require a fresh method-bound proof when admitting work.
- Apply fixed-window limits and track reservations through settlement and restart.
- Choose simple issuance or correlated issuance with durable decisions at setup.

The public entry point is ESM. This version targets Linux x64 and Node.js 24 with local SQLite storage. [Known limitations](docs/LIMITS.md) include finite receipt storage, separate application effects and single-disclosure recovery. There is no automatic upgrade between store modes.
