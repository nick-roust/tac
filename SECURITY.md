# Security policy

TAC manages temporary credentials and quota state inside a trusted application. Protect the store, the host process, the application journal and key sources. Use the [operations guide](docs/OPERATIONS.md) for incident handling and the [release limits](docs/LIMITS.md) for the evaluation scope.

## Report a vulnerability

Open the [repository security page](https://github.com/nick-roust/tac/security). If **Report a vulnerability** is available, use that private form. If private reporting is unavailable, ask the maintainer through the public repository for a confidential contact method. Keep that request free of vulnerability details. Wait for a private channel before disclosing the report.

Include the affected version, platform, expected behavior, observed impact and a minimal example built with disposable data. Never send root bytes, real secrets, signed requests, store files, private identifiers or unsanitized traces. Use an isolated installation and obtain authorization before testing any system you do not own.

If credential ownership or store freshness is uncertain, stop affected admissions and issuance. Keep administrative recovery separate and preserve protected evidence. Do not automatically rotate or revoke on an attempted identifier match.
