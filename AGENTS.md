# TAC — Engineering Instructions

TAC (Temporary Access Control) is an independent, embedded library for temporary, resource-limited access. Keep the core framework-independent and free of consumer-specific business logic.

## Working rules

- Verify the current branch, working tree, task scope and applicable instructions before making changes. Preserve unrelated work.
- Follow contract-first and documentation-first development. Do not implement behavior before the applicable contract is approved. Distinguish proposals, approved contracts, implemented behavior and verified results.
- Work only within the authorized scope. Obtain the applicable approval for material scope or contract changes, Git operations, publication, licensing and releases.
- Use English for code, technical documentation and commit messages; use Conventional Commits. Communicate with the Founder in Russian.
- Keep dependencies minimal, public interfaces explicit, and behavior predictable. Do not add speculative functionality or unnecessary infrastructure.
- Protect credentials and sensitive information. Do not commit secrets, private instructions, internal records or local operational details. Inspect the exact staged changes before any authorized commit.

## Architecture and quality

- Design for TypeScript and Node.js as an embedded library with storage abstraction and an initial SQLite adapter. The public API and detailed domain model require an approved contract.
- Treat credential generation, hashing and validation, expiration, revocation, atomic quotas, concurrency, rate limits, trusted proxy boundaries and resource exhaustion as security and correctness concerns.
- Use established cryptographic primitives. Do not treat IP addresses as reliable user identities.
- Keep application business logic, application-specific authorization, data isolation and retention, and HTTP integration in the consumer application.
- Define task-appropriate acceptance criteria and report reproducible verification, limitations and unresolved risks. Functional tests alone do not establish security. Measure resource consumption before release.
- TAC is not a general-purpose identity platform, billing system, payment processor or consumer application framework. Scope expansion requires Founder approval.
