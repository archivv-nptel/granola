# Standing Engineering & Production-Readiness Guide (`archivv-nptel/granola`)

All human contributors and autonomous agents working on `archivv-nptel/granola` MUST follow `docs/engineering/verification.md`, `docs/engineering/incidents.md`, `docs/engineering/controls.md`, `AGENTS.md`, and `CONTRIBUTING.md`:

1. **Exact 100% 4-Layer Completion**: Real ACID LMDB (`heed`) persistence + SQL/LMDB schema DDL, real `ring`/`hmac`/`sha2` cryptography, centralized fail-closed `crates/granola-auth-guard` server-side auth (never raw spoofable headers), dedicated validated REST routes + exact roadmap slug aliases, mounted interactive CRUD UI, and full positive + negative tests.
2. **Fail-Closed CI Gate**: Every PR must pass `Granola Verification Gate` (format, clippy `-D warnings`, positive/negative tests with 0 skipped, 5 OpenAPI checks, and `scripts/ci/verify-pr-evidence.mjs`).
3. **Master Tracker Protection**: Always use `Part of #6` / `Part of #7`. Never use `Closes #6`, `Fixes #6`, `Closes #7`, or `Fixes #7`.
