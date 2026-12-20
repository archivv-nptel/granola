# Granola Engineering Standards & Autonomous Contributor Guide

This repository (`archivv-nptel/granola`) enforces a strict **4-Layer Exact 100% Production Standard** for every feature, fix, and pull request.

## Mandatory 4-Layer Production Standard

1. **Persistence & Real Storage**:
   - Every production API route MUST wire to real ACID LMDB (`heed`) storage and/or documented PostgreSQL migration schemas (`migrations/`).
   - Volatile in-memory `HashMap` / `Vec` runtime adapters inside production HTTP routes are strictly forbidden.
2. **Fail-Closed Auth, Tenant Isolation & Cryptography**:
   - Every protected route MUST authenticate via `granola-auth-guard` + `meilisearch-auth` (`AuthController`) backed by persistent LMDB API keys and membership records, plus validated `GRANOLA_SIGNING_SECRET` environment configuration.
   - Never trust raw spoofable HTTP headers (`x-tenant-id`, `x-actor-id`, `x-actor-roles`, `x-actor-permissions`).
   - Never use non-cryptographic placeholder hashes (`FNV-1a`, `MD5`) or hardcoded signing secrets in production code.
3. **Dedicated Validated API Routes & Mounted Interactive UI**:
   - Every feature MUST expose its own dedicated, strictly validated REST route plus any roadmap slug alias specified in its issue.
   - Every batch MUST mount an interactive CRUD management console in the real application router wired via authenticated `fetch()`.
4. **Verification Gate & Tracker Safety**:
   - Every PR MUST pass `cargo fmt --all -- --check`, strict `cargo clippy --all-targets -- --deny warnings -D clippy::todo`, `node --test scripts/ci/verify-pr-evidence.test.mjs`, and `node scripts/ci/run-cargo-test-json.mjs` validated by `node scripts/ci/verify-pr-evidence.mjs` with `0` failed and `0` skipped tests.
   - Never write `Closes #6`, `Fixes #6`, `Closes #7`, or `Fixes #7` on master roadmap tracker issues. Always use `Part of #6 (<FEATURE_IDs>)` or `Part of #7 (<FEATURE_IDs>)`.

See `docs/engineering/verification.md`, `docs/engineering/controls.md`, and `docs/engineering/incidents.md` for full operational policies.
