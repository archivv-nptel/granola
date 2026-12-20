# Granola Engineering Verification & 4-Layer Production Standard

This document defines the mandatory local and CI verification baseline for `archivv-nptel/granola` (`R24`). Every pull request and batch branch MUST pass 100% of these checks with zero errors, zero warnings, and zero skipped tests.

## 1. Mandatory 4-Layer Production Completion Checklist

A feature is **not** complete until all four vertical layers are implemented, wired, and verified:

1. **Layer 1 — Real Persistence & Schema Migrations**:
   - Real ACID LMDB (`heed`) storage with explicit versioned databases and companion SQL/LMDB schema DDL migrations (`migrations/<ts>_<name>.sql` with `IF NOT EXISTS`).
   - Composite tenant-scoped keys (`<tenant_id>:<resource_id>`).
   - **Forbidden**: volatile in-memory `HashMap` / `Vec` runtime adapters inside production Actix-web routes.
2. **Layer 2 — Domain Logic, Real Cryptography & Resilience**:
   - Real standard cryptography ONLY: `hmac` (HMAC-SHA256), `sha2` (SHA-256), `ring` (AES-256-GCM AEAD + constant-time `verify_slices_are_equal`).
   - **Forbidden**: FNV-1a, MD5, toy hashes, or plaintext signing secret exposure.
   - Strict per-tenant isolation, per-tenant degraded-mode sets & sliding-window circuit breakers (5 failures / 30s), adaptive per-tenant token-bucket rate limiters (`429`), `Idempotency-Key` deduplication, optimistic locking (`expected_version` -> `409 Conflict`), immutable usage ledgers (deletes never refund consumed quota), cascading deletes preventing resurrection, Kahn topological DAG cycle validation (`400`), and CloudEvents 1.0 envelopes.
3. **Layer 3 — Fail-Closed Server-Side Auth & Dedicated Validated REST Routes**:
   - Every route MUST authenticate through `crates/granola-auth-guard` wired to the real LMDB API-key/membership store and `meilisearch-auth::AuthController` plus validated `GRANOLA_SIGNING_SECRET` environment configuration.
   - **Forbidden**: trusting raw spoofable headers (`X-Tenant-Id`, `X-Actor-Id`, `X-Actor-Roles`, `X-Actor-Permissions`) or hardcoded fallback secrets.
   - Dedicated validated REST route per feature PLUS exact roadmap slug aliases.
   - Strict HTTP status enforcement: `400`, `401`, `403`, `409`, `429`, `200`/`201`, with `Cache-Control: no-store`.
4. **Layer 4 — Mounted Interactive CRUD UI & Positive/Negative Regression Tests**:
   - Interactive HTML/JS CRUD console mounted inside Meilisearch's real router (`crates/meilisearch/src/routes/`) wired via authenticated `fetch()` with loading, empty, error, degraded, and success states.
   - Positive AND negative regression tests covering LMDB persistence across restarts, auth fail-closed (`401`/`403`), cross-tenant isolation, optimistic locking (`409`), rate limiting (`429`), and tamper detection.

## 2. Exact Baseline Verification Commands

```bash
cargo fmt -- --check
RUSTFLAGS="-D warnings" cargo clippy -p granola-auth-guard --all-targets -- --deny warnings -D clippy::todo
node --test scripts/ci/verify-pr-evidence.test.mjs
node scripts/ci/run-cargo-test-json.mjs --output /tmp/granola-test-report.json -- -p granola-auth-guard
node scripts/ci/verify-pr-evidence.mjs --test-report /tmp/granola-test-report.json
cargo run -p openapi-generator -- --output-dir /tmp/granola-openapi/ \
  --check-summaries --check-descriptions --check-paths --check-docs --check-params
```

## 3. Master Tracker Safety Rule

Never write `Closes #6`, `Fixes #6`, `Resolves #6`, `Closes #7`, `Fixes #7`, or `Resolves #7` in commits or PR bodies. Always reference master tracking issues using:

```text
Part of #6 (R24-F01..R24-F05)
Part of #7 (R24-F41..R24-F45)
```
