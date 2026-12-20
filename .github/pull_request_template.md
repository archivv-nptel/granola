## Summary

<!-- Reference master tracking issues with Part of #6 or Part of #7 ONLY. NEVER use Closes/Fixes/Resolves on master tracker issues. -->
Part of #<tracker> (<FEATURE_IDs>)

## Acceptance Evidence

| Requirement / Feature | Implementation Files | Persistence & Auth Proof | Verification Command & Result |
| :--- | :--- | :--- | :--- |
| <!-- e.g. R24-F01 --> | <!-- crate, route, UI, migration --> | <!-- LMDB heed + granola-auth-guard --> | <!-- cargo test + openapi + verify-pr-evidence --> |

## Before-Fix / Negative-Case Proof

- **Unauthenticated / Spoofed Headers (`401`)**: Verified raw `X-Tenant-Id` / `X-Actor-Roles` without valid Bearer/API key returns `401` with `Cache-Control: no-store`.
- **Cross-Tenant & RBAC Enforcement (`403`)**: Verified cross-tenant access and insufficient role return `403`.
- **Optimistic Lock / Validation / Tamper (`400`/`409`/`429`)**: Verified stale version returns `409`, invalid/cyclic input returns `400`, rate limit returns `429`.

## Exact Verification Commands & Results

```bash
cargo fmt -- --check
RUSTFLAGS="-D warnings" cargo clippy --all-targets -- --deny warnings -D clippy::todo
node --test scripts/ci/verify-pr-evidence.test.mjs
node scripts/ci/verify-pr-evidence.mjs --test-report <report.json>
cargo run -p openapi-generator -- --output-dir /tmp/granola-openapi/ --check-summaries --check-descriptions --check-paths --check-docs --check-params
```

## Mandatory 8-Item Checklist

- [ ] Real ACID LMDB (`heed`) persistence + schema migration DDL (zero volatile in-memory Map runtime adapters in routes).
- [ ] Real cryptography (`ring` / `hmac` / `sha2`) with zero FNV-1a/MD5 or hardcoded production signing secrets.
- [ ] Centralized fail-closed `crates/granola-auth-guard` wired on every route (zero raw spoofable identity/role headers).
- [ ] Dedicated validated REST route per feature + exact roadmap slug aliases.
- [ ] Mounted interactive CRUD web UI with authenticated `fetch()` and loading/empty/error/degraded/success states.
- [ ] 100% passing positive and negative tests (0 failed, 0 skipped) with JSON report validated by `verify-pr-evidence.mjs`.
- [ ] All 5 `openapi-generator` checks pass (`summaries`, `descriptions`, `paths`, `docs`, `params`).
- [ ] Master tracker safety verified (`Part of #<tracker>` only; no `Closes`/`Fixes`/`Resolves` on master trackers; incomplete PRs stay in Draft).
