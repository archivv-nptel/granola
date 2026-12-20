# Granola Engineering Incident & Root-Cause Catalog

This catalog documents concrete systemic defects identified during the Phase 0 repository audit of `archivv-nptel/granola` and records the permanent controls preventing recurrence.

## INC-001: Raw Spoofable `X-Tenant-Id` / Actor Header Trust in Extension Routes
- **Root Cause**: Earlier standalone feature routes extracted `X-Tenant-Id` directly from incoming HTTP headers without verifying a cryptographically signed Bearer token, LMDB-backed API key, or Meilisearch `AuthController` credential.
- **Impact**: Any unauthenticated caller could spoof another tenant's `X-Tenant-Id` or actor roles, bypassing multi-tenant isolation and RBAC.
- **Permanent Control**:
  1. `crates/granola-auth-guard` enforces fail-closed server-side authentication (`401 UNAUTHENTICATED` on missing/invalid/spoofed-only headers, `403 TENANT_HEADER_MISMATCH` on header mismatch, `403 FORBIDDEN_ROLE` on empty/insufficient roles, `Cache-Control: no-store`).
  2. `scripts/ci/verify-pr-evidence.mjs` fails closed if added route handlers trust raw `x-actor-roles`, `x-actor-permissions`, or unverified `x-tenant-id` headers.

## INC-002: Flat JSON File / Volatile In-Memory Adapters Instead of ACID LMDB Storage
- **Root Cause**: Early extension adapters serialized state into ad-hoc flat JSON files or in-memory `RwLock<HashMap>` structures rather than using Meilisearch's ACID transactional LMDB (`heed`) engine with versioned schema migrations.
- **Impact**: Crash-consistency risk, lock contention, and inability to enforce atomic multi-key tenant invariants or optimistic locking safely under concurrent writes.
- **Permanent Control**: All production batch crates persist state via `heed` ACID LMDB environments with explicit schema migration DDL files and composite `(tenant_id, resource_id)` keys.

## INC-003: Missing Mounted Interactive CRUD UI for Extension Workflows
- **Root Cause**: API routes were implemented without a mounted interactive browser UI in the Meilisearch HTTP router for exercising create/read/update/delete workflows.
- **Impact**: Operators could not inspect or manage sharding, ACL bitmaps, quantization, hybrid fusion, or rerankers from the running server without external curl scripts.
- **Permanent Control**: Every 5-feature production batch mounts an interactive, authenticated HTML/JS CRUD console route under Meilisearch's router with full loading/empty/error/degraded/success states.

## INC-004: Missing Fail-Closed PR Evidence & JSON Test Report Verification Gate
- **Root Cause**: Upstream workflows lacked automated enforcement of PR evidence tables, negative-case proof, tracker auto-close protection (`Closes #6` / `Closes #7`), and zero-skip JSON test report verification.
- **Permanent Control**: `.github/workflows/granola-verification-gate.yml` + `scripts/ci/verify-pr-evidence.mjs` + `CODEOWNERS` + `ci/main-rules.json` enforce all checks fail-closed.
