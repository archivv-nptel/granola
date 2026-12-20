# Granola Engineering Controls Inventory

## 1. In-Repo Automated Controls

| Control | Path | Enforcement |
| :--- | :--- | :--- |
| PR Evidence & Diff Validator | `scripts/ci/verify-pr-evidence.mjs` | Fail-closed check on PR template, tracker auto-close keywords, skipped tests, spoofable headers, toy hashes, and JSON test reports |
| PR Evidence Unit Tests | `scripts/ci/verify-pr-evidence.test.mjs` | Positive & negative Node test suite (`node --test`) |
| Cargo JSON Test Reporter | `scripts/ci/run-cargo-test-json.mjs` | Executes `cargo test` and emits standardized JSON report (`total/passed/failed/skipped`) |
| Two-Job CI Verification Gate | `.github/workflows/granola-verification-gate.yml` | Read-only `pull_request`, pinned SHA actions, `harden-runner`, Policy + Verification Gate jobs |
| Centralized Auth & RBAC Guard | `crates/granola-auth-guard` | Real LMDB API-key + HMAC-SHA256 / AES-256-GCM Bearer auth, tenant isolation, RBAC, `Cache-Control: no-store` |
| PR Template | `.github/pull_request_template.md` | Acceptance Evidence table, negative-case proof, 8-item checklist, `Part of #<tracker>` rule |
| Code Ownership | `CODEOWNERS` | Protects `.github/workflows/`, `scripts/ci/`, `ci/`, `docs/engineering/`, `crates/granola-auth-guard/`, `AGENTS.md`, `CONTRIBUTING.md` |

## 2. Host-Side Activation Commands

Run once locally with an authenticated `gh` CLI (zero PATs stored in repo):

```bash
bash ci/protect-main.sh archivv-nptel/granola
bash ci/install-standing-guide.sh archivv-nptel/granola
```
