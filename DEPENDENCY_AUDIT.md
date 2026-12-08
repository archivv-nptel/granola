# Granola dependency audit

[VERSIONS.lock](VERSIONS.lock) records the exact upstream commits, licenses, and dashboard archive checksum.

| Path | Use | License |
| --- | --- | --- |
| [vendor/bbqueue](vendor/bbqueue) | `milli` links the local `bbqueue` 0.5.1 package. The root manifest points to the upstream library under `core/`. | [MIT](vendor/bbqueue/LICENSE-MIT) or [Apache-2.0](vendor/bbqueue/LICENSE-APACHE) |
| [vendor/mini-dashboard](vendor/mini-dashboard) | The `mini-dashboard` feature verifies and extracts the local v0.4.2 release archive during the Cargo build. | [MIT](vendor/mini-dashboard/LICENSE) |

The vendor trees are ordinary tracked files. Cargo resolves registry dependencies separately. A build with cached registry packages can check the dashboard offline:

```sh
cargo check --locked --offline -p meilisearch --no-default-features --features mini-dashboard
```

The full default feature set also builds Japanese and Korean tokenizers. Lindera fetches their dictionaries from `lindera.dev` when its dictionary cache is empty.

Community code remains covered by [LICENSE](LICENSE) and Enterprise code by [LICENSE-EE](LICENSE-EE). The default build also links LMDB, covered by [LICENSE-OPENLDAP](LICENSE-OPENLDAP).

## Runtime network access

Telemetry is disabled by default for the CLI, configuration files, and Docker image. Granola contacts `telemetry.meilisearch.com` only when telemetry is explicitly enabled with `MEILI_NO_ANALYTICS=false`, `no_analytics = false`, or `--no-analytics=false`.

| Optional integration | When network access is used |
| --- | --- |
| OpenAI | An OpenAI embedder or chat provider is configured. |
| Mistral | A chat completion endpoint such as `https://api.mistral.ai/v1` is configured. |
| Cohere | Personalization reranking is configured with an API key. |
| S3 | S3 snapshot storage is configured for a bucket and endpoint. |

Local indexing and full-text search require no external service. Other optional features, such as remote embedders, model downloads, and webhooks, can also make requests when configured.

## Release automation

The imported release asset, Git tag, Docker Hub, and APT/Homebrew publishing jobs are disabled. A push to `main` can run tests but does not create release tags or publish artifacts.
