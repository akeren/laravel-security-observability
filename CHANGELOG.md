# Changelog

## Unreleased

## 0.3.0 — 2026-12-20

- Add local configuration and outbox checks with `security-observability:doctor`.
- Add `TelemetryFake` assertions on sanitized events.
- Support optional keyed pseudonyms for tenant-scoped identities and queue subjects.
- See [upgrade instructions and examples](docs/releases/0.3.0.md).

## 0.2.0 — 2026-12-20

### Added

- Automatic final gate and policy denial capture using Laravel's `GateEvaluated`
  event, including non-throwing checks, safe actor/target resolution, and ability/route exclusions.
- `AuthorizationTargetResolver` for explicit mapping of policy arguments to safe identifiers.
- `JobSubjectResolver` and immutable `JobSubject` for tenant-scoped record correlation
  across retries, separately dispatched jobs, and successful recovery.
- Queue job UUID and failure-status fields, using the existing shared attempt ID
  to distinguish attempts and deduplicate exception/terminal-failure observations.
- Searchable ECS investigation fields and Elasticsearch queries for authorization
  denials, recurring job failures, and recovery.
- Regression tests for capture boundaries, resolver failures/recursion, tenant isolation,
  privacy, retries, nested jobs, discovery, and live Elasticsearch/Filebeat ingestion.

### Fixed

- Exclude redacted identities from searchable ECS identity fields.
- Activate job correlation before resolving its subject.
- Scope investigation groups by service and environment. Match recovery to the
  same job, operation and integration after its latest failure.

### Changed

- Require Laravel and Illuminate 13.46+ within 13.x for the updated CI baseline.

- ECS mapper advances from `1.0.0` to `1.1.0`; ECS remains `9.5.0` and the native
  event schema remains `0.2`. These version numbers are independent of the package version.
- Preserve bounded queue subject and correlation identifiers under restrictive
  string limits, preventing truncation from merging distinct identities.

### Upgrade notes

- Update Elasticsearch mappings before enabling mapper `1.1.0` against existing
  strict indices. Updating an index template alone does not update those indices.
- Authorization capture defaults to enabled when package/security capture is enabled.
  Disable duplicate manual adapters or set `security.authorization.enabled=false`.
- Job subjects are opt-in; bind `JobSubjectResolver` to supply trusted record metadata.
- See [the upgrade guide](docs/upgrading-0.2.md) for rollout steps and capture limitations.

## 0.1.1 — 2026-10-22

- Add architecture tests for PSR-4 declarations, dependency boundaries, immutable events,
  contract-based dependencies, and sanitized-event output contracts. Run them with
  `composer test:architecture` or as part of the full test suite and CI.

## 0.1.0 — 2026-10-22

Initial release. Hosted CI, local application integration tests, and the local
event-recording and redaction smoke test passed.

- Reject unknown delivery drivers instead of silently bypassing durable/strict capture.
- Separate export orchestration, HTTP/Elasticsearch transports, and retry policy behind contracts.
- Require `SanitizedEvent` at the sink boundary; custom sinks may retain a broader contravariant parameter.
- Support custom/decorated ECS mappers through `EcsEventMapper`.
- Validate Retry-After dates strictly and bound malformed input.
- Add PHPStan, coverage/mutation gates, and real MySQL/PostgreSQL transaction/concurrency tests.

- Add typed security events, authentication listeners, and explicit host adapters.
- Add optional durable outbox delivery, bounded retries, leases, replay, and health checks.
- Add ECS mapping and tested TLS Elasticsearch/Filebeat ingestion with synthetic SOC scenarios.
- Implement operational event recording and a dedicated JSONL logging channel.
- Add bounded privacy normalization, exact-path redaction, and attribute allowlists.
- Add inbound/outbound HTTP correlation and queue/command lifecycle isolation.
- Test retries, nested sync failures, redirect propagation, and recursion exclusions.
- Verify PHP 8.3–8.5 with Laravel 13.31.0 and 13.37.0 in the independent package.

- Add Laravel Pint formatting with the Laravel preset and enforce it in CI.

- Bootstrap `kater/laravel-security-observability`, authored by Kater Akeren.
- Add PSR-4 autoloading, automatic Laravel provider discovery, and publishable configuration.
- Provide replaceable recorder, sink, mapper, context, and redaction contracts.
- Add Testbench tests, clean-consumer discovery/config-cache verification, and CI.
- Target PHP 8.3–8.5 and Laravel 13.31+; record compatibility evidence and release limitations.
