# Upgrade from 0.1.x to 0.2.0

This release adds automatic authorization observations and opt-in queue subjects.
Upgrade Laravel to 13.46 or later within 13.x before installing this release.
PHP requirements, outbox storage, and native schema `0.2` are unchanged.
The ECS mapper is now `1.1.0`, still targeting ECS `9.5.0`.

## Before application rollout

1. If using ECS output, install the updated `examples/elastic/index-template.json`
   for future indices. For each existing strict index, add `kater.access` and
   `kater.queue` mappings from that template through Elasticsearch's mapping API.
   Updating the template alone does not update existing indices. Alternatively,
   create a new index with the updated template and switch the destination during
   a controlled rollout. Deduplication by event ID is scoped to an index; replaying
   across different indices can produce duplicates in searches spanning both.
2. Check manually emitted `access.authorization.denied` events. Remove adapters
   duplicating observed gate decisions, or set
   `security-observability.security.authorization.enabled` to `false` before rollout.
   The listener defaults to enabled when package/security telemetry is enabled.
3. Review expected UI visibility checks and configure exact ability/named-route
   exclusions through `excluded_abilities` and `excluded_routes` under
   `security.authorization`. Separate gate calls remain separate observations.
4. Review `privacy.allowed_attribute_keys` if configured: `access` and `queue`
   must be allowed to retain the corresponding investigation metadata. Exact-path
   redaction still applies before persistence and ECS projection.

## Install and configure

Once the tag is published:

```sh
composer require kater/laravel-security-observability:^0.2
```

Merge the new `security.authorization` configuration block into any published
application configuration; do not overwrite existing configuration blindly.
Rebuild the configuration cache and restart long-lived workers through the host
application's normal deployment process. No new database migration is required.

Optionally bind `AuthorizationTargetResolver` and `JobSubjectResolver` in your
application provider. Defaults do not inspect policy arguments or infer job subjects.
See [Security investigations](security-investigations.md) for resolver examples,
coverage gaps, pseudonymization guidance, and field meanings.

## Verify and roll back

Verify one denied gate decision and one known-subject job failure/success in the
chosen sink. Check exporter backlog, failures, event counts, tenant grouping, and
expected exclusions before expanding rollout. Existing historical events do not
acquire the new metadata and cannot support record-level investigation retroactively.

The example queries are not installed alert rules. Configure thresholds, grouping,
suppression, and recovery behavior in your backend. Shared attempt IDs prevent paired
exception/final-failure callbacks from counting as separate failed attempts.

To roll back, restore the previous application artifact, Composer lockfile, and
configuration, then restart workers. Additive Elasticsearch mappings may remain.
Retain any unresolved outbox rows; do not delete telemetry as part of rollback.
