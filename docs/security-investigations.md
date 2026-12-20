# Authorization denials and recurring job failures

## Gate and policy decisions

When telemetry is enabled, `security.authorization.enabled` defaults to true. The listener observes Laravel's `GateEvaluated` event after before/after callbacks. It emits the existing `access.authorization.denied` event for denied boolean, null, or `Response` results. It covers `allows`, `denies`, `inspect`, `authorize`, and policy decisions routed through the gate. An exception produced by `authorize` is not captured a second time.

`attributes.access` contains `ability` and `source: gate_evaluated`. Actor identity comes from the evaluated user using `AuthenticationIdentityResolver`, not the ambient authenticated user. Tenant comes from `ContextResolver`. Route templates and names are included when available; URL parameters and policy arguments are not logged. Privacy rules run before persistence and projection into ECS fields.

Bind `AuthorizationTargetResolver` to map known arguments to a `Target`. The default returns null. Never serialize a model, inspect all its attributes, or include secrets in a target identifier. Use `SecurityEvents::emit(SecurityAction::AuthorizationDenied, Outcome::Failure, ...)` for custom authorization flows. Do not manually emit a second event for a gate decision already observed by the listener.

Exact ability and named-route exclusions are available under `security.authorization.excluded_abilities` and `excluded_routes`. Use them for expected UI visibility checks. Two separate gate calls are two observations; the package does not infer whether the caller attempted a protected action.

Coverage limits: inline `Gate::allowIf`/`denyIf`, policies called directly, and callbacks that throw before `GateEvaluated` is dispatched are not automatically observed. A plain HTTP 403 is not treated as a gate decision. Resolver failures degrade to unknown identity/target and increment telemetry failure health; explicit strict persistence failures still propagate as configured.

## Queue subjects

Bind `JobSubjectResolver` to provide a `JobSubject` at processing time. It receives Laravel's queue `Job` wrapper, not the deserialized application job. Resolve from explicitly supplied, trusted metadata or a bounded application lookup. The package never deserializes commands to infer subjects.

```php
use Illuminate\Contracts\Queue\Job;
use Kater\SecurityObservability\Contracts\JobSubjectResolver;
use Kater\SecurityObservability\Events\Target;
use Kater\SecurityObservability\Events\Tenant;
use Kater\SecurityObservability\Queue\JobSubject;

final class InvoiceJobSubjectResolver implements JobSubjectResolver
{
    public function resolve(Job $job): ?JobSubject
    {
        // This top-level field must be explicitly supplied by your producer.
        $metadata = $job->payload()['invoice_subject'] ?? null;
        if (! is_array($metadata)
            || ! is_string($metadata['tenant'] ?? null)
            || ! is_string($metadata['invoice'] ?? null)) {
            return null;
        }

        return new JobSubject(
            new Tenant('tenant', $metadata['tenant']),
            new Target('invoice', $metadata['invoice']),
            operation: 'sync',
            integration: 'erp',
        );
    }
}

// In your application's provider:
$this->app->bind(JobSubjectResolver::class, InvoiceJobSubjectResolver::class);
```

Treat producer metadata as untrusted unless your application's queue boundary guarantees its provenance. Tenant and record identifiers are required together. Use explicit tenant identity even in a single-tenant app, and stable operation/integration names. Applications can supply keyed pseudonyms; the package does not hash or pseudonymize these identifiers automatically. Key rotation affects historical grouping.

The subject is resolved once per attempt and reused for processing, exception, terminal-failure, and completion events, including nested synchronous jobs. Resolvers must return stable values across attempts and newly dispatched jobs for the same record. Missing/failed resolution leaves the subject null and preserves operational telemetry. Failures without a preceding processing event have no invented subject or attempt ID.

Queue attributes include `job_uuid`, `attempt_id`, and `failure_status`. `exception` means an exception was observed, not a promise that the worker will retry. `terminal` marks a final failure observation. Exception and terminal callbacks for the same attempt share an attempt ID; count that ID once. A later attempt has a new ID, while retries retain the job UUID. Successful, non-released completion supplies recovery evidence.

## Elasticsearch investigations

Mapper 1.1.0 adds explicitly indexed `kater.access` and `kater.queue` fields. Arbitrary `kater.attributes` remain unindexed. Install the updated `examples/elastic/index-template.json` for future indices and add the corresponding mappings to existing indices before enabling the new mapper; updating an index template alone does not change existing indices. The strict template rejects undeclared fields.

`examples/elastic/queries.json` now includes:

- `authorization_denials`: last five minutes grouped by tenant type/ID and actor type/ID, with event counts, target buckets, and abilities. It intentionally excludes anonymous or unscoped identities; investigate those separately using a trusted, privacy-aware network source. Shared IPs are not unique identities.
- `repeated_job_failures`: last fifteen minutes grouped by tenant type/ID, record type/ID, job class, operation, and integration. Counts distinct attempts and job UUIDs, preventing paired callbacks from doubling the attempt count. Unknown subjects and attempts are excluded.
- `job_recovery`: successful completion for an example invoice. Copy the service, environment, tenant, record, job, operation and integration from the failure bucket into the recovery filters. Replace the example timestamp with the bucket's `latest.hits.hits[0]._source["@timestamp"]` to retain subsecond precision. For missing optional labels use a must_not exists filter. A success before the last failure cannot establish recovery.

These are investigation queries, not installed alert rules. Example alert policy: at least five denied events in five minutes, or three distinct failed attempts in fifteen minutes. Tune the time windows and thresholds for the application's expected traffic. Paginate composite aggregations using `after_key`; target/ability terms are bounded lists, not exhaustive counts. Cardinality counts are approximate even with a high precision threshold; use exact deduplicated enumeration where exact thresholds are required.

Configure the consuming alert rule to suppress repeats by the full grouping tuple for a chosen cooldown (for example fifteen minutes), and close/rearm only after a later matching success or a deliberate expiry policy. These backend rules require deployment and tuning by the operator. Raw denials and failures are observations, not findings of malicious activity.

Partially redacted subject identities are not projected for grouping. Delivery replay retains event IDs; the supplied Elasticsearch transport and collector deduplicate by those IDs. No grouping key is derived from hidden raw IDs that could bypass configured redaction.

The sequence and grouping examples separate services and environments. Set distinct service and environment names in each deployment. The workflow lookup intentionally follows a correlation ID across services.
