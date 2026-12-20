# Compatibility

| Component | Supported or tested versions |
| --- | --- |
| PHP | 8.3, 8.4, 8.5 |
| Laravel | 13.46.0 through 13.x |
| Testbench | 11.x, development only |
| PHPUnit | 12.x, development only |
| Pint | 1.32+, development only |
| ECS | 9.5.0, mapper version 1.1.0 |
| Elasticsearch / Filebeat example | 9.5.5 |

For the earlier 0.1.x release, the local PHP/framework matrix passed on PHP 8.3–8.5 with Laravel 13.31.0
and 13.37.0. TLS Elasticsearch/Filebeat ingestion and synthetic investigation
scenarios were verified separately. CI repeats the minimum/latest framework
matrix and the Elastic integration.

Local host adoption was verified on 2026-10-21 with PHP 8.3.35 and Laravel
13.31.0: 78 focused regression tests passed, followed by 23 passing HTTP tests
after the final correlation adjustment. Cached-configuration rollout and rollback
also passed. These results are not production-canary or performance evidence.

Concurrent Octane/Fiber execution and automatic OpenTelemetry context lookup
are not supported. No latency or throughput budget is claimed.

Before publication, run the hosted CI matrix and dependency audit, confirm the
repository/package name, and complete the production
canary. A clean package audit does not establish that a consuming application's
other dependencies are free of advisories.

## 0.2.0 validation

The new features were checked locally on PHP 8.5.8 with Laravel 13.38.0:

- Architecture/unit/feature suite: 186 tests, 3,424 assertions passed.
- Pint, PHPStan level 5, Composer validation, and clean-consumer package discovery passed.
- Live Elasticsearch/Filebeat 9.5.5 integration: 291 assertions passed, including
  direct and collector ingestion, denial and job-subject queries, tenant separation,
  duplicate delivery, and outage recovery. Disposable containers/volumes were cleaned up.

The full PHP/framework CI matrix, coverage/mutation gates, and MySQL/PostgreSQL jobs
must pass for the release commit. Local coverage was not measured because the PHP
runtime lacked a coverage driver. Earlier matrix results are not evidence that
this release has passed every supported combination.

CI resolves the lowest Laravel version permitted by Composer advisory policy, then installs current dependencies compatible with that framework version.
