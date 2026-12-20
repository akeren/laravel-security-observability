<?php

declare(strict_types=1);

namespace Kater\SecurityObservability\Tests\Feature;

use Illuminate\Contracts\Queue\Job;
use Illuminate\Queue\Events\JobAttempted;
use Illuminate\Queue\Events\JobExceptionOccurred;
use Illuminate\Queue\Events\JobFailed;
use Illuminate\Queue\Events\JobProcessing;
use Illuminate\Queue\Jobs\SyncJob;
use Illuminate\Support\Facades\Queue;
use Kater\SecurityObservability\Context\CorrelationContext;
use Kater\SecurityObservability\Contracts\JobSubjectResolver;
use Kater\SecurityObservability\Events\Target;
use Kater\SecurityObservability\Events\Tenant;
use Kater\SecurityObservability\Queue\JobSubject;
use Kater\SecurityObservability\TelemetryState;
use Kater\SecurityObservability\Tests\Fixtures\ContextJob;
use Kater\SecurityObservability\Tests\TelemetryTestCase;
use RuntimeException;

final class JobSubjectTest extends TelemetryTestCase
{
    public function test_subject_resolver_sees_incoming_workflow_and_restores_parent(): void
    {
        $context = app(CorrelationContext::class);
        $context->start('parent', 'request');
        $resolver = new class implements JobSubjectResolver
        {
            public ?string $seen = null;

            public function resolve(Job $job): ?JobSubject
            {
                $this->seen = app(CorrelationContext::class)->snapshot()['correlation_id'];

                return null;
            }
        };
        $this->app->instance(JobSubjectResolver::class, $resolver);
        $job = new SyncJob($this->app, json_encode(['job' => ContextJob::class,
            'security_observability' => ['version' => 1, 'correlation_id' => 'child']]), 'sync', 'default');
        event(new JobProcessing('sync', $job));
        event(new JobAttempted('sync', $job));
        self::assertSame('child', $resolver->seen);
        self::assertSame('parent', $context->snapshot()['correlation_id']);
    }

    public function test_separate_jobs_and_recovery_share_subject_but_not_attempt_or_job_identity(): void
    {
        $resolver = new class implements JobSubjectResolver
        {
            public int $calls = 0;

            public function resolve(Job $job): ?JobSubject
            {
                $this->calls++;

                return new JobSubject(new Tenant('tenant', 'tenant-a'), new Target('invoice', 'invoice-1'), 'sync', 'erp');
            }
        };
        $this->app->instance(JobSubjectResolver::class, $resolver);
        for ($i = 0; $i < 2; $i++) {
            try {
                Queue::connection('sync')->push(new ContextJob(fail: true));
            } catch (RuntimeException) {
            }
        }
        Queue::connection('sync')->push(new ContextJob);
        self::assertSame(3, $resolver->calls);
        $exceptions = $this->events('queue.job.exception');
        $failed = $this->events('queue.job.failed');
        self::assertCount(2, $failed);
        foreach ($failed as $i => $event) {
            $queue = $event['attributes']['queue'];
            self::assertSame($queue['attempt_id'], $exceptions[$i]['attributes']['queue']['attempt_id']);
            self::assertSame('terminal', $queue['failure_status']);
            self::assertSame('invoice-1', $queue['subject']['record']['id']);
        }
        self::assertNotSame($failed[0]['attributes']['queue']['job_uuid'], $failed[1]['attributes']['queue']['job_uuid']);
        self::assertNotSame($failed[0]['attributes']['queue']['attempt_id'], $failed[1]['attributes']['queue']['attempt_id']);
        $success = $this->events('queue.job.processed')[0];
        self::assertSame('success', $success['outcome']);
        self::assertSame($failed[0]['attributes']['queue']['subject'], $success['attributes']['queue']['subject']);
        self::assertStringNotContainsString('synthetic-job-secret', json_encode($this->sink->events));
    }

    public function test_missing_or_failing_resolver_keeps_uncorrelated_events_and_does_not_leak_subjects(): void
    {
        Queue::connection('sync')->push(new ContextJob);
        self::assertNull($this->sink->events[0]['attributes']['queue']['subject']);
        $this->app->bind(JobSubjectResolver::class, fn () => throw new RuntimeException('secret subject'));
        Queue::connection('sync')->push(new ContextJob);
        self::assertCount(4, $this->sink->events);
        self::assertNull($this->sink->events[2]['attributes']['queue']['subject']);
        self::assertSame(1, $this->app->make(TelemetryState::class)->failures);
        self::assertFalse($this->app->make(TelemetryState::class)->suppressed());
    }

    public function test_failure_without_processing_does_not_invent_subject_or_attempt(): void
    {
        $this->app->bind(JobSubjectResolver::class, fn () => throw new RuntimeException('must not resolve'));
        $job = new SyncJob($this->app, json_encode(['displayName' => ContextJob::class, 'job' => ContextJob::class]), 'sync', 'default');
        $this->app['events']->dispatch(new JobFailed('sync', $job, new RuntimeException('secret')));
        self::assertNull($this->sink->events[0]['attributes']['queue']['subject']);
        self::assertNull($this->sink->events[0]['attributes']['queue']['attempt_id']);
        self::assertSame(0, $this->app->make(TelemetryState::class)->failures);
    }

    public function test_nested_jobs_keep_subjects_separate_and_resolver_telemetry_is_suppressed(): void
    {
        $this->app->bind(JobSubjectResolver::class, fn () => new class implements JobSubjectResolver
        {
            public function resolve(Job $job): ?JobSubject
            {
                app('events')->dispatch(new JobExceptionOccurred('sync', $job, new RuntimeException('nested-secret')));

                return new JobSubject(new Tenant('tenant', 'tenant-a'), new Target('record', $job->uuid()));
            }
        });
        Queue::connection('sync')->push(new ContextJob(nested: true));
        $processing = $this->events('queue.job.processing');
        self::assertNotSame($processing[0]['attributes']['queue']['subject'], $processing[1]['attributes']['queue']['subject']);
        self::assertSame($processing[0]['attributes']['queue']['subject'], $this->events('queue.job.processed')[0]['attributes']['queue']['subject']);
        self::assertCount(1, $this->events('queue.job.exception'));
    }

    private function events(string $name): array
    {
        return array_values(array_filter($this->sink->events, fn ($event) => $event['name'] === $name));
    }
}
