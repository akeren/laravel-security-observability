<?php

declare(strict_types=1);

namespace Kater\SecurityObservability\Tests\Feature;

use Illuminate\Contracts\Queue\Job;
use Illuminate\Support\Facades\Queue;
use InvalidArgumentException;
use Kater\SecurityObservability\Contracts\JobSubjectResolver;
use Kater\SecurityObservability\Events\SanitizedEvent;
use Kater\SecurityObservability\Events\Target;
use Kater\SecurityObservability\Events\Tenant;
use Kater\SecurityObservability\Export\Ecs\EcsMapper;
use Kater\SecurityObservability\Export\Ecs\InvestigationFields;
use Kater\SecurityObservability\Queue\JobSubject;
use Kater\SecurityObservability\Tests\Fixtures\ContextJob;
use Kater\SecurityObservability\Tests\TelemetryTestCase;

final class InvestigationFieldsTest extends TelemetryTestCase
{
    public function test_subjects_are_searchable_and_tenant_record_type_and_record_id_remain_distinct(): void
    {
        $subjects = [
            new JobSubject(new Tenant('tenant', 'a'), new Target('invoice', 1), 'sync', 'erp'),
            new JobSubject(new Tenant('tenant', 'b'), new Target('invoice', 1), 'sync', 'erp'),
            new JobSubject(new Tenant('tenant', 'a'), new Target('payment', 1), 'sync', 'erp'),
            new JobSubject(new Tenant('tenant', 'a'), new Target('invoice', 2), 'sync', 'erp'),
        ];
        $mapped = [];
        foreach ($subjects as $subject) {
            $this->bindSubject($subject);
            Queue::connection('sync')->push(new ContextJob);
            $event = $this->sink->events[array_key_last($this->sink->events)];
            $mapped[] = $this->map($event)['kater']['queue']['subject'];
        }
        self::assertCount(4, array_unique(array_map(json_encode(...), $mapped)));
        self::assertSame(['tenant_type' => 'tenant', 'tenant_id' => 'a', 'record_type' => 'invoice', 'record_id' => '1', 'operation' => 'sync', 'integration' => 'erp'], $mapped[0]);
    }

    public function test_redacted_subject_is_not_projected_and_replay_preserves_event_and_attempt_ids(): void
    {
        $this->bindSubject(new JobSubject(new Tenant('tenant', 'a'), new Target('invoice', 'private-record')));
        config(['security-observability.privacy.redact_paths' => ['/attributes/queue/subject/record/id']]);
        Queue::connection('sync')->push(new ContextJob);
        $event = $this->sink->events[0];
        $mapped = $this->map($event);
        self::assertArrayNotHasKey('subject', $mapped['kater']['queue']);
        self::assertStringNotContainsString('private-record', json_encode($mapped));
        self::assertSame(json_encode($mapped), json_encode($this->map($event)));
        self::assertSame($event['event_id'], $mapped['event']['id']);
        self::assertSame($event['attributes']['queue']['attempt_id'], $mapped['kater']['queue']['attempt_id']);
    }

    public function test_identity_limits_do_not_truncate_subject_ids_into_collisions(): void
    {
        config(['security-observability.privacy.max_string_bytes' => 16]);
        $this->bindSubject(new JobSubject(new Tenant('tenant', str_repeat('t', 200)), new Target('invoice', str_repeat('i', 200))));
        Queue::connection('sync')->push(new ContextJob);
        self::assertSame(36, strlen($this->sink->events[0]['attributes']['queue']['attempt_id']));
        self::assertSame(36, strlen($this->sink->events[0]['attributes']['queue']['job_uuid']));
        self::assertSame(str_repeat('i', 200), $this->sink->events[0]['attributes']['queue']['subject']['record']['id']);
        self::assertSame(str_repeat('t', 200), $this->sink->events[0]['attributes']['queue']['subject']['tenant']['id']);
    }

    public function test_projection_rejects_malformed_and_redacted_fields(): void
    {
        $mapper = new InvestigationFields;
        self::assertSame([], $mapper->map(['queue' => '[REDACTED]', 'access' => ['ability' => '[REDACTED]']]));
        self::assertSame([], $mapper->map(['queue' => ['job_uuid' => ['invalid']], 'access' => ['ability' => "bad\nability"]]));
        self::assertSame(['access' => ['ability' => 'edit', 'source' => 'gate_evaluated']], $mapper->map(['access' => ['ability' => 'edit', 'source' => 'gate_evaluated']]));
    }

    public function test_subject_rejects_unbounded_operation_labels(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new JobSubject(new Tenant('tenant', 'a'), new Target('invoice', 1), str_repeat('a', 65));
    }

    private function bindSubject(JobSubject $subject): void
    {
        $this->app->instance(JobSubjectResolver::class, new class($subject) implements JobSubjectResolver
        {
            public function __construct(private JobSubject $subject) {}

            public function resolve(Job $job): ?JobSubject
            {
                return $this->subject;
            }
        });
    }

    private function map(array $event): array
    {
        return (new EcsMapper)->map(new SanitizedEvent(json_encode($event, JSON_THROW_ON_ERROR)));
    }
}
