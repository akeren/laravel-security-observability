<?php

declare(strict_types=1);

namespace Kater\SecurityObservability\Tests\Feature;

use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Gate;
use Kater\SecurityObservability\Contracts\EventRecorder;
use Kater\SecurityObservability\Contracts\EventSink;
use Kater\SecurityObservability\Delivery\Outbox;
use Kater\SecurityObservability\Delivery\PersistenceFailed;
use Kater\SecurityObservability\Events\Actor;
use Kater\SecurityObservability\Events\OperationalEvent;
use Kater\SecurityObservability\Events\SecurityEvent;
use Kater\SecurityObservability\Events\Target;
use Kater\SecurityObservability\Events\Tenant;
use Kater\SecurityObservability\Security\SecurityAction;
use Kater\SecurityObservability\Testing\TelemetryFake;
use Kater\SecurityObservability\Tests\TelemetryTestCase;
use PHPUnit\Framework\AssertionFailedError;

final class DeveloperToolsTest extends TelemetryTestCase
{
    private function enable(): void
    {
        config(['security-observability.pseudonymization' => ['enabled' => true, 'key_id' => 'v1', 'key' => str_repeat('a', 32)]]);
    }

    public function test_fake_observes_real_gate_and_redaction(): void
    {
        $fake = TelemetryFake::fake();
        Gate::allows('unknown');
        app(EventRecorder::class)->record(new OperationalEvent('example', ['password' => 'private"value']));
        $fake->assertRecorded(SecurityAction::AuthorizationDenied, fn ($e) => $e['outcome'] === 'failure');
        $fake->assertNotRecorded('identity.session.ended');
        $fake->assertCount(2);
        $fake->assertSensitiveDataExcluded('private"value');
        self::assertSame([], $this->sink->events);
        $this->expectException(AssertionFailedError::class);
        $fake->assertSensitiveDataExcluded('unknown');
    }

    public function test_tenant_scoped_pseudonyms_preserve_cross_role_and_job_joins(): void
    {
        $this->enable();
        $fake = TelemetryFake::fake();
        foreach (['alpha', 'beta', 'alpha'] as $tenant) {
            app(EventRecorder::class)->record(new SecurityEvent('example', 'view', actor: new Actor('user', 42), target: new Target('user', '42'), tenant: new Tenant('tenant', $tenant)));
        }
        $events = $fake->recorded('example');
        $id = $events[0]['actor']['id'];
        self::assertMatchesRegularExpression('/^v1:[a-f0-9]{64}$/', $id);
        self::assertSame($id, $events[0]['target']['id']);
        self::assertSame($id, $events[2]['actor']['id']);
        self::assertNotSame($id, $events[1]['actor']['id']);
        app(EventRecorder::class)->record(new OperationalEvent('queue.job.failed', ['queue' => ['subject' => ['tenant' => ['type' => 'tenant', 'id' => 'alpha'], 'record' => ['type' => 'user', 'id' => 42]]]]));
        $subject = $fake->recorded('queue.job.failed')[0]['attributes']['queue']['subject'];
        self::assertSame($id, $subject['record']['id']);
        self::assertSame($events[0]['tenant'], $subject['tenant']);
        $fake->assertSensitiveDataExcluded('alpha', 'beta');
    }

    public function test_redacted_tenant_cannot_merge_scoped_actors(): void
    {
        $this->enable();
        config(['security-observability.privacy.redact_paths' => ['/tenant/id']]);
        app(EventRecorder::class)->record(new SecurityEvent('example', 'view', actor: new Actor('user', 42), tenant: new Tenant('tenant', 'alpha')));
        self::assertArrayNotHasKey('actor', $this->sink->events[0]);
        self::assertArrayNotHasKey('tenant', $this->sink->events[0]);
    }

    public function test_redaction_and_key_rotation(): void
    {
        $this->enable();
        config(['security-observability.privacy.redact_paths' => ['/target/id']]);
        foreach (['a', 'b'] as $key) {
            config(['security-observability.pseudonymization.key' => str_repeat($key, 32)]);
            app(EventRecorder::class)->record(new SecurityEvent('example', 'view', actor: new Actor('user', 42), target: new Target('user', 42)));
        }
        self::assertNotSame($this->sink->events[0]['actor'], $this->sink->events[1]['actor']);
        self::assertSame('[REDACTED]', $this->sink->events[0]['target']['id']);
    }

    public function test_doctor_checks_configuration_without_disclosing_values(): void
    {
        $this->artisan('security-observability:doctor')->assertSuccessful();
        $this->artisan('security-observability:doctor --strict')->assertFailed();
        $this->enable();
        config(['security-observability.pseudonymization.key' => 'secret-value', 'security-observability.format' => 'bad', 'security-observability.delivery.strict_security' => true]);
        self::assertSame(1, Artisan::call('security-observability:doctor --json'));
        $output = Artisan::output();
        self::assertStringNotContainsString('secret-value', $output);
        $checks = json_decode($output, true, flags: JSON_THROW_ON_ERROR);
        foreach (['mapper', 'pseudonymization', 'strict_security'] as $check) {
            self::assertSame('error', $checks[$check]);
        }
    }

    public function test_outbox_contains_only_transformed_ids_and_invalid_keys_fail_closed(): void
    {
        $this->enable();
        $this->app->instance(EventSink::class, app(Outbox::class));
        config(['security-observability.delivery.driver' => 'outbox', 'security-observability.delivery.strict_security' => true]);
        $this->artisan('security-observability:doctor')->assertFailed();
        (require dirname(__DIR__, 2).'/database/migrations/2026_10_18_000000_create_security_observability_outbox.php')->up();
        config(['security-observability.delivery.endpoint' => 'https://collector.example.test/events']);
        $this->artisan('security-observability:doctor')->assertSuccessful();
        $recorder = app(EventRecorder::class);
        $event = new SecurityEvent('example', 'view', actor: new Actor('user', 'raw-actor'));
        $recorder->record($event);
        $payload = app(Outbox::class)->rows()->first()->payload;
        self::assertStringNotContainsString('raw-actor', $payload);
        self::assertStringContainsString('v1:', $payload);
        config(['security-observability.pseudonymization.key' => null]);
        $this->expectException(PersistenceFailed::class);
        $recorder->record($event);
    }
}
