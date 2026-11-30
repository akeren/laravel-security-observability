<?php

declare(strict_types=1);

namespace Kater\SecurityObservability\Tests\Feature;

use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Auth\Access\Events\GateEvaluated;
use Illuminate\Auth\Access\Response;
use Illuminate\Auth\GenericUser;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Route;
use Kater\SecurityObservability\Contracts\AuthorizationTargetResolver;
use Kater\SecurityObservability\Contracts\ContextResolver;
use Kater\SecurityObservability\Contracts\Event;
use Kater\SecurityObservability\Contracts\EventRecorder;
use Kater\SecurityObservability\Delivery\PersistenceFailed;
use Kater\SecurityObservability\Events\Target;
use Kater\SecurityObservability\Security\Listeners\AuthorizationEvents;
use Kater\SecurityObservability\TelemetryState;
use Kater\SecurityObservability\Tests\TelemetryTestCase;
use RuntimeException;

final class AuthorizationTelemetryTest extends TelemetryTestCase
{
    public function test_real_gate_checks_capture_final_denials_once_without_messages_or_arguments(): void
    {
        Gate::define('edit', fn (?Authenticatable $user) => false);
        Gate::define('view', fn (?Authenticatable $user) => Response::deny('secret-denial-message'));
        Gate::define('allowed', fn (?Authenticatable $user) => true);
        $user = new GenericUser(['id' => 7, 'password' => 'secret-password']);
        self::assertFalse(Gate::forUser($user)->allows('edit', ['secret-argument']));
        self::assertTrue(Gate::forUser($user)->denies('view'));
        self::assertTrue(Gate::forUser($user)->allows('allowed'));
        try {
            Gate::forUser($user)->authorize('view');
            self::fail('Expected authorization failure');
        } catch (AuthorizationException) {
        }
        self::assertCount(3, $this->sink->events);
        foreach ($this->sink->events as $event) {
            self::assertSame('access.authorization.denied', $event['name']);
            self::assertSame('failure', $event['outcome']);
            self::assertSame(7, $event['actor']['id']);
            self::assertSame('gate_evaluated', $event['attributes']['access']['source']);
            self::assertArrayNotHasKey('target', $event);
        }
        self::assertStringNotContainsString('secret-', json_encode($this->sink->events));
    }

    public function test_policy_denial_uses_explicit_safe_target_and_guest_never_inherits_ambient_actor(): void
    {
        Gate::policy(ProtectedRecord::class, RecordPolicy::class);
        $this->app->bind(AuthorizationTargetResolver::class, fn () => new class implements AuthorizationTargetResolver
        {
            public function resolve(GateEvaluated $event): ?Target
            {
                $record = $event->arguments[0] ?? null;

                return $record instanceof ProtectedRecord ? new Target('record', $record->id) : null;
            }
        });
        $this->app->bind(ContextResolver::class, fn () => new class implements ContextResolver
        {
            public function resolve(): array
            {
                return ['actor' => ['id' => 'ambient'], 'target' => ['id' => 'ambient'], 'tenant' => ['type' => 'tenant', 'id' => 'tenant-a']];
            }
        });
        self::assertFalse(Gate::forUser(null)->allows('update', new ProtectedRecord));
        $event = $this->sink->events[0];
        self::assertArrayNotHasKey('actor', $event);
        self::assertSame(['type' => 'record', 'id' => 'record-1'], $event['target']);
        self::assertSame('tenant-a', $event['tenant']['id']);
        self::assertStringNotContainsString('secret', json_encode($event));
    }

    public function test_before_and_after_overrides_are_observed_only_after_final_decision(): void
    {
        Gate::define('edit', fn (?Authenticatable $user) => null);
        Gate::after(fn (?Authenticatable $user) => true);
        self::assertTrue(Gate::allows('edit'));
        Gate::before(fn (?Authenticatable $user) => true);
        self::assertTrue(Gate::allows('unknown'));
        self::assertSame([], $this->sink->events);
    }

    public function test_null_result_is_denial_and_registration_is_idempotent(): void
    {
        $this->app->make(AuthorizationEvents::class)->register($this->app['events']);
        self::assertFalse(Gate::allows('undefined-ability'));
        self::assertCount(1, $this->sink->events);
    }

    public function test_routes_and_abilities_can_be_excluded_and_plain_403_is_not_a_gate_denial(): void
    {
        Gate::define('edit', fn (?Authenticatable $user) => false);
        Route::get('/records/{record}', fn () => Gate::authorize('edit'))->name('records.edit');
        config(['security-observability.security.authorization.excluded_routes' => ['records.edit']]);
        $this->get('/records/private-record-id')->assertForbidden();
        self::assertSame([], $this->sink->events);
        config(['security-observability.security.authorization.excluded_routes' => []]);
        $this->get('/records/private-record-id')->assertForbidden();
        self::assertCount(1, $this->sink->events);
        self::assertSame('records/{record}', $this->sink->events[0]['attributes']['http']['route']);
        self::assertStringNotContainsString('private-record-id', json_encode($this->sink->events));
        config(['security-observability.security.authorization.excluded_abilities' => ['edit']]);
        Gate::allows('edit');
        Route::get('/plain', fn () => abort(403));
        $this->get('/plain')->assertForbidden();
        self::assertCount(1, $this->sink->events);
    }

    public function test_disabled_capture_never_resolves_targets(): void
    {
        config(['security-observability.security.authorization.enabled' => false]);
        $this->app->bind(AuthorizationTargetResolver::class, fn () => throw new RuntimeException('should not resolve'));
        self::assertFalse(Gate::allows('missing'));
        self::assertSame([], $this->sink->events);
        self::assertSame(0, $this->app->make(TelemetryState::class)->failures);
    }

    public function test_resolver_recursion_and_failure_do_not_change_gate_result(): void
    {
        $this->app->bind(AuthorizationTargetResolver::class, fn () => new class implements AuthorizationTargetResolver
        {
            public function resolve(GateEvaluated $event): ?Target
            {
                Gate::allows('recursive');
                throw new RuntimeException('secret');
            }
        });
        self::assertFalse(Gate::allows('missing'));
        self::assertCount(1, $this->sink->events);
        self::assertArrayNotHasKey('target', $this->sink->events[0]);
        self::assertSame(1, $this->app->make(TelemetryState::class)->failures);
        self::assertFalse($this->app->make(TelemetryState::class)->suppressed());
    }

    public function test_recorder_failure_is_fail_open_but_explicit_strict_persistence_propagates(): void
    {
        $this->app->bind(EventRecorder::class, fn () => new class implements EventRecorder
        {
            public function record(Event $event): void
            {
                throw new RuntimeException('sink secret');
            }
        });
        self::assertFalse(Gate::allows('missing'));
        self::assertSame(1, $this->app->make(TelemetryState::class)->failures);
        $this->app->bind(EventRecorder::class, fn () => new class implements EventRecorder
        {
            public function record(Event $event): void
            {
                throw new PersistenceFailed('strict');
            }
        });
        $this->expectException(PersistenceFailed::class);
        Gate::allows('missing');
    }
}

final class ProtectedRecord
{
    public string $id = 'record-1';

    public function jsonSerialize(): never
    {
        throw new RuntimeException('secret serialization');
    }
}

final class RecordPolicy
{
    public function update(?Authenticatable $user, ProtectedRecord $record): Response
    {
        return Response::denyAsNotFound('secret policy message');
    }
}
