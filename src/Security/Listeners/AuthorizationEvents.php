<?php

declare(strict_types=1);

namespace Kater\SecurityObservability\Security\Listeners;

use Illuminate\Auth\Access\Events\GateEvaluated;
use Illuminate\Auth\Access\Response;
use Illuminate\Container\Container;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Http\Request;
use Kater\SecurityObservability\Contracts\AuthenticationIdentityResolver;
use Kater\SecurityObservability\Contracts\AuthorizationTargetResolver;
use Kater\SecurityObservability\Contracts\ContextResolver;
use Kater\SecurityObservability\Contracts\EventRecorder;
use Kater\SecurityObservability\Delivery\PersistenceFailed;
use Kater\SecurityObservability\Events\ContextualEvent;
use Kater\SecurityObservability\Events\Outcome;
use Kater\SecurityObservability\Events\SecurityEvent;
use Kater\SecurityObservability\Events\Severity;
use Kater\SecurityObservability\Security\SecurityAction;
use Kater\SecurityObservability\TelemetryState;
use Throwable;

/** Observes final decisions; never registers exception handlers or changes gate results. */
final class AuthorizationEvents
{
    private bool $registered = false;

    public function __construct(private Container $app, private Repository $config, private TelemetryState $state) {}

    public function register(Dispatcher $events): void
    {
        if (! $this->registered) {
            $this->registered = true;
            $events->listen(GateEvaluated::class, $this->handle(...));
        }
    }

    public function handle(GateEvaluated $event): void
    {
        if (! $this->config->get('security-observability.enabled')
            || ! $this->config->get('security-observability.security.enabled')
            || ! $this->config->get('security-observability.security.authorization.enabled')
            || $this->state->suppressed()
            || ($event->result instanceof Response ? $event->result->allowed() : (bool) $event->result)) {
            return;
        }

        $this->state->enter();
        try {
            $request = $this->app->bound('request') ? $this->app->make('request') : null;
            $route = $request instanceof Request ? $request->route() : null;
            $routeName = is_object($route) ? $route->getName() : null;
            if (in_array($event->ability, $this->config->get('security-observability.security.authorization.excluded_abilities', []), true)
                || ($routeName !== null && in_array($routeName, $this->config->get('security-observability.security.authorization.excluded_routes', []), true))) {
                return;
            }
            $actor = $this->resolve(fn () => $event->user instanceof Authenticatable
                ? $this->app->make(AuthenticationIdentityResolver::class)->resolve($event->user) : null);
            $target = $this->resolve(fn () => $this->app->make(AuthorizationTargetResolver::class)->resolve($event));
            // Never inherit an unrelated ambient actor or target (e.g. Gate::forUser).
            $context = $this->resolve(fn () => array_intersect_key($this->app->make(ContextResolver::class)->resolve(), ['tenant' => true])) ?? [];
            $attributes = ['access' => ['ability' => $event->ability, 'source' => 'gate_evaluated']];
            if (is_object($route)) {
                $attributes['http'] = ['route' => $route->uri(), 'route_name' => $routeName];
            }
            $captured = new ContextualEvent(new SecurityEvent(SecurityAction::AuthorizationDenied->value,
                'deny', Outcome::Failure, Severity::Warning, $actor, $target, attributes: $attributes), $context);
        } catch (Throwable) {
            $this->state->failures++;

            return;
        } finally {
            $this->state->leave();
        }
        try {
            $this->app->make(EventRecorder::class)->record($captured);
        } catch (PersistenceFailed $error) {
            throw $error;
        } catch (Throwable) {
            $this->state->failures++;
        }
    }

    private function resolve(callable $resolver): mixed
    {
        try {
            return $resolver();
        } catch (Throwable) {
            $this->state->failures++;

            return null;
        }
    }
}
