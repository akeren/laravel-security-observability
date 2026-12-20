<?php

declare(strict_types=1);

namespace Kater\SecurityObservability\Console;

use Illuminate\Console\Command;
use Kater\SecurityObservability\Context\NullContextResolver;
use Kater\SecurityObservability\Contracts\ContextResolver;
use Kater\SecurityObservability\Contracts\DeliveryTransport;
use Kater\SecurityObservability\Contracts\EventMapper;
use Kater\SecurityObservability\Contracts\JobSubjectResolver;
use Kater\SecurityObservability\Delivery\DeliveryDriver;
use Kater\SecurityObservability\Delivery\Outbox;
use Kater\SecurityObservability\Privacy\IdentityPseudonymizer;
use Kater\SecurityObservability\Queue\NullJobSubjectResolver;
use Throwable;

final class DoctorCommand extends Command
{
    protected $signature = 'security-observability:doctor {--json} {--strict : Treat warnings as failures}';

    protected $description = 'Validate telemetry configuration and local outbox health without sending events';

    public function handle(): int
    {
        $config = $this->laravel['config'];
        $driver = DeliveryDriver::configured($config);
        $checks = [];
        foreach (['enabled', 'security.enabled', 'security.authentication.enabled', 'security.authorization.enabled', 'queue.enabled'] as $flag) {
            $value = $config->get('security-observability.'.$flag, false);
            $checks[$flag] = is_bool($value) ? ($value ? 'ok' : 'warning') : 'error';
        }
        foreach (['service', 'environment'] as $label) {
            $value = $config->get('security-observability.'.$label);
            $checks[$label] = is_string($value) && trim($value) !== '' ? 'ok' : 'error';
        }
        $checks['mapper'] = $this->check(fn () => $this->laravel->make(EventMapper::class));
        $checks['pseudonymization'] = $this->check(fn () => (new IdentityPseudonymizer($config))->apply([]));
        foreach ([ContextResolver::class => NullContextResolver::class, JobSubjectResolver::class => NullJobSubjectResolver::class] as $contract => $default) {
            $checks[class_basename($contract)] = $this->check(fn () => $this->laravel->make($contract) instanceof $default ? 'warning' : 'ok');
        }
        if ($driver === DeliveryDriver::Outbox) {
            $checks['transport'] = $this->check(fn () => $this->laravel->make(DeliveryTransport::class)->validate());
            $checks['outbox'] = $this->check(function () {
                $health = $this->laravel->make(Outbox::class)->health();

                return $health['capacity_exhausted'] || $health['quarantined'] > 0 ? 'error' : 'ok';
            });
        } else {
            $channel = $config->get('security-observability.channel');
            $checks['channel'] = is_string($channel) && is_array($config->get('logging.channels.'.$channel)) ? 'ok' : 'error';
            $checks['strict_security'] = $config->get('security-observability.delivery.strict_security') ? 'error' : 'ok';
        }
        if ($this->option('json')) {
            $this->line(json_encode($checks, JSON_THROW_ON_ERROR));
        } else {
            $this->table(['Check', 'Status'], array_map(null, array_keys($checks), array_values($checks)));
        }

        return in_array('error', $checks, true) || ($this->option('strict') && in_array('warning', $checks, true)) ? self::FAILURE : self::SUCCESS;
    }

    private function check(callable $probe): string
    {
        try {
            return $probe() === 'warning' ? 'warning' : 'ok';
        } catch (Throwable) {
            return 'error';
        }
    }
}
