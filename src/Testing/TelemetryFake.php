<?php

declare(strict_types=1);

namespace Kater\SecurityObservability\Testing;

use Kater\SecurityObservability\Contracts\EventSink;
use Kater\SecurityObservability\Events\SanitizedEvent;
use Kater\SecurityObservability\Security\SecurityAction;
use PHPUnit\Framework\Assert;

final class TelemetryFake implements EventSink
{
    private array $events = [];

    public static function fake(): self
    {
        $fake = new self;
        app()->instance(EventSink::class, $fake);

        return $fake;
    }

    public function write(SanitizedEvent $event): void
    {
        $this->events[] = $event->toArray();
    }

    public function recorded(string|SecurityAction $name, ?callable $filter = null): array
    {
        $code = $name instanceof SecurityAction ? $name->value : $name;

        return array_values(array_filter($this->events, static fn ($event) => $event['name'] === $code && ($filter === null || $filter($event))));
    }

    public function assertRecorded(string|SecurityAction $name, ?callable $filter = null): void
    {
        Assert::assertGreaterThan(0, count($this->recorded($name, $filter)), 'No matching sanitized telemetry event.');
    }

    public function assertNotRecorded(string|SecurityAction $name, ?callable $filter = null): void
    {
        Assert::assertSame(0, count($this->recorded($name, $filter)));
    }

    public function assertCount(int $expected): void
    {
        Assert::assertSame($expected, count($this->events));
    }

    public function assertSensitiveDataExcluded(string ...$values): void
    {
        Assert::assertNotEmpty($values);
        Assert::assertGreaterThan(0, count($this->events));
        $json = json_encode($this->events, JSON_THROW_ON_ERROR);
        foreach ($values as $value) {
            Assert::assertFalse($value === '' || str_contains($json, substr(json_encode($value, JSON_THROW_ON_ERROR), 1, -1)), 'Sensitive value present or empty probe.');
        }
    }
}
