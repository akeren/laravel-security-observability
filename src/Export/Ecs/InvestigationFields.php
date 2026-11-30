<?php

declare(strict_types=1);

namespace Kater\SecurityObservability\Export\Ecs;

/** Explicit, searchable projections from already-redacted attributes; no dynamic indexing. */
final class InvestigationFields
{
    public function map(array $attributes): array
    {
        $result = [];
        $access = $attributes['access'] ?? null;
        if (is_array($access)) {
            foreach (['ability', 'source'] as $key) {
                if ($this->keyword($access[$key] ?? null) !== null) {
                    $result['access'][$key] = $this->keyword($access[$key]);
                }
            }
        }
        $queue = $attributes['queue'] ?? null;
        if (! is_array($queue)) {
            return $result;
        }
        foreach (['job_uuid', 'attempt_id', 'job_name', 'failure_status'] as $key) {
            if ($this->keyword($queue[$key] ?? null) !== null) {
                $result['queue'][$key] = $this->keyword($queue[$key]);
            }
        }
        $subject = $queue['subject'] ?? null;
        if (! is_array($subject)) {
            return $result;
        }
        $identity = [];
        foreach (['tenant', 'record'] as $kind) {
            foreach (['type', 'id'] as $key) {
                $value = is_array($subject[$kind] ?? null) ? $this->keyword($subject[$kind][$key] ?? null) : null;
                if ($value === null) {
                    return $result; // Never group partially redacted subjects together.
                }
                $identity[$kind.'_'.$key] = $value;
            }
        }
        foreach (['operation', 'integration'] as $key) {
            if ($this->keyword($subject[$key] ?? null) !== null) {
                $identity[$key] = $this->keyword($subject[$key]);
            }
        }
        $result['queue']['subject'] = $identity;

        return $result;
    }

    private function keyword(mixed $value): ?string
    {
        if (! is_string($value) && ! is_int($value)) {
            return null;
        }
        $value = (string) $value;

        return $value !== '' && strlen($value) <= 256 && preg_match('//u', $value) === 1
            && ! preg_match('/[\x00-\x1f\x7f]/', $value)
            && ! in_array($value, ['[REDACTED]', '[DEPTH_LIMIT]', '[UNSUPPORTED]'], true) ? $value : null;
    }
}
