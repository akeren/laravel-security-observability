<?php

declare(strict_types=1);

namespace Kater\SecurityObservability\Queue;

use InvalidArgumentException;
use Kater\SecurityObservability\Events\Target;
use Kater\SecurityObservability\Events\Tenant;

/** Stable identifiers only; applications may supply keyed pseudonyms instead of raw IDs. */
final readonly class JobSubject
{
    public function __construct(public Tenant $tenant, public Target $record,
        public ?string $operation = null, public ?string $integration = null)
    {
        foreach ([$operation, $integration] as $value) {
            if ($value !== null && ! preg_match('/\A[a-z][a-z0-9_.-]{0,63}\z/', $value)) {
                throw new InvalidArgumentException('Job subject labels must be bounded stable names.');
            }
        }
    }

    public function toArray(): array
    {
        return ['tenant' => $this->tenant->toArray(), 'record' => $this->record->toArray(),
            'operation' => $this->operation, 'integration' => $this->integration];
    }
}
