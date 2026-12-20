<?php

declare(strict_types=1);

namespace Kater\SecurityObservability\Security;

use Illuminate\Auth\Access\Events\GateEvaluated;
use Kater\SecurityObservability\Contracts\AuthorizationTargetResolver;
use Kater\SecurityObservability\Events\Target;

final class NullAuthorizationTargetResolver implements AuthorizationTargetResolver
{
    public function resolve(GateEvaluated $event): ?Target
    {
        return null;
    }
}
