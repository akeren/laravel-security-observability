<?php

declare(strict_types=1);

namespace Kater\SecurityObservability\Contracts;

use Illuminate\Auth\Access\Events\GateEvaluated;
use Kater\SecurityObservability\Events\Target;

/** Opt-in mapping of known policy arguments to a safe identifier; never serialize arguments. */
interface AuthorizationTargetResolver
{
    public function resolve(GateEvaluated $event): ?Target;
}
