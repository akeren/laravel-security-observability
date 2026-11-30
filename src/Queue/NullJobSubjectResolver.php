<?php

declare(strict_types=1);

namespace Kater\SecurityObservability\Queue;

use Illuminate\Contracts\Queue\Job;
use Kater\SecurityObservability\Contracts\JobSubjectResolver;

final class NullJobSubjectResolver implements JobSubjectResolver
{
    public function resolve(Job $job): ?JobSubject
    {
        return null;
    }
}
