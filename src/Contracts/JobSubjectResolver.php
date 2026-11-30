<?php

declare(strict_types=1);

namespace Kater\SecurityObservability\Contracts;

use Illuminate\Contracts\Queue\Job;
use Kater\SecurityObservability\Queue\JobSubject;

/** Map explicit, trusted job metadata to safe identifiers. Do not deserialize job commands. */
interface JobSubjectResolver
{
    public function resolve(Job $job): ?JobSubject;
}
