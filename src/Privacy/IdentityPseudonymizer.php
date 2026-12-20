<?php

declare(strict_types=1);

namespace Kater\SecurityObservability\Privacy;

use Illuminate\Contracts\Config\Repository;
use LogicException;

final class IdentityPseudonymizer
{
    public function __construct(private Repository $config) {}

    public function apply(array $payload): array
    {
        $settings = $this->config->get('security-observability.pseudonymization', []);
        if (! is_array($settings) || ! is_bool($settings['enabled'] ?? null)) {
            throw new LogicException('Invalid pseudonymization switch.');
        }
        if (! $settings['enabled']) {
            return $payload;
        }
        $id = $settings['key_id'] ?? null;
        $key = $settings['key'] ?? null;
        if (! is_string($id) || ! preg_match('/\A[a-zA-Z0-9_-]{1,32}\z/', $id)
            || ! is_string($key) || strlen($key) < 32) {
            throw new LogicException('Invalid pseudonymization configuration.');
        }
        $this->protect($payload, ['actor', 'target'], $key, $id);
        if (is_array($payload['attributes']['queue']['subject'] ?? null)) {
            $this->protect($payload['attributes']['queue']['subject'], ['record'], $key, $id);
        }

        return $payload;
    }

    private function protect(array &$group, array $roles, string $key, string $id): void
    {
        $tenant = $group['tenant'] ?? null;
        if ($tenant !== null && (! is_array($tenant) || ! is_string($tenant['type'] ?? null)
            || (! is_int($tenant['id'] ?? null) && ! is_string($tenant['id'] ?? null))
            || in_array($tenant['id'], ['', '[REDACTED]', '[DEPTH_LIMIT]', '[UNSUPPORTED]'], true)
            || $tenant['type'] === '[REDACTED]')) {
            foreach (['tenant', ...$roles] as $role) {
                unset($group[$role]);
            }

            return;
        }
        $scope = is_array($tenant) ? [$tenant['type'] ?? null, (string) ($tenant['id'] ?? '')] : null;
        foreach (['tenant', ...$roles] as $role) {
            $identity = $group[$role] ?? null;
            if (! is_array($identity) || ! isset($identity['id'])) {
                unset($group[$role]);

                continue;
            }
            $value = $identity['id'];
            if (in_array($value, ['[REDACTED]', '[UNSUPPORTED]', '[DEPTH_LIMIT]'], true)) {
                continue;
            }
            if ((! is_int($value) && ! is_string($value)) || $value === '' || ! is_string($identity['type'] ?? null)) {
                unset($group[$role]);

                continue;
            }
            $input = [$role === 'tenant' ? 'tenant' : 'entity', $role === 'tenant' ? null : $scope, $identity['type'], (string) $value];
            $group[$role]['id'] = $id.':'.hash_hmac('sha256', json_encode($input, JSON_THROW_ON_ERROR), $key);
        }
    }
}
