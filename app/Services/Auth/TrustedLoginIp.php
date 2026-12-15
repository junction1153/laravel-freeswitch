<?php

namespace App\Services\Auth;

use App\Models\DefaultSettings;
use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Symfony\Component\HttpFoundation\IpUtils;

final class TrustedLoginIp
{
    public function allows(Request $request, User $user): bool
    {
        // Direct connections only. The web server must pass the unmodified peer address.
        $ip = $request->server('REMOTE_ADDR');
        if (! is_string($ip) || ! filter_var($ip, FILTER_VALIDATE_IP)
            || $request->isFromTrustedProxy() || $request->ip() !== $ip
            || IpUtils::checkIp($ip, ['127.0.0.0/8', '::1', '0.0.0.0', '::'])) {
            return false;
        }

        // Client-supplied forwarding headers can only disqualify a request.
        foreach (['Forwarded', 'X-Forwarded-For', 'X-Real-IP', 'CF-Connecting-IP', 'True-Client-IP', 'X-Client-IP'] as $header) {
            if ($request->headers->has($header)) {
                return false;
            }
        }

        // Read global settings on each challenge so revocations take effect at the next login.
        $entries = DefaultSettings::query()
            ->where('default_setting_category', 'authentication')
            ->where('default_setting_subcategory', 'trusted_login_ips')
            ->where('default_setting_name', 'array')
            ->where('default_setting_enabled', true)
            ->pluck('default_setting_value');

        $matched = false;
        foreach ($entries as $value) {
            $entry = trim((string) $value);
            if (! $this->validEntry($entry)) {
                return false;
            }
            $matched = $matched || IpUtils::checkIp($ip, $entry);
        }

        if (! $matched || ! $user->domain_uuid) {
            return false;
        }

        Log::notice('Web login skipped 2FA for trusted IP', [
            'user_uuid' => $user->getKey(),
            'domain_uuid' => $user->domain_uuid,
            'ip' => $ip,
        ]);

        return true;
    }

    private function validEntry(string $entry): bool
    {
        [$address, $prefix] = array_pad(explode('/', $entry, 2), 2, null);
        if (! filter_var($address, FILTER_VALIDATE_IP)) {
            return false;
        }

        // Exclude /0, non-integer masks and invalid prefix lengths for each address family.
        return $prefix === null || (preg_match('/^[1-9][0-9]{0,2}$/D', $prefix)
            && (int) $prefix <= (str_contains($address, ':') ? 128 : 32));
    }
}
