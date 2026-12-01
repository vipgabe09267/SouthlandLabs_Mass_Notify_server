<?php
declare(strict_types=1);

namespace FreePBX\modules;

require_once __DIR__ . '/api/sls-mass-notify/security.php';

final class SlsDesktopTransportProbe
{
    /**
     * $responses supplies independently authorized observations for the fixed path and Accept header.
     * $diagnostic receives only phase, cause, port, HTTP status and total candidate attempts.
     * Return 0 for a verified stream, 4 for verified fallback polling, 6 for a storage fault or 1 on failure.
     */
    public static function verify(array $selected, callable $responses, ?callable $diagnostic = null): int
    {
        $attempts = 0;
        foreach (['stream', 'poll'] as $phase) {
            $pollingAdvertised = false;
            $verified = false;
            $cause = 'no_qualified_route';
            $port = $status = 0;
            try {
                // The server can advertise policy, but it can never supply a request destination.
                $observations = $phase === 'stream'
                    ? $responses('/api/sipnotify/desktop/stream?stream_seconds=1', 'text/event-stream')
                    : $responses('/api/sipnotify/desktop?last_event_id=&limit=1', 'application/json');
                foreach ($observations as $response) {
                    $attempts++;
                    $port = (int)($response['port'] ?? 0);
                    $status = (int)($response['status'] ?? 0);
                    $result = self::classify($phase, $selected, $response);
                    if ($result === 'verified') {
                        $verified = true;
                    } elseif ($result === 'polling_advertised') {
                        $pollingAdvertised = true;
                    } else {
                        $cause = $result;
                        // A known SLL peer with a broken contract or a missed candidate at
                        // the overall deadline cannot be hidden by another successful peer.
                        if (in_array($cause, ['storage_unavailable', 'budget_exhausted', 'identity_mismatch',
                                              'handshake_malformed', 'polling_mismatch'], true)) {
                            if ($diagnostic !== null) { $diagnostic($phase, $cause, $port, $status, $attempts); }
                            return $cause === 'storage_unavailable' ? 6 : 1;
                        }
                    }
                }
            } catch (\Throwable $error) {
                // These are fixed messages from the authenticated local route helper.
                // Exceptions may contain private settings or request data. Never publish them.
                $cause = match ($error->getMessage()) {
                    'No independently qualified local PBX route matches this request. Credentials were not sent; run the root-assisted installation check.',
                    'The configured PBX hostname cannot establish local route authority.' => 'no_qualified_route',
                    'apache_inventory_changed' => 'authority_changed',
                    default => 'transport_unavailable',
                };
                $port = $status = 0;
                $verified = $pollingAdvertised = false;
            }
            if ($phase === 'stream' && $pollingAdvertised) { continue; }
            if ($verified) { return $phase === 'stream' ? 0 : 4; }
            if ($diagnostic !== null) { $diagnostic($phase, $cause, $port, $status, $attempts); }
            return 1;
        }
        return 1;
    }

    private static function classify(string $phase, array $selected, array $response): string
    {
        $status = (int)($response['status'] ?? 0);
        $headers = implode("\n", (array)($response['headers'] ?? []));
        $body = (string)($response['body'] ?? '');
        $jsonContent = preg_match('~^Content-Type:[ \t]*application/json(?:[ \t]*;|[ \t]*$)~im', $headers) === 1;
        if (($response['status'] ?? null) === 503 && $jsonContent) {
            try { $reply = \SLS\MassNotify\ApiSecurity::jsonObject($body, false, 16); }
            catch (\Throwable $error) { $reply = []; }
            if (($reply['ok'] ?? null) === false && ($reply['error'] ?? null) === 'rate_limit_storage_unavailable'
                && ($reply['retryable'] ?? null) === true) { return 'storage_unavailable'; }
        }
        if (($response['transport_error'] ?? null) === 'budget_exhausted') { return 'budget_exhausted'; }
        if (!$status) {
            return match ($response['transport_error'] ?? null) {
                'timeout' => 'timeout',
                'response_limit' => 'response_limit',
                default => 'connect_failed',
            };
        }
        if ($phase === 'stream' && $status === 200) {
            if (!preg_match('~^Content-Type:[ \t]*text/event-stream(?:[ \t]*;|[ \t]*$)~im', $headers)) {
                return 'content_type_mismatch';
            }
            try { $hello = self::authenticatedFrame($body); }
            catch (\Throwable $error) { return 'handshake_malformed'; }
            if ($hello === null) { return 'handshake_missing'; }
            if (($hello['ok'] ?? null) !== true || ($hello['transport'] ?? null) !== 'live_sse'
                || ($hello['protocol_version'] ?? null) !== 2 || ($hello['ack_path'] ?? null) !== '/api/sipnotify/desktop/ack') {
                return 'handshake_malformed';
            }
            return self::identityMatches($selected, $hello) ? 'verified' : 'identity_mismatch';
        }
        if ($status !== ($phase === 'stream' ? 429 : 200)) {
            if ($status >= 300 && $status < 400) { return 'redirected'; }
            return match ($status) {
                401 => 'unauthorized', 403 => 'forbidden', 404 => 'not_found', default => 'http_error',
            };
        }
        if (!$jsonContent) { return 'content_type_mismatch'; }
        if ($phase === 'poll' && !preg_match('/^Cache-Control:[^\r\n]*\bno-store\b/im', $headers)) {
            return 'cache_policy_mismatch';
        }
        try { $reply = \SLS\MassNotify\ApiSecurity::jsonObject($body, false, 16); }
        catch (\Throwable $error) { return 'invalid_json'; }
        if ($phase === 'stream') {
            $fallback = $reply['fallback'] ?? null;
            if (($reply['ok'] ?? null) === false && ($reply['error'] ?? null) === 'stream_capacity_reached'
                && is_array($fallback) && ($fallback['transport'] ?? null) === 'json_poll'
                && ($fallback['path'] ?? null) === '/api/sipnotify/desktop'
                && ($fallback['cursor_parameter'] ?? null) === 'last_event_id'
                && ($fallback['poll_interval_seconds'] ?? null) === 5) { return 'polling_advertised'; }
            return 'fallback_unavailable';
        }
        if (($reply['transport'] ?? null) !== 'json_poll') { return 'unexpected_payload'; }
        $cursor = $reply['last_event_id'] ?? null;
        if (($reply['ok'] ?? null) !== true || ($reply['cursor_parameter'] ?? null) !== 'last_event_id'
            || ($reply['poll_interval_seconds'] ?? null) !== 5 || !is_array($reply['client'] ?? null)
            || ($reply['events'] ?? null) !== [] || ($reply['count'] ?? null) !== 0
            || ($reply['has_more'] ?? null) !== false || ($reply['limit'] ?? null) !== 1
            || !is_string($cursor) || strlen($cursor) > 2048 || !preg_match('/^[^\x00-\x20\x7f]+$/D', $cursor)) {
            return 'polling_mismatch';
        }
        return self::identityMatches($selected, $reply['client']) ? 'verified' : 'identity_mismatch';
    }

    /** Read the first dispatched EventSource event. The signed server sends retry and id before event. */
    public static function authenticatedFrame(string $body): ?array
    {
        if (strlen($body) > 262144) { return null; }
        // The handshake precedes notification data and stream padding. Bound its independent parsing budget.
        $stream = str_replace(["\r\n", "\r"], "\n", substr($body, 0, 32768));
        $offset = str_starts_with($stream, "\xEF\xBB\xBF") ? 3 : 0;
        $event = '';
        $data = [];
        $bytes = 0;
        for ($lineNumber = 0; $lineNumber < 128; $lineNumber++) {
            $end = strpos($stream, "\n", $offset);
            if ($end === false) { return null; }
            $line = substr($stream, $offset, $end - $offset);
            $offset = $end + 1;
            if ($line === '') {
                if ($data) {
                    if ($event !== 'authenticated') { return null; }
                    return \SLS\MassNotify\ApiSecurity::jsonObject(implode("\n", $data), false, 16);
                }
                $event = '';
                continue;
            }
            // Comments, id, retry and extension fields carry no message identity.
            [$field, $value] = array_pad(explode(':', $line, 2), 2, '');
            if ($field !== 'data' && $field !== 'event') { continue; }
            if (str_starts_with($value, ' ')) { $value = substr($value, 1); }
            if ($field === 'event') {
                $event = $value;
            } else {
                $bytes += strlen($value) + ($data ? 1 : 0);
                if ($bytes > 8192) { throw new \UnexpectedValueException('Desktop handshake exceeds its data limit.'); }
                $data[] = $value;
            }
        }
        return null;
    }

    public static function identityMatches(array $selected, array $identity): bool
    {
        $expected = $selected['client_id'] ?? '';
        if (!is_string($expected) || ($identity['client_id'] ?? null) !== $expected) { return false; }
        if ($expected !== '') { return true; }
        // Early clients can have an explicit empty ID in their authenticated response.
        $name = $selected['name'] ?? null;
        return is_string($name) && $name !== '' && ($identity['name'] ?? null) === $name;
    }
}
