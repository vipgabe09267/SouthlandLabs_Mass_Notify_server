<?php
declare(strict_types=1);
namespace SLS\MassNotify;

/** The public page contains navigation only. Every settings request goes to FreePBX. */
final class AdminWorkspace
{
    private const CONFIG = '/etc/apache2/conf-available/sls-mass-notify.conf';
    private const ALIAS = 'AliasMatch "^/sll-admin/?$" "/var/www/html/mass-notify/index.php"';
    private const BOTH = '# SLL admin UI: both';
    private const TEMPLATE = '/etc/sls-mass-notify/admin-ui.html';
    private const TEMPLATE_SHA256 = '22feaa7b87a67f758f4858eca6e781a88f3dd869f173ab3ddb87d83f25e505b4';
    public const POLICY = '/var/lib/asterisk/SLS_Mass_Notifications_Plugin/admin-workspace.json';
    private const DEFAULTS = ['access' => 'open', 'start' => 'general', 'revision' => '0'];
    private const SECTIONS = [
        'general' => ['General settings', 'slsmassnotifyserver_other', 'M3 6h4m5 0h9M3 12h10m5 0h3M3 18h4m5 0h9M7 4h5v4H7zM13 10h5v4h-5zM7 16h5v4H7z'],
        'announce' => ['Announcements', 'slsmassnotifyserver&view=compose', 'M3 9h6l10-5v16L9 15H3zM6 15l2 6h4l-2-5M9 9v6M22 10v4'],
        'logs' => ['Notification logs', 'slsmassnotifyserver', 'M5 3h14v18H5zM9 8h6M9 12h6M9 16h3'],
        'scheduling' => ['Scheduling', 'slsmassnotifyserver_scheduling', 'M3 5h18v16H3zM7 3v4m10-4v4M3 10h18M8 14h2m4 0h2m-8 3h2'],
        'paging' => ['Dial-in paging', 'slsmassnotifyserver_paging', 'M8 3H4C1 10 14 23 21 20v-5l-5-2-2 3a16 16 0 0 1-6-6l3-2z'],
        'locations' => ['Locations and audiences', 'slsmassnotifyserver_locations', 'M20 10q0 5-8 12Q4 15 4 10a8 8 0 1 1 16 0M15 10a3 3 0 1 1-6 0 3 3 0 1 1 6 0'],
        'incidents' => ['Incidents and drills', 'slsmassnotifyserver_incidents', 'M12 3 2 20h20zM12 9v4m0 3v.5'],
        'automations' => ['Triggers and actions', 'slsmassnotifyserver_automations', 'M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM6 16v-4h12v4M12 8v4'],
        'weather' => ['Weather alerts', 'slsmassnotifyserver_nws', 'M6 16a4 4 0 1 1 0-8 6 6 0 0 1 12 0 4 4 0 1 1 0 8zM9 19l-1 2m7-2-1 2'],
        'lightning' => ['Lightning alerts', 'slsmassnotifyserver_lightning', 'M14 2 4 14h7l-1 8 10-12h-7z'],
        'operators' => ['Operator access', 'slsmassnotifyserver_operators', 'M15 8a4 4 0 1 1-8 0 4 4 0 1 1 8 0M3 20a8 6 0 0 1 16 0M17 11l2 2 3-4'],
        'enterprise' => ['Enterprise Labs', 'slsmassnotifyserver_enterprise', 'M9 3h6m-5 0v7L4 20q0 1 2 1h12q2 0 2-1l-6-10V3M8 14h8'],
        'help' => ['Help', 'slsmassnotifyserver_help', 'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M9 9a3 3 0 1 1 5 2l-2 2v1m0 3v.2'],
    ];

    private static function mode(): string
    {
        $body = @file_get_contents(self::CONFIG, false, null, 0, 16385);
        if (!is_string($body) || strlen($body) > 16384) { return 'freepbx'; }
        $lines = explode("\n", $body);
        if (!in_array(self::ALIAS, $lines, true)) { return 'freepbx'; }
        // Earlier dedicated installations have the alias alone.
        return in_array(self::BOTH, $lines, true) ? 'both' : 'dedicated';
    }

    public static function enabled(): bool
    {
        return self::mode() !== 'freepbx';
    }

    public static function dashboardEnabled(): bool
    {
        return self::mode() !== 'dedicated';
    }

    /** The optional asset is publisher-pinned data. It is never executed as PHP. */
    private static function template(): ?string
    {
        clearstatcache(true, self::TEMPLATE);
        $file = @lstat(self::TEMPLATE);
        if (!$file || $file['uid'] !== 0 || $file['gid'] !== 0 || $file['mode'] !== 0100644
            || $file['nlink'] !== 1 || $file['size'] > 14336 || realpath(self::TEMPLATE) !== self::TEMPLATE) {
            return null;
        }
        $html = @file_get_contents(self::TEMPLATE, false, null, 0, 14337);
        return is_string($html) && hash_equals(self::TEMPLATE_SHA256, hash('sha256', $html)) ? $html : null;
    }

    private static function validate(array $policy): array
    {
        if (count($policy) !== count(self::DEFAULTS)
            || !in_array($policy['access'] ?? null, ['open', 'paused'], true)
            || !is_string($policy['start'] ?? null) || !isset(self::SECTIONS[$policy['start']])
            || !is_string($policy['revision'] ?? null)
            || !preg_match('/^(?:0|[a-f0-9]{32})$/D', $policy['revision'])) {
            throw new \InvalidArgumentException('Invalid administration settings.');
        }
        return $policy;
    }

    private static function storage(): void
    {
        if (!class_exists('SlsAtomicJson', false)) { require_once __DIR__.'/bin/sls_mass_notify/sls_atomic_json.php'; }
    }

    /** Public GETs are read-only, including before an administrator has saved anything. */
    private static function preferences(): ?array
    {
        clearstatcache(true);
        $dir = dirname(self::POLICY);
        $parent = @lstat($dir);
        if (!$parent || realpath($dir) !== $dir || !is_readable($dir) || !is_executable($dir)
            || $parent['mode'] & 0022) { return null; }
        $file = @lstat(self::POLICY);
        if (!$file) {
            // Once initialized, loss of the policy must not reopen a paused page.
            return @lstat(self::POLICY.'.lock') ? null : self::DEFAULTS;
        }
        if (($file['mode'] & 0177027) !== 0100000 || $file['nlink'] !== 1 || $file['size'] > 1024
            || !in_array($file['uid'], [0, $parent['uid']], true)) { return null; }
        $raw = @file_get_contents(self::POLICY, false, null, 0, 1025);
        if (!is_string($raw) || strlen($raw) > 1024) { return null; }
        try {
            self::storage();
            return self::validate(\SlsAtomicJson::decodeObject($raw, 4));
        } catch (\Throwable $e) { return null; }
    }

    /** Carry only the two administrator choices. Installation mode and revision are local. */
    public static function backupPreferences(): ?array
    {
        $policy = self::preferences();
        if ($policy === null) {
            throw new \RuntimeException(_('Cannot read dedicated page settings. Check admin-workspace.json before backing up.'));
        }
        if ($policy === self::DEFAULTS) { return null; }
        return ['access' => $policy['access'], 'start' => $policy['start']];
    }

    public static function validateBackupPreferences($value): array
    {
        if (is_array($value) && count($value) === 2 && !array_key_exists('revision', $value)) {
            try {
                self::validate($value + ['revision' => '0']);
                return $value;
            } catch (\InvalidArgumentException $error) {
                // The archive is invalid. Never substitute an open page.
            }
        }
        throw new \RuntimeException(_('The backup contains invalid dedicated page settings.'));
    }

    public static function status(): array
    {
        $mode = self::mode();
        $status = ['mode' => $mode, 'state' => 'not_installed',
            'sections' => array_map(static fn(array $item) => $item[0], self::SECTIONS)];
        if ($mode === 'freepbx') { return $status; }
        $policy = self::template() === null ? null : self::preferences();
        $status['state'] = !$policy ? 'unavailable' : ($policy['access'] === 'paused' ? 'paused' : 'available');
        return $status + ($policy ?? []);
    }

    /** Called only after native PBX authorization and the General Settings CSRF check. */
    public static function save(array $fields): array
    {
        try {
            $next = self::validate($fields);
            if (!self::enabled() || self::template() === null || self::preferences() === null) {
                throw new \RuntimeException();
            }
            self::storage();
            return \SlsAtomicJson::transaction(self::POLICY, self::DEFAULTS, static function (array $current) use ($next) {
                self::validate($current);
                if (!hash_equals($current['revision'], $next['revision'])) {
                    return [$current, ['success'=>false, 'message'=>_('The page settings changed. Review the current values and save again.')], false];
                }
                $next['revision'] = bin2hex(random_bytes(16));
                return [$next, ['success'=>true, 'message'=>_('Dedicated page settings saved. Changes apply when the page next opens.')], true];
            }, 1024, true, true);
        } catch (\InvalidArgumentException $e) {
            return ['success'=>false, 'message'=>_('Select a valid access setting and start page.')];
        } catch (\Throwable $e) {
            return ['success'=>false, 'message'=>_('Cannot save page settings. Check the installation and the protected page settings file.')];
        }
    }

    public static function render(): void
    {
        header('Cache-Control: private, no-store');
        header('X-Content-Type-Options: nosniff');
        header('X-Frame-Options: DENY');
        header('Referrer-Policy: same-origin');
        $nonce = base64_encode(random_bytes(18));
        header("Content-Security-Policy: default-src 'none'; style-src 'nonce-$nonce'; script-src 'nonce-$nonce'; img-src 'self'; frame-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
        if (!self::enabled()) { http_response_code(404); return; }
        if (!in_array($_SERVER['REQUEST_METHOD'] ?? '', ['GET', 'HEAD'], true)) {
            header('Allow: GET, HEAD'); http_response_code(405); return;
        }
        if (!in_array(strtolower((string)($_SERVER['HTTPS'] ?? '')), ['on', '1'], true)) {
            http_response_code(403); echo 'Open SLL administration over HTTPS.'; return;
        }
        $template = self::template();
        $policy = self::preferences();
        if ($template === null || $policy === null) { http_response_code(503); return; }
        if ($policy['access'] === 'paused') {
            header('X-SLL-Admin: paused');
            http_response_code(403);
            header('Content-Type: text/html; charset=UTF-8');
            if ($_SERVER['REQUEST_METHOD'] !== 'HEAD') {
                echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
                    .'<title>SLL administration paused</title></head><body><main><h1>Dedicated page paused</h1>'
                    .'<p>A FreePBX administrator can resume access under General Settings &gt; Administration.</p></main></body></html>';
            }
            return;
        }
        $section = $_GET['section'] ?? $policy['start'];
        if (!is_string($section) || !isset(self::SECTIONS[$section]) || array_diff(array_keys($_GET), ['section'])) {
            http_response_code(404); return;
        }
        header('X-SLL-Admin: ready');
        header('Content-Type: text/html; charset=UTF-8');
        if ($_SERVER['REQUEST_METHOD'] === 'HEAD') { return; }
        [$label, $display] = self::SECTIONS[$section];
        $url = '/admin/config.php?display=' . htmlspecialchars($display, ENT_QUOTES, 'UTF-8');
        $nav = '';
        $groups = ['general'=>'Administration', 'announce'=>'Operations', 'weather'=>'Monitoring', 'operators'=>'Management'];
        foreach (self::SECTIONS as $key => [$name, , $icon]) {
            if (isset($groups[$key])) { $nav .= '<span class="group-label">'.$groups[$key].'</span>'; }
            $nav .= '<a href="/sll-admin?section='.$key.'"'.($section === $key ? ' aria-current="page"' : '').'>'
                .'<svg viewBox="0 0 24 24" aria-hidden="true"><path d="'.$icon.'"/></svg>'.$name.'</a>';
        }
        echo strtr($template, ['@@NONCE@@'=>$nonce, '@@LABEL@@'=>$label, '@@URL@@'=>$url, '@@SECTIONS@@'=>$nav]);
    }
}
