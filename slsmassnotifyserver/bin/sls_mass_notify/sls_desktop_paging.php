<?php
declare(strict_types=1);

namespace SLS\MassNotify;

/**
 * One-way live audio, outside the web root, delivery journal and backups.
 * The originating AGI holds the metadata lock. The caller-only ready handler
 * uses its existing private owner nonce to locate the reserved capture.
 */
final class DesktopPaging
{
    public const BYTES_PER_SECOND = 32000; // Asterisk sln16, mono, signed 16-bit little endian.
    public const WINDOW_SECONDS = 8;
    public const TAIL_SECONDS = 12;
    private const MAX_ACTIVE = 4;
    private const MAX_FILES = 48;
    private const PRESENCE = '/var/lib/asterisk/SLS_Mass_Notifications_Plugin/desktop-last-seen.json';

    private string $directory;
    private string $presence;
    private string $id = '';
    private $lease = null;

    public function __construct(?string $directory = null, string $presence = self::PRESENCE)
    {
        $this->directory = $directory ?? '/dev/shm/sll-desktop-pages-' . posix_geteuid();
        $this->presence = $presence;
    }

    public static function pageId(string $owner): string
    {
        if (!preg_match('/^[a-f0-9]{32}$/D', $owner)) { throw new \InvalidArgumentException('Invalid page owner.'); }
        return substr(hash('sha256', "desktop-page-1\0" . $owner), 0, 32);
    }

    private function privateDirectory(bool $create = false): bool
    {
        $path = $this->directory;
        clearstatcache(true, $path);
        if ($create && !is_dir($path)) { @mkdir($path, 0700); }
        $stat = @lstat($path);
        return $stat && ($stat['mode'] & 0170777) === 0040700 && $stat['uid'] === posix_geteuid()
            && realpath($path) === $path;
    }

    private static function openFile(string $path)
    {
        clearstatcache(true, $path);
        $stat = @lstat($path);
        if (!$stat || ($stat['mode'] & 0170000) !== 0100000 || $stat['nlink'] !== 1
            || $stat['uid'] !== posix_geteuid() || realpath($path) !== $path) { return null; }
        $handle = @fopen($path, 'rb');
        if (!$handle) { return null; }
        $actual = fstat($handle);
        if (!$actual || $actual['dev'] !== $stat['dev'] || $actual['ino'] !== $stat['ino']
            || $actual['nlink'] !== 1) { fclose($handle); return null; }
        return $handle;
    }

    private static function json($handle, int $limit): array
    {
        $raw = stream_get_contents($handle, $limit + 1);
        if (!is_string($raw) || strlen($raw) > $limit) { return []; }
        $data = json_decode($raw, true, 12);
        return is_array($data) ? $data : [];
    }

    private static function audience(array $settings, string $groupId): ?array
    {
        $paging = $settings['live_paging'] ?? [];
        if (($settings['runtime_enabled'] ?? true) !== true || ($paging['enabled'] ?? '0') !== '1') { return null; }
        $group = null;
        foreach ($paging['groups'] ?? [] as $row) {
            if (($row['group_id'] ?? '') !== $groupId) { continue; }
            if ($group !== null) { return null; }
            $group = $row;
        }
        $ids = $group['desktop_client_ids'] ?? [];
        if (!$ids || !is_array($ids) || !array_is_list($ids) || count($ids) > 1000) { return null; }
        $members = [];
        foreach ($ids as $id) {
            if (!is_string($id) || !preg_match('/^[a-z0-9_-]{1,32}$/D', $id) || isset($members[$id])) { return null; }
            $members[$id] = '';
        }
        foreach ($settings['desktop_clients'] ?? [] as $client) {
            $id = $client['client_id'] ?? '';
            if (!is_string($id) || !isset($members[$id])) { continue; }
            if ($members[$id] !== '' || empty($client['enabled']) || !is_string($client['username'] ?? null)) { return null; }
            $members[$id] = $client['username'];
        }
        if (in_array('', $members, true)) { return null; }
        return ['group'=>$group, 'members'=>$members, 'revision'=>hash('sha256',
            json_encode([$paging, $members], JSON_THROW_ON_ERROR))];
    }

    /** An authenticated capability report is an admission hint, never proof of playback. */
    public function listening(array $settings, string $groupId, ?int $now = null): bool
    {
        $now ??= time();
        $audience = self::audience($settings, $groupId);
        if (!$audience || !($handle = self::openFile($this->presence))) { return false; }
        try { $seen = self::json($handle, 1048576); }
        finally { fclose($handle); }
        foreach ($audience['members'] as $id=>$name) {
            $row = $seen[$name] ?? [];
            $report = $row['client_report'] ?? [];
            if (($row['client_id'] ?? null) !== (string)$id || ($report['live_paging'] ?? null) !== 1) { continue; }
            $date = $report['reported_at'] ?? null;
            $at = is_string($date) ? strtotime($date) : false;
            if ($at !== false && $at <= $now && $at >= $now - 45) { return true; }
        }
        return false;
    }

    /** A bounded directory scan never falls back to a history or recording search. */
    private function ids(bool $includeFragments = false): array
    {
        $dir = @opendir($this->directory);
        if (!$dir) { return []; }
        $ids = []; $count = 0;
        try {
            while (($file = readdir($dir)) !== false) {
                if ($file === '.' || $file === '..') { continue; }
                if (++$count > self::MAX_FILES) { throw new \RuntimeException('desktop_page_capacity'); }
                if (preg_match('/^([a-f0-9]{32})\.(json|done|sln16)$/D', $file, $m)
                    && ($includeFragments || $m[2] === 'json')) { $ids[$m[1]] = $m[1]; }
            }
        } finally { closedir($dir); }
        return $ids;
    }

    private function state(string $id, int $now, bool $maintenance = false): ?array
    {
        $base = $this->directory . '/' . $id;
        $lease = self::openFile($base . '.json');
        if (!$lease) { return null; }
        try {
            $meta = self::json($lease, 65536);
            $free = flock($lease, LOCK_SH | LOCK_NB, $blocked);
            if (!$free && !$blocked) { return null; }
        } finally { fclose($lease); }
        $until = $meta['deadline'] ?? null;
        $started = $meta['started'] ?? null;
        if (!is_int($started) || $started > $now || !is_int($until) || $until <= $started
            || $until - $started > 1800 || $now >= $until + self::TAIL_SECONDS
            || !is_string($meta['group'] ?? null) || !is_array($meta['clients'] ?? null)
            || !is_string($meta['revision'] ?? null)) { return null; }
        $ended = null;
        if ($free) {
            // An interrupted AGI without a finish record cannot stay on air.
            $end = self::openFile($base . '.done');
            if (!$end) { return null; }
            try { $ended = self::json($end, 64)['at'] ?? null; }
            finally { fclose($end); }
            if (!is_int($ended) || $ended < $started || $ended > $now || $now >= $ended + self::TAIL_SECONDS) { return null; }
        } elseif ($now >= $until && !$maintenance) { return null; }
        $meta['ended'] = $ended;
        return $meta;
    }

    /** Serialize admission and cleanup only. Audio readers never wait on the page owner. */
    private function locked(bool $create, callable $action): bool
    {
        if (!$this->privateDirectory($create)) { return false; }
        $directory = @fopen($this->directory, 'r');
        if (!$directory) { return false; }
        try {
            if (!flock($directory, LOCK_EX | LOCK_NB)) { return false; }
            return $action();
        } finally { fclose($directory); }
    }

    private function remaining(int $now): array
    {
        $current = [];
        // A caller can still be closing MixMonitor at the deadline. Keep the
        // reservation until finish() can publish its tail, without extending
        // the time readers may listen. Also reap interrupted close markers.
        foreach ($this->ids(true) as $id) {
            $row = $this->state($id, $now, true);
            if ($row) { $current[$id] = $row; continue; }
            $base = $this->directory . '/' . $id;
            foreach (['.sln16','.done','.json'] as $suffix) { @unlink($base . $suffix); }
        }
        return $current;
    }

    public function sweep(?int $now = null): void
    {
        $this->locked(false, function () use ($now): bool {
            $this->remaining($now ?? time());
            return true;
        });
    }

    public function reserve(array $settings, string $groupId, string $owner, int $deadline, ?int $now = null): bool
    {
        $now ??= time();
        $audience = self::audience($settings, $groupId);
        if ($this->lease || !$audience || $deadline <= $now || $deadline > $now + 1800) { return false; }
        $id = self::pageId($owner);
        return $this->locked(true, function () use ($now,$deadline,$id,$audience,$groupId): bool {
            $current = $this->remaining($now);
            if (isset($current[$id]) || count($current) >= intdiv(self::MAX_FILES, 3)) { return false; }
            $clients = array_keys($audience['members']);
            $active = 0;
            $seconds = $deadline - $now;
            foreach ($current as $prior) {
                if ($prior['ended'] !== null) { continue; }
                if (array_intersect($clients, $prior['clients'])) { return false; }
                $seconds += max(0, $prior['deadline'] - $now);
                $active++;
            }
            if ($active >= self::MAX_ACTIVE || @disk_free_space($this->directory) < 4194304 + self::BYTES_PER_SECOND * $seconds) {
                return false;
            }
            $payload = json_encode(['started'=>$now, 'deadline'=>$deadline, 'group'=>$groupId,
                'clients'=>$clients, 'revision'=>$audience['revision']], JSON_THROW_ON_ERROR);
            $path = $this->directory . '/' . $id . '.json';
            $lease = @fopen($path, 'x+b');
            if (!$lease) { return false; }
            if (!flock($lease, LOCK_EX | LOCK_NB) || fwrite($lease,$payload) !== strlen($payload) || !fflush($lease)) {
                fclose($lease); @unlink($path); return false;
            }
            $this->lease = $lease;
            $this->id = $id;
            return true;
        });
    }

    public function captured(): bool
    {
        if (!$this->lease || !($handle = self::openFile($this->directory . '/' . $this->id . '.sln16'))) { return false; }
        try { return (fstat($handle)['size'] ?? 0) >= 2; }
        finally { fclose($handle); }
    }

    public function finish(?int $now = null): void
    {
        if (!$this->lease) { return; }
        $base = $this->directory . '/' . $this->id;
        try {
            $handle = @fopen($base . '.done', 'xb');
            if ($handle) {
                try { fwrite($handle, json_encode(['at'=>$now ?? time()],JSON_THROW_ON_ERROR)); }
                finally { fclose($handle); }
            }
        } finally {
            fclose($this->lease);
            $this->lease = null;
            $this->id = '';
        }
    }

    /** Only the ready handler obtains the absolute path. No name comes from the caller. */
    public function capturePath(array $settings, string $groupId, string $owner, ?int $now = null): ?string
    {
        if (!$this->privateDirectory()) { return null; }
        $id = self::pageId($owner);
        $meta = $this->state($id,$now ?? time());
        if (!$meta || $meta['ended'] !== null || $meta['group'] !== $groupId) { return null; }
        $audience = self::audience($settings,$groupId);
        if (!$audience || !hash_equals($meta['revision'],$audience['revision'])) { return null; }
        $path = $this->directory . '/' . $id . '.sln16';
        clearstatcache(true,$path);
        return @lstat($path) === false ? $path : null;
    }

    private function authorized(array $settings, array $client, string $id, int $now): ?array
    {
        $meta = $this->state($id,$now);
        if (!$meta) { return null; }
        $audience = self::audience($settings,$meta['group']);
        $member = $client['client_id'] ?? '';
        if (!$audience || !is_string($member) || !isset($audience['members'][$member])
            || $audience['members'][$member] !== ($client['username'] ?? null)
            || !hash_equals($meta['revision'],$audience['revision'])) { return null; }
        $meta['title'] = $audience['group']['name'];
        $meta['message'] = $audience['group']['text_message'] ?? 'Live page in progress.';
        return $meta;
    }

    public function discover(array $settings, array $client, ?int $now = null): array
    {
        $now ??= time();
        if (!$this->privateDirectory()) { return []; }
        $pages = [];
        foreach ($this->ids() as $id) {
            $meta = $this->authorized($settings,$client,$id,$now);
            if (!$meta) { continue; }
            $handle = self::openFile($this->directory . '/' . $id . '.sln16');
            if (!$handle) { continue; }
            try { $size = fstat($handle)['size'] ?? 0; }
            finally { fclose($handle); }
            if ($size < 2) { continue; }
            $pages[] = [
                'page_id'=>$id, 'title'=>$meta['title'], 'message'=>$meta['message'],
                'started_at'=>gmdate('c',$meta['started']),
                'expires_at'=>gmdate('c',min($meta['ended'] ?? $meta['deadline'],$meta['deadline']) + self::TAIL_SECONDS),
                'ended'=>$meta['ended'] !== null,
            ];
        }
        usort($pages,static fn($a,$b) => [$a['started_at'],$a['page_id']] <=> [$b['started_at'],$b['page_id']]);
        return $pages;
    }

    public function read(array $settings, array $client, string $id, int $offset, ?int $now = null): ?array
    {
        $now ??= time();
        if (!preg_match('/^[a-f0-9]{32}$/D',$id) || $offset < 0 || $offset % 2 || !$this->privateDirectory()) { return null; }
        $meta = $this->authorized($settings,$client,$id,$now);
        if (!$meta) { return null; }
        $handle = self::openFile($this->directory . '/' . $id . '.sln16');
        if (!$handle) { return null; }
        try {
            $size = (fstat($handle)['size'] ?? 0) & ~1;
            if ($size < 2 || $size > 1802 * self::BYTES_PER_SECOND || $offset > $size) { return null; }
            $start = max($offset,$size - self::WINDOW_SECONDS * self::BYTES_PER_SECOND);
            if (fseek($handle,$start) !== 0) { return null; }
            $pcm = $size === $start ? '' : stream_get_contents($handle,$size - $start);
            if (!is_string($pcm) || strlen($pcm) !== $size - $start) { return null; }
            return ['page_id'=>$id,'offset'=>$start,'next_offset'=>$size,'discontinuity'=>$start !== $offset,
                'ended'=>$meta['ended'] !== null && $now >= $meta['ended'] + 1,
                'pcm_base64'=>base64_encode($pcm)];
        } finally { fclose($handle); }
    }
}
