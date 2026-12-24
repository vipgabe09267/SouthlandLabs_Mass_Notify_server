<?php
namespace FreePBX\modules;

/** Read-only local Apache probes. Never resolve a public address or follow redirects. */
final class SlsLocalWebProbe
{
	private const CURRENT_DESKTOP_INDEX_SHA256 = 'b04edf1c50f936015f2f720c5d3a180aa52fd94ed24b35e52f8767440d185e31';
	private const CURRENT_CONTROL_INDEX_SHA256 = '5e274aa7f3bded3b97c5b839ae1bca91b48424e52d00fd3c302dffd4b213bb12';

	public static function mediaAccess(array $settings, ?iterable $observations = null): array
	{
		require_once __DIR__.'/api/sls-mass-notify/media-policy.php';
		try { \SLS\MassNotify\MediaAccess::normalize(array_key_exists('media_access', $settings) ? $settings['media_access'] : []); }
		catch (\DomainException $error) { return ['ok'=>false, 'message'=>$error->getMessage()]; }
		$path = '/sls_mass_notify/media_probe_' . bin2hex(random_bytes(12)) . '.png';
		$observations = $observations ?? self::responses($settings['public_pbx_host'] ?? '', $path, ['Accept: application/json'], 2);
		$healthy = false;
		try {
			foreach ($observations as $response) {
				if (!is_array($response) || !is_int($response['status'] ?? null) || !is_array($response['headers'] ?? null)
					|| count($response['headers']) > 100 || !is_string($response['body'] ?? null) || strlen($response['body']) > 262144) { continue; }
				$marked = false;
				foreach ($response['headers'] as $header) {
					if (is_string($header) && preg_match('/^X-SLS-Media-Policy:\s*1\s*$/iD', $header)) { $marked = true; break; }
				}
				if (!$marked) { continue; }
				try { $body = \SLS\MassNotify\ApiSecurity::jsonObject($response['body'], false, 16); }
				catch (\Throwable $error) { continue; }
				if ($response['status'] === 503 && ($body['error'] ?? '') === 'media_access_configuration_unavailable') {
					return ['ok'=>false, 'message'=>_('The media route cannot read a valid protected configuration. Review Media Access settings and use Repair Installation to restore file permissions.')];
				}
				if (($response['status'] === 404 && ($body['error'] ?? '') === 'media_not_found')
					|| ($response['status'] === 403 && ($body['error'] ?? '') === 'media_network_denied')) { $healthy = true; }
			}
		} catch (\RuntimeException $error) {
			return ['ok'=>false, 'message'=>_('Local PBX route authority is unavailable. Use the authenticated root-assisted installation check; no media request was sent without route authority.')];
		}
		if ($healthy) {
			return ['ok'=>true, 'message'=>_('Generated media passes through the configured access policy. No file was created or notification sent.')];
		}
		return ['ok'=>false, 'message'=>_('The generated-media policy route could not be verified. Run Repair Installation and inspect any custom Apache alias or virtual-host overrides.')];
	}

	private static function nativeInventory($provided, string $environment, string $kind): string
	{
		if ($provided === null) {
			$inherited = getenv($environment);
			if (is_string($inherited) && $inherited !== '') { $provided = $inherited; }
		}
		if ($provided === null) {
			$command = '/usr/sbin/apache2ctl -t -D ' . $kind;
			if ($kind === 'DUMP_CONFIG') {
				$command .= ' -C ' . escapeshellarg('LoadModule info_module /usr/lib/apache2/modules/mod_info.so');
			}
			$output = []; $status = 1;
			// PHP exec strips trailing whitespace and buffers whole lines. Cap
			// native bytes before they reach PHP, including an unterminated line.
			$bound = 'import sys; raw=sys.stdin.buffer.read(65537); '
				. 'sys.exit(65) if len(raw)>65536 else sys.stdout.buffer.write(raw)';
			$pipe = $command . ' 2>/dev/null | /usr/bin/python3 -I -c ' . escapeshellarg($bound);
			@exec('/usr/bin/timeout --signal=TERM --kill-after=1 5 /bin/bash -o pipefail -c '
				. escapeshellarg($pipe) . ' 2>/dev/null', $output, $status);
			if ($status === 65) { throw new \RuntimeException('Apache route inventory exceeds its inspection bound; credentials were not sent.'); }
			if ($status !== 0) { throw new \RuntimeException('Local PBX route authority is unavailable. Use the authenticated root-assisted installation check; credentials were not sent.',67); }
			$provided = implode("\n", $output);
		}
		if (!is_string($provided)) { throw new \InvalidArgumentException('Apache route inventory must be text.'); }
		if (strlen($provided) > 65536 || str_contains($provided, "\0")) {
			throw new \RuntimeException('Apache route inventory exceeds its inspection bound; credentials were not sent.');
		}
		return $provided;
	}

	/** Read one bounded, canonical file whose parents and object are controlled by root or the PBX account. */
	private static function dispatcherFileHash(string $path, int $limit, array $account): ?string
	{
		$uid = $account['uid']; $gid = $account['gid'];
		$trusted = static function ($info, int $access) use ($uid, $gid): bool {
			if (!is_array($info) || !in_array($info['uid'], [0, $uid], true)
				|| !in_array($info['gid'], [0, $gid], true) || ($info['mode'] & 0002)) { return false; }
			$shift = $info['uid'] === $uid ? 6 : ($info['gid'] === $gid ? 3 : 0);
			return (bool)(($info['mode'] >> $shift) & $access);
		};
		$snapshot = static function (string $file) {
			clearstatcache(true, $file);
			return @lstat($file);
		};
		for ($directory = dirname($path); ; $directory = dirname($directory)) {
			$info = $snapshot($directory);
			if (!$trusted($info, 1) || ($info['mode'] & 0170000) !== 0040000) { return null; }
			if ($directory === '/') { break; }
		}
		$file = $snapshot($path);
		if (!$trusted($file, 4) || ($file['mode'] & 0177000) !== 0100000
			|| $file['nlink'] !== 1 || $file['size'] < 1 || $file['size'] > $limit) { return null; }
		$handle = @fopen($path, 'rb');
		if (!$handle) { return null; }
		try {
			// Reads may advance atime. Every authority-bearing field must remain stable.
			$same = static function ($info) use ($file): bool {
				if (!is_array($info)) { return false; }
				foreach (['dev','ino','mode','nlink','uid','gid','size','mtime','ctime'] as $key) {
					if ($file[$key] !== $info[$key]) { return false; }
				}
				return true;
			};
			if (!$same(fstat($handle))) { return null; }
			$bytes = stream_get_contents($handle, $limit + 1);
			if (!is_string($bytes) || strlen($bytes) !== $file['size']
				|| !$same(fstat($handle)) || !$same($snapshot($path))) { return null; }
			return hash('sha256', $bytes);
		} finally { fclose($handle); }
	}

	private static function legacyDispatcher(string $from, string $to, string $route): bool
	{
		if ($to !== '/var/www/html' . $from . '.php') { return false; }
		if ($from === '/api/sipnotify' && in_array($route, [$from . '/desktop', $from . '/desktop/stream', $from . '/desktop/page'], true)) {
			$wrapper = "<?php\nrequire __DIR__ . '/sipnotify/index.php';\n";
			$indexes = [self::CURRENT_DESKTOP_INDEX_SHA256, 'f2bcca3496a38aa1ebdae197e51d57d8e2eae433c3664200f1c8789da4baf5d2', '0a05d9849532131312df40ac5cfb42ca7669b79e04a64303915acfa068b1a750', 'cbe2527bb7dd5284eb6da6228cae62effa8fbed952a830fa0e6fe3dd22700ca9'];
		} elseif ($from === '/api/sls-mass-notify' && (in_array($route, [$from, $from . '/', $from . '/sms-callback.php', $from . '/media.php'], true)
			|| preg_match('#^/sls_mass_notify/[A-Za-z0-9][A-Za-z0-9_.-]{0,179}\.(?:png|xml)$#D', $route))) {
			$wrapper = "<?php\n// Southland Servers Mass Notifications Server by the Southland Servers Group\n"
				. "require __DIR__ . '/sls-mass-notify/index.php';\n";
			// Current API dispatcher and signed predecessor indexes needed for recovery.
			$indexes = [self::CURRENT_CONTROL_INDEX_SHA256, 'cbc49d0bdd4c2b7b809482b045271e4daeee1e9fd26490e9c7ba52ae8ed4c3cc',
				'1df0408ce7b1ab557f3e497eb527e76478bbe2d0e8fca3f8a6fdf1c2ca7a9e8e',
				'4ef412395756d3a62f3104447963c9f75182770ed97e6d2ddaa88f51f6c4cd43',
				'63af6e843a9064f8f441f0a5b72c60d1c7ffde863a7d53066532ffeb887c1e09', 'b732725aa85db432f332d2a54c20681d3d402826ffc58e4965b1c1aeb00757ff', 'a49dfb656228bedeea8c36529419c96394214b0d68a8cdab84a1d9f06b4eb512',
				'96f18216454c27c22650b6f8d187ee9a0e97e9b133ea126eb3520d83918b7cde',
				'41fedcb511ae952bf26d414a38244771c6309486b68e4df72512a1ef6f4bd809',
				'd68f3ad291af0d4340c3141c447e3488cde313935a185a087500e1e1cca5c9d1',
				'b2136d5088a77587c468194254f889a4bae380461db26d50f888c72dbaa1f02c'];
		} else { return false; }
		if (!function_exists('posix_getpwnam')) { return false; }
		$account = posix_getpwnam('asterisk');
		if (!is_array($account) || ($account['uid'] ?? 0) <= 0 || ($account['gid'] ?? 0) <= 0) { return false; }
		if (self::dispatcherFileHash($to, strlen($wrapper), $account) !== hash('sha256', $wrapper)) { return false; }
		$published = self::dispatcherFileHash('/var/www/html' . $from . '/index.php', 131072, $account);
		return in_array($published, $indexes, true) && $published === self::dispatcherFileHash(
			'/var/www/html/admin/modules/slsmassnotifyserver' . $from . '/index.php', 131072, $account);
	}

	private static function binding(string $text): ?array
	{
		$text = trim($text);
		if (ctype_digit($text)) { $text = '*:' . $text; }
		if (!preg_match('/^(\*|_default_|[0-9.]+|\[[0-9a-f:]+\]):([0-9]{1,5})$/iD', $text, $match)) { return null; }
		$port = (int)$match[2]; if ($port < 1 || $port > 65535) { return null; }
		$address = strtolower($match[1]);
		if ($address === '_default_') { $address = '*'; }
		$addresses = match ($address) {
			'*' => ['127.0.0.1', '::1'], '0.0.0.0', '127.0.0.1' => ['127.0.0.1'],
			'[::]' => ['::1'], '[::1]' => ['::1'], default => [],
		};
		return ['key'=>$address . ':' . $port, 'port'=>$port, 'addresses'=>$addresses];
	}

	private static function routeRelevant(array $sections, string $path): bool
	{
		foreach ($sections as [$name,$value]) {
			if ($name === 'if') {
				// The actual socket peer of these requests is always loopback.
				// Keep all other conditions, including Else/ElseIf, potentially active.
				$peer = '%\{CONN_REMOTE_ADDR\}';
				$local = $peer . " == '127\\.0\\.0\\.1' \\|\\| " . $peer . " == '::1'";
				$subnet = '(?:' . $peer . " -ipmatch '[0-9.]{7,15}/[0-9]{1,2}' \\|\\| )?";
				if (preg_match("~^(?:%\\{HTTPS\\} == 'on' && )?! \\(" . $subnet . $local . '\)$~D', $value)) { return false; }
			}
			if ($name === 'directory') {
				if (!str_starts_with($value, '/') || strpbrk($value, '*?[') !== false || str_contains($value, '${') || str_contains($value, '%{')) { continue; }
				$value = rtrim($value, '/'); $file = '/var/www/html' . $path;
				if ($value !== '' && $value !== '/' && $file !== $value && !str_starts_with($file, $value . '/')) { return false; }
			} elseif ($name === 'location') {
				if (!str_starts_with($value, '/') || strpbrk($value, '*?[') !== false || str_contains($value, '${') || str_contains($value, '%{')) { continue; }
				$value = rtrim($value, '/');
				if ($value !== '' && $path !== $value && !str_starts_with($path, $value . '/')) { return false; }
			} elseif ($name === 'locationmatch' && self::literalPathMatch($value,$path) === false) { return false; }
			elseif ($name === 'directorymatch' && $value === '^/var/www/html/admin/modules/\.sls-mass-notify-recovery(?:\.[A-Za-z0-9]{6,12})?(?:/|$)'
				&& !str_starts_with('/var/www/html'.$path, '/var/www/html/admin/modules/.sls-mass-notify-recovery')) { return false; }
			elseif ($name === 'directorymatch' && preg_match('~^\^(/[A-Za-z0-9_/-]+/)(?:[A-Za-z0-9_.-]+|\([A-Za-z0-9_.+|\\\\-]+\))$~D',$value,$directory)
				&& !str_starts_with('/var/www/html'.$path,$directory[1])) { return false; }
			elseif ($name === 'filesmatch') {
				if (self::staticFilesUnrelated($value, $path)) { return false; }
				if (in_array($value, ['^\.ht','^\.ph(?:ar|p|ps|tml)$'], true) && !str_contains($path, '/.')) { return false; }
			}
		}
		return true;
	}

	private static function staticFilesUnrelated(string $value, string $path): bool
	{
		$value = strtolower($value);
		if (str_starts_with($value, '(?i)')) { $value = substr($value, 4); }
		if (str_starts_with($value, '^')) { $value = substr($value, 1); }
		if (str_starts_with($value, '.*') || str_starts_with($value, '.+')) { $value = substr($value, 2); }
		if (!str_starts_with($value, chr(92).'.') || !str_ends_with($value, '$')) { return false; }
		$suffix = substr($value, 2, -1);
		if (str_starts_with($suffix, '(?:') && str_ends_with($suffix, ')')) { $suffix = substr($suffix, 3, -1); }
		elseif (str_starts_with($suffix, '(') && str_ends_with($suffix, ')')) { $suffix = substr($suffix, 1, -1); }
		if (!preg_match('/^[a-z0-9]+(?:\|[a-z0-9]+)*$/D', $suffix)) { return false; }
		$suffixes = explode('|', $suffix);
		// Debian's PHP source-view handler matches only .phps. It cannot
		// govern PHP APIs or generated images; matching .phps/PATH_INFO stays relevant.
		if (array_diff($suffixes, ['css','js','png','jpg','jpeg','gif','svg','ico','woff','woff2','ttf','eot','map','phps'])) { return false; }
		$extensions = [];
		foreach (explode('/', $path) as $component) {
			$extension = strtolower(pathinfo($component, PATHINFO_EXTENSION));
			if ($extension !== '') { $extensions[] = $extension; }
		}
		// An earlier component may be the filename followed by PATH_INFO.
		if (array_intersect($extensions, $suffixes)) { return false; }
		if ($extensions) { return true; }
		// Publisher API directory/extensionless routes dispatch through PHP.
		// Unknown extensionless routes have no independently qualified filename.
		return in_array($path,['/mass-notify/', '/sll-admin'],true) || (bool)preg_match('#^/api/(?:sipnotify|sls-mass-notify)(?:/|$)#D', $path);
	}

	/** Apache does not expand per-directory files into DUMP_CONFIG. */
	private static function directoryOverridesQualified(array $routes, array $main, array $vhost): bool
	{
		$approved = [
			'/var/www/html/.htaccess'=>[
				'2c98e8d0330de0bf8853cd0e6e8cf0e6155ca4a8bc1adfaabc0b53534e76e6b7',
				hash('sha256',"Options -Indexes\n"),
			],
			'/var/www/html/mass-notify/.htaccess'=>['5041bc83b9181e63bb538dabd7b1905597885b6d8bd5ff1d9e5257de77805f22'],
			'/var/www/html/api/sipnotify/.htaccess'=>['85da347dfe5a53e2ad1da959758fd60d10521b532f9da85f7b79fb4d66f73d83'],
			'/var/www/html/api/sls-mass-notify/.htaccess'=>['0bf36f508965d0c948965a59d82215999b0dfe1d495238099849f5724c55005d'],
		];
		// Stock Framework 17.0.33.2/.4 grants config.php in its admin overrides.
		if ($routes === ['/admin/config.php']) {
			$approved['/var/www/html/admin/.htaccess'] = ['a370d10b57ca40f217d1feea138ed12f35935bf791c0b2ebf8faf21ba7317d6e'];
		}
		$visited = [];
		foreach ($routes as $route) {
			$file = '/var/www/html' . $route;
			clearstatcache(true,$file);
			if (in_array($route,['/api/sipnotify/desktop','/api/sipnotify/desktop/stream','/api/sipnotify/desktop/page'],true)
				&& (file_exists($file) || is_link($file))) { return false; }
			for ($dir = rtrim($file,'/'); ; $dir = dirname($dir)) {
				if (isset($visited[$dir])) { break; }
				$visited[$dir] = true;
				clearstatcache(true,$dir);
				if (is_link($dir) || (is_dir($dir) && !is_executable($dir))) { return false; }
				$access = rtrim($dir,'/').'/.htaccess';
				clearstatcache(true,$access);
				$enabled = true; // Without affirmative evidence, inspect the file.
				foreach ([$main,$vhost] as $settings) {
					uksort($settings,static fn($a,$b)=>strlen($a)<=>strlen($b));
					foreach ($settings as $scope=>$allowed) {
						if ($dir===$scope || str_starts_with($dir,rtrim($scope,'/').'/')) { $enabled=$allowed; }
					}
				}
				if ($enabled && (file_exists($access) || is_link($access))) {
					if (!isset($approved[$access]) || !function_exists('posix_getpwnam')) { return false; }
					$account = posix_getpwnam('asterisk');
					if (!$account || !in_array(self::dispatcherFileHash($access,4096,$account),$approved[$access],true)) { return false; }
				}
				if ($dir === '/') { break; }
			}
		}
		return true;
	}

	/** Known internal URI redirects that can execute the server's rules a second time. */
	private static function dispatchPaths(string $path): array
	{
		$paths = [$path];
		if ($path==='/mass-notify/') { $paths[]='/mass-notify/index.php'; }
		if ($path==='/sll-admin') { $paths[]='/mass-notify/index.php'; }
		if (str_starts_with($path, '/sls_mass_notify/')) { $paths[] = '/api/sls-mass-notify/media.php'; }
		if (preg_match('#^(/api/(?:sipnotify|sls-mass-notify))(?:/|$)#D', $path, $match)) {
			$paths[] = $match[1] . '/index.php';
			if ($path === $match[1]) { $paths[] = $path . '/'; }
		}
		return array_unique($paths);
	}

	/** PCRE shared by Apache and PHP, restricted to anchored literal paths and bounded choices. */
	private static function literalPathMatch(string $pattern, string $path, bool $noCase = false): ?bool
	{
		if (strlen($pattern) > 384 || !str_starts_with($pattern, '^/') || substr_count($pattern, '(') > 8
			|| substr_count($pattern, '|') > 12 || substr_count($pattern, '?') > 12) { return null; }
		// Only slash, literal basename characters, escaped dot, group/optional-group,
		// alternation and end-anchor tokens. No inline modes, escapes or repetitions.
		// A literal optional slash or slash followed by PATH_INFO is bounded by the probe URI.
		$grammar = str_replace(['(/.*)?', '(?:/.*)?', '/?'], ['/', '/', '/'], substr($pattern, 1));
		$tokens = preg_replace('~[A-Za-z0-9/_-]+|\\\\\.|\(\?:|\(|\)\??|\||\$~', '', $grammar);
		if ($tokens !== '') { return null; }
		$result = @preg_match('~(*LIMIT_MATCH=2048)(*LIMIT_DEPTH=32)' . $pattern . '~D' . ($noCase ? 'i' : ''), $path);
		return $result === false ? null : $result === 1;
	}

	private static function redirectMatchUnrelated(string $value, array $paths): bool
	{
		// Native RedirectMatch [status] expression destination. Restrict the
		// destination to a literal local path or the root inspector's redaction.
		if (!preg_match('~^(?:(?:30[12378]|permanent|temp|seeother)\s+)?(?:"([^"\s]+)"|([^"\s]+))\s+(?:"(/[A-Za-z0-9_./-]+)"|(/[A-Za-z0-9_./-]+)|UNQUALIFIED_REMOTE_HANDLER)$~iD', $value, $match)) { return false; }
		$pattern = $match[1] !== '' ? $match[1] : $match[2];
		if (!str_ends_with($pattern, '$')) { return false; }
		foreach ($paths as $path) { if (self::literalPathMatch($pattern, $path) !== false) { return false; } }
		return true;
	}

	/** A single positive anchored DNS name, optionally followed by a numeric port. */
	private static function literalHostCondition(string $condition): ?string
	{
		if (strlen($condition)>280 || !str_starts_with($condition,'^') || !str_ends_with($condition,'$')) { return null; }
		$pattern=substr($condition,1,-1);
		$optionalPort='(?::[0-9]+)?';
		if (str_ends_with($pattern,$optionalPort)) { $pattern=substr($pattern,0,-strlen($optionalPort)); }
		$labels=explode('\\.',$pattern);
		foreach ($labels as $label) {
			if (!preg_match('/^[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?$/iD',$label)) { return null; }
		}
		return implode('.',$labels);
	}

	private static function conditionExcludes(array $conditions, string $path, string $host): bool
	{
		// Apache ANDs groups of OR-linked conditions. An unknown alternative
		// may match. Every alternative in one complete group must be proven false.
		$excluded = false; $groupFalse = true; $orNext = false;
		foreach ($conditions as $value) {
			if (!preg_match('~^(\S+)\s+(\S+)(?:\s+\[([A-Za-z,]+)\])?$~D', $value, $cond)) { return false; }
			$flags = isset($cond[3]) ? explode(',', strtolower($cond[3])) : [];
			if (array_diff($flags, ['nc','nocase','or','ornext','nv','novary'])) { return false; }
			$orNext = in_array('or', $flags, true) || in_array('ornext', $flags, true);
			$isFalse = false;
			if ($cond[1] === '%{REQUEST_URI}') {
				$negated = str_starts_with($cond[2], '!');
				$pattern = $negated ? substr($cond[2], 1) : $cond[2];
				$result = self::literalPathMatch($pattern, $path, in_array('nc', $flags, true) || in_array('nocase', $flags, true));
				if ($result === null) { return false; }
				$isFalse = $result === $negated;
			} elseif ($cond[1]==='%{HTTP_HOST}' && $host!=='' && ($literal=self::literalHostCondition($cond[2]))!==null) {
				// A different literal hostname cannot match any port.
				$isFalse=strcasecmp($literal,$host)!==0;
			} elseif ($cond[1] !== 'UNKNOWN' || $cond[2] !== 'UNKNOWN') {
				// The unfiltered native dump also reaches this classifier. Only
				// ordinary header reads and static comparisons are opaque-but-inert.
				// Lookaheads, subrequests, maps and expressions may do work even
				// before a later URI condition short-circuits the redirect.
				if (!preg_match('~^%\{(?:HTTP_HOST|HTTP:[A-Za-z0-9-]{1,64})\}$~D', $cond[1])
					|| strlen($cond[2]) > 256 || !preg_match('~^(?:!?\^[A-Za-z0-9_./\\\\^$|()*+!?:\[\]-]+|[<=>][0-9]+)$~D', $cond[2])) { return false; }
			}
			$groupFalse = $groupFalse && $isFalse;
			if (!$orNext) { $excluded = $excluded || $groupFalse; $groupFalse = true; }
		}
		return !$orNext && $excluded;
	}

	private static function serverRewriteUnrelated(string $value, array $conditions, array $paths, string $host): bool
	{
		// These are the only two header conditions retained by the root
		// inspector. Probes use a bodyless GET and reject caller-supplied
		// content headers. Keep exact order, AND linkage and rule flags.
		if ($value === '.* - [F,L]' && $conditions === [
			'%{HTTP:Content-Type} ^application/x-www-form-urlencoded [NC]',
			'%{HTTP:Content-Length} >100000',
		]) { return true; }
		// The native FreePBX ACME handler and hidden-file denial cannot touch
		// these routes unless one of the dispatch URIs actually selects them.
		if ($value === '(^\.|/\.) - [F]') {
			foreach ($paths as $path) { if (str_contains($path, '/.')) { return false; } }
			return true;
		}
		if (preg_match('~^(\S+)\s+-\s+\[H=text/plain,L\]$~D', $value, $rule)) {
			foreach ($paths as $path) { if (self::literalPathMatch($rule[1], $path) !== false) { return false; } }
			return true;
		}
		// Only an external redirect with a conventional stop flag qualifies
		// this way. Proxying, handler changes, chains and skip flags stay opaque.
		if (!$conditions || !preg_match('~^\^\s+(?:UNQUALIFIED_REMOTE_HANDLER|https?://[a-z0-9.-]+(?::[0-9]{1,5})?(?:%\{REQUEST_URI\}|/admin/config\.php))\s+\[R=30[12378],L(?:,NE)?\]$~iD', $value)) { return false; }
		foreach ($paths as $path) { if (!self::conditionExcludes($conditions, $path, $host)) { return false; } }
		return true;
	}

	private static function addHandlerQualified(string $value, array $paths): bool
	{
		$tokens = preg_split('/\s+/', $value);
		$handler = strtolower(array_shift($tokens));
		if (!$tokens || count($tokens) > 32 || !preg_match('~^[a-z][a-z0-9/+_.-]{0,127}$~D', $handler)) { return false; }
		$suffixes = [];
		foreach ($tokens as $token) {
			if (!preg_match('/^\.?([a-z0-9_-]{1,32})$/iD', $token, $match)) { return false; }
			$suffixes[] = strtolower($match[1]);
		}
		foreach ($paths as $path) {
			// API DirectoryIndex and media rewrite targets are included in $paths.
			// For other extensionless requests the served filename isn't proven.
			if (!in_array($path,['/mass-notify/','/sll-admin'],true) && !str_contains(basename($path), '.') && !preg_match('#^/api/(?:sls-mass-notify|sipnotify)(?:/|$)#D', $path)) { return false; }
			foreach (explode('/', strtolower($path)) as $component) {
				// PATH_INFO and mod_mime's multi-extension handling both matter.
				$extensions = array_slice(explode('.', $component), 1);
				foreach (array_intersect($extensions, $suffixes) as $extension) {
					if ($handler !== 'application/x-httpd-php' || $extension !== 'php') { return false; }
				}
			}
		}
		return true;
	}

	private static function proxyRelevant(string $value, string $path): bool
	{
		if (preg_match('/^("[^"]+"|\S+)/D', $value, $match)) {
			$prefix = trim($match[1], "\"'");
			if (str_starts_with($prefix, '/') && strpbrk($prefix, '*?[') === false && !str_contains($prefix, '${') && !str_contains($prefix, '%{')) {
				return str_starts_with($path, $prefix);
			}
		}
		return true;
	}

	private static function reverseMappingUnrelated(string $value, array $dispatchPaths): bool
	{
		$args = preg_split('/[ \t]+/', $value);
		if (count($args) !== 2) { return false; }
		[$prefix, $backend] = preg_replace('/^(["\x27])([^"\x27\s]+)\1$/D', '$2', $args);
		if (!preg_match('~^/[A-Za-z0-9_./-]{0,255}$~D', $prefix) || str_contains($prefix, '//')
			|| array_intersect(['.', '..'], explode('/', $prefix))
			|| ($backend !== 'SLS_REDACTED_REVERSE' && !preg_match('~^(?:https?|wss?|balancer)://[A-Za-z0-9_./:@\[\]-]{1,2048}$~iD', $backend))) {
			return false;
		}
		$prefix = rtrim($prefix, '/');
		foreach ($dispatchPaths as $uri) {
			if (str_starts_with($uri, $prefix) || str_starts_with($prefix, $uri)) { return false; }
		}
		return true;
	}

	/** Apply Apache address specificity and first matching name before trusting a root. */
	private static function selectedRoute(array $records, string $host, int $port, string $address, array $known, array &$reasons): ?int
	{
		$priority = -1; $candidates = [];
		foreach ($records as $index=>$record) {
			$rank = -1;
			foreach ($record['bindings'] as $binding) {
				if ($binding['port'] !== $port || !in_array($address, $binding['addresses'], true)) { continue; }
				$exact = $binding['key'] === ($address === '::1' ? '[::1]' : $address) . ':' . $port;
				$rank = max($rank, !empty($record['main']) ? 0 : ($exact ? 2 : 1));
			}
			if ($rank < 0 || $rank < $priority) { continue; }
			if ($rank > $priority) { $priority = $rank; $candidates = []; }
			$candidates[] = $index;
		}
		if (!$candidates) { return null; }
		// Native address precedence and row counts must agree before any name
		// can authorize credentials, including an explicitly configured name.
		$nativePriority = -1; $nativeRows = []; $bindingCount = 0;
		foreach ($known as $key=>$names) {
			$binding = self::binding($key);
			if (!$binding || $binding['port'] !== $port || !in_array($address, $binding['addresses'], true)) { continue; }
			$rank = $key === ($address === '::1' ? '[::1]' : $address) . ':' . $port ? 2 : 1;
			if ($rank < $nativePriority) { continue; }
			if ($rank > $nativePriority) { $nativePriority = $rank; $nativeRows = []; $bindingCount = 0; }
			$nativeRows = array_merge($nativeRows, $names); $bindingCount++;
		}
		if ($priority === 0) {
			if ($nativeRows) { return null; }
		} else {
			if ($bindingCount !== 1 || $nativePriority !== $priority || count($nativeRows) !== count($candidates)) { return null; }
			foreach ($candidates as $position => $index) {
				$primary = $records[$index]['primary_name'] ?? null;
				if ($primary !== null && $primary !== $nativeRows[$position]) { return null; }
			}
		}
		foreach ($candidates as $index) {
			// An earlier unnamed vhost may inherit this exact hostname, even
			// when a later vhost declares it explicitly. Its aliases alone do
			// not establish a primary name or let us skip native precedence.
			if (count($candidates) > 1 && !isset($records[$index]['primary_name'])) {
				$reasons['ambiguous_vhost_name'] = true;
				return null;
			}
			if (!empty($records[$index]['names_inferred'])) { continue; }
			foreach ($records[$index]['names'] as $name) { if (fnmatch($name, $host)) { return $index; } }
			if (!empty($records[$index]['main']) && !$records[$index]['names'] && $host === '127.0.0.1') { return $index; }
		}
		// A genuinely nameless sole vhost serves any validated Host. Other
		// inferred names still need to match the requested hostname.
		if (count($candidates) === 1 && !empty($records[$candidates[0]]['names_inferred'])) {
			$matches = !empty($records[$candidates[0]]['implicit_name']);
			foreach ($records[$candidates[0]]['names'] as $name) { if (fnmatch($name, $host)) { $matches = true; break; } }
			if ($matches) { return $candidates[0]; }
		}
		return null;
	}

	/** Bind a split public hostname to the administrator's explicit local TLS origin. */
	private static function configuredOrigin(string $host, string $hostPattern, bool $useDiagnosticDefault): ?string
	{
		if ($host === '' && !$useDiagnosticDefault) { return null; }
		$file = '/etc/sls-mass-notify-apache-origin.conf';
		clearstatcache(true, $file);
		$before = @lstat($file);
		if ($before === false) { return null; }
		$dir = lstat(dirname($file));
		if (!$dir || ($dir['mode'] & 0170022) !== 0040000 || $dir['uid'] !== 0
			|| ($before['mode'] & 0170022) !== 0100000 || $before['uid'] !== 0 || $before['nlink'] !== 1
			|| $before['size'] < 2 || $before['size'] > 1024) {
			throw new \RuntimeException('apache_origin_policy_invalid');
		}
		$input = @fopen($file, 'rb');
		if (!$input) { throw new \RuntimeException('apache_origin_policy_invalid'); }
		try {
			$opened = fstat($input);
			$body = fread($input, 1025);
			clearstatcache(true, $file);
			$after = @lstat($file);
			foreach (['dev','ino','mode','uid','gid','nlink','size','ctime','mtime'] as $field) {
				if (!$opened || !$after || $opened[$field] !== $before[$field] || $after[$field] !== $before[$field]) {
					throw new \RuntimeException('apache_origin_policy_invalid');
				}
			}
		} finally { fclose($input); }
		$record = is_string($body) && strlen($body) === $before['size'] ? json_decode($body, true, 3) : null;
		if (!is_array($record) || count($record) !== 2) { throw new \RuntimeException('apache_origin_policy_invalid'); }
		foreach (['public_host', 'origin_host'] as $field) {
			if (!is_string($record[$field] ?? null) || !preg_match($hostPattern, $record[$field])) {
				throw new \RuntimeException('apache_origin_policy_invalid');
			}
		}
		return ($host === $record['public_host'] || ($host === '' && $useDiagnosticDefault)) ? $record['origin_host'] : null;
	}

	private static function routeTargets($publicHost, $vhostDump, $configurationDump, string $path, ?array &$diagnostics = null, bool $useDiagnosticDefault = false): array
	{
		$diagnostics = ['category'=>'apache_inventory_invalid','candidate_ports'=>[],'candidate_count'=>0];
		$host = is_string($publicHost) ? strtolower(trim($publicHost)) : '';
		$hostPattern = '/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/D';
		if ($host !== '' && !preg_match($hostPattern, $host)) { $diagnostics['category']='apache_hostname_mismatch'; throw new \RuntimeException('The configured PBX hostname cannot establish local route authority.'); }
		$origin = self::configuredOrigin($host, $hostPattern, $useDiagnosticDefault);
		if ($origin !== null) { $host = $origin; }
		try {
			$vhosts = self::nativeInventory($vhostDump, 'SLS_LOCAL_WEB_VHOST_DUMP', 'DUMP_VHOSTS');
			$config = self::nativeInventory($configurationDump, 'SLS_LOCAL_WEB_CONFIG_DUMP', 'DUMP_CONFIG');
		} catch (\RuntimeException $error) {
			if ($error->getCode() === 67) { $diagnostics['category']='apache_inventory_unavailable'; }
			throw $error;
		}
		$known = []; $currentBinding = null; $unclassifiedNativeBindings = false;
		foreach (explode("\n", $vhosts) as $line) {
			if (preg_match('/^\s*(\*|_default_|[0-9.]+|\[[0-9a-f:]+\]):([0-9]+)\s+([^\s(]+)/i', $line, $match)) {
				$currentBinding = self::binding($match[1] . ':' . $match[2]);
				if (!$currentBinding) { $unclassifiedNativeBindings = true; }
				elseif (strtolower($match[3]) !== 'is') { $known[$currentBinding['key']][] = strtolower($match[3]); }
			} elseif ($currentBinding && preg_match('/^\s+port\s+([0-9]+)\s+namevhost\s+([^\s(]+)/i', $line, $match)
				&& (int)$match[1] === $currentBinding['port']) { $known[$currentBinding['key']][] = strtolower($match[2]); }
			elseif (trim($line) === 'UNCLASSIFIED_VHOST_BINDING' || preg_match('/^\s*\S+:\S+\s+/', $line)) {
				$unclassifiedNativeBindings = true; $currentBinding = null;
			}
		}
		$main = ['names'=>[], 'name_declared'=>false, 'root'=>'', 'ssl'=>false, 'blocked'=>false, 'bindings'=>[]];
		$records = []; $record = null; $sections = []; $listeners = []; $unclassifiedBindings = false;
		$pendingConditions = []; $dispatchPaths = self::dispatchPaths($path);
		$rejectedRewrite = false; $nameMismatch = false;
		foreach (explode("\n", $config) as $source) {
			$line = trim($source);
			if ($line === '' || $line[0] === '#') { continue; }
			if (preg_match('/^RewriteCond\s+(.+)$/iD', $line, $condition)) {
				$pendingConditions[] = $condition[1]; continue;
			}
			if ($pendingConditions && !$sections && !preg_match('/^RewriteRule\s/i', $line)) {
				// An intervening directive may interrupt an OR chain in the filtered
				// inventory. Discarding just its predecessor could make a redirect
				// appear excluded. Refuse this server when association is uncertain.
				if ($record === null) { $main['blocked'] = true; } else { $record['blocked'] = true; }
			}
			$conditions = $pendingConditions; $pendingConditions = [];
			if (preg_match('/^<VirtualHost\s+([^>]+)>$/iD', $line, $match)) {
				if ($record !== null) { throw new \RuntimeException('Nested Apache virtual hosts cannot establish route authority.'); }
				$record = ['names'=>[], 'name_declared'=>false, 'root'=>'', 'ssl'=>null, 'blocked'=>false, 'bindings'=>[]];
				foreach (preg_split('/\s+/', trim($match[1])) as $binding) {
					$value=self::binding($binding);
					if ($value) { $record['bindings'][]=$value; }
					else { $unclassifiedBindings = true; }
				}
				$sections=[]; continue;
			}
			if (preg_match('/^<\/VirtualHost>$/iD', $line)) { if ($record !== null) { $records[]=$record; } $record=null; $sections=[]; continue; }
			if (preg_match('/^<\/([A-Za-z]+)>$/D', $line, $close)) {
				if (!$sections || array_pop($sections)[0] !== strtolower($close[1])) { throw new \RuntimeException('apache_inventory_invalid'); }
				continue;
			}
			if (preg_match('/^<([A-Za-z]+)(?:\s+(.+))?>$/D', $line, $match)) { $sections[]=[strtolower($match[1]),trim($match[2]??'', "\"'")]; continue; }
			if (!preg_match('/^([A-Za-z][A-Za-z0-9_]*)\s+(.+)$/D', $line, $match)) { throw new \RuntimeException('apache_inventory_invalid'); }
			$name=strtolower($match[1]); $value=trim($match[2]); $target=&$main; if ($record !== null) { $target=&$record; }
			// For directives outside its routing grammar the root inspector
			// transfers only a name. A new module directive stays opaque until
			// its impact on these paths has been reviewed.
			if ($name==='slsapachedirective') { $name=$value; $value='UNKNOWN'; }
			if ($name==='listen' && $record===null) { $binding=self::binding(preg_split('/\s+/', $value)[0]); if ($binding) { $listeners[]=$binding; } }
			elseif ($name==='servername' || $name==='serveralias') {
				$target['name_declared']=true;
				foreach (preg_split('/\s+/', $value) as $candidate) {
					$candidate=strtolower(trim($candidate,"\"'")); $candidate=preg_replace('#^[a-z]+://#','',$candidate); $candidate=preg_replace('/:[0-9]+$/','',$candidate);
					if (preg_match('/^[a-z0-9*?.-]{1,253}$/D',$candidate)) {
						$target['names'][]=$candidate;
						if ($name==='servername') { $target['primary_name']=$candidate; }
					}
				}
			} elseif ($name==='documentroot') { $target['root']=rtrim(trim($value,"\"'"),'/'); }
			elseif ($name==='sslengine') { $target['ssl']=strtolower($value)==='on'; }
			elseif (array_filter($dispatchPaths, static fn($uri) => self::routeRelevant($sections, $uri))) {
				if ($name==='allowoverride') {
					if (count($sections)===1 && $sections[0][0]==='directory'
						&& preg_match('~^/[A-Za-z0-9_/.-]*$~D',$sections[0][1])) {
						$target['directory_overrides'][rtrim($sections[0][1],'/')]=strtolower($value)!=='none';
					}
					continue;
				}
				if ($name==='require') {
					$allows=in_array(strtolower($value), ['all granted','local'],true);
					if (count($sections)===1 && $sections[0][0]==='directory'
						&& preg_match('~^/[a-zA-Z0-9_/.-]*$~D',$sections[0][1])) {
						// In normal literal Directory sections, mod_authz_core's
						// default replacement follows the most specific directory.
						foreach ($dispatchPaths as $uri) {
							if (self::routeRelevant($sections,$uri)) { $target['directory_auth'][$uri][rtrim($sections[0][1],'/')]=$allows; }
						}
					} elseif (!$allows) { $target['blocked']=true; }
					continue;
				}
				if ($name==='directoryindex') {
					if (!array_filter($dispatchPaths,static fn($uri)=>str_ends_with($uri,'/'))) { continue; }
					foreach (preg_split('/\s+/',$value) as $indexFile) {
						if ($indexFile==='index.php') { break; }
						if (!in_array($indexFile,['index.html','index.htm','index.xhtml','index.cgi','index.pl'],true)) { $target['blocked']=true; break; }
						foreach ($dispatchPaths as $uri) {
							if (!str_ends_with($uri,'/')) { continue; }
							$file='/var/www/html'.$uri.$indexFile;
							clearstatcache(true,$file);
							if (file_exists($file) || is_link($file)) { $target['blocked']=true; break 2; }
						}
					}
					if (!in_array('index.php',preg_split('/\s+/',$value),true)) { $target['blocked']=true; }
					continue;
				}
				// The anonymous native GUI check requires a successful FreePBX page.
				// A literal HTTP 500 message has no redirect, expression or handler.
				// Each relevant directive is checked, including inherited error documents.
				if ($path==='/admin/config.php' && (
					($name==='proxyerroroverride' && preg_match('/^on[ \t]+500$/iD',$value))
					|| ($name==='errordocument' && preg_match('/^500[ \t]+(?:default|"[A-Za-z][A-Za-z0-9 .,!?-]{0,255}")$/D',$value))
				)) { continue; }
				// These vhost options select no backend and add no client identity.
				// Relevant proxy mappings and handlers are checked independently.
				if ($name==='proxypreservehost' || $name==='requestheader') {
					// DUMP_CONFIG retains quotes. Strip paired quotes only around
					// a single literal argument, without interpreting Apache syntax.
					$value=preg_replace('/(?<!\S)(["\x27])([A-Za-z0-9:-]+)\1(?!\S)/', '$2', $value);
				}
				if ($record !== null && !$sections && (
					($name==='proxypreservehost' && strtolower($value)==='on')
					|| ($name==='requestheader' && preg_match('/^unset[ \t]+X-Client-(?:Verify|S-DN):?(?:[ \t]+early)?$/iD',$value))
				)) { continue; }
				if ($name==='proxypassreverse') {
					if ($sections || !self::reverseMappingUnrelated($value, $dispatchPaths)) {
						$target['blocked'] = true;
						$target['reasons']['reverse_mapping'] = true;
					}
					continue;
				}
				if (in_array($name,['fallbackresource','directoryindexredirect','authmerging','accessfilename','action','script','setinputfilter','requestheader','proxypassinterpolateenv','proxypreservehost','proxyerroroverride','vhostalias','virtualdocumentroot','virtualdocumentrootip','substitute','forcetype','order','deny','allow','satisfy'],true)) {
					if (!(($name==='fallbackresource' && strtolower($value)==='disabled')
						|| (in_array($name,['authmerging','directoryindexredirect','proxypassinterpolateenv','proxypreservehost','proxyerroroverride'],true) && strtolower($value)==='off')
						|| ($name==='accessfilename' && $value==='.htaccess'))) {
						$target['blocked']=true;
						$target['reasons'][$name==='requestheader' ? 'request_header' : 'routing_directive']=true;
					}
					continue;
				}
				if ($name==='proxypass' && !array_filter($dispatchPaths, static fn($uri) => self::proxyRelevant($value, $uri))) { continue; }
				if (!$sections && $name==='aliasmatch' && $value==='"^/sll-admin/?$" "/var/www/html/mass-notify/index.php"') {
					$target['admin_alias']=true;
					continue;
				}
				if (!$sections && $name==='redirectmatch' && self::redirectMatchUnrelated($value, $dispatchPaths)) { continue; }
				if (!$sections && $name==='rewriterule' && self::serverRewriteUnrelated($value, $conditions, $dispatchPaths, $host)) { continue; }
				if (str_contains($value,'UNQUALIFIED_REMOTE_HANDLER')) { $target['blocked']=true; }
				elseif ($name==='alias') {
					if (!preg_match('/^("[^"]+"|\S+)\s+("[^"]+"|\S+)$/D',$value,$alias)) { $target['blocked']=true; }
					else {
						$source = trim($alias[1], '"'); $destination = trim($alias[2], '"');
						$from = rtrim($source, '/');
						if (rtrim($destination, '/') !== '/var/www/html' . $from) {
							foreach ($dispatchPaths as $dispatchPath) {
								if ($from === '' || $dispatchPath === $from || str_starts_with($dispatchPath, $from . '/')) {
									if (!self::legacyDispatcher($source, $destination, $path)) { $target['blocked'] = true; }
									break;
								}
							}
						}
					}
				} elseif (in_array($name,['addhandler','addtype','removetype'],true)) {
					if ($name==='removetype') { $value='opaque '.$value; }
					if (!self::addHandlerQualified($value, $dispatchPaths)) { $target['blocked'] = true; }
				} elseif ($name==='sethandler') {
					$handler=trim($value,"\"'");
					if ($handler!=='application/x-httpd-php' && !preg_match('#^proxy:unix:/(?:run|var/run)/php/[A-Za-z0-9_.-]{1,128}\.sock\|fcgi://(?:localhost|127\.0\.0\.1|\[::1\])/?$#D',$handler)) { $target['blocked']=true; }
				} elseif (in_array($name,['proxypass','proxypassmatch','aliasmatch','scriptalias','redirect','redirectmatch','rewriterule'],true)) {
					// Only the publisher's fixed generated-media rewrite is known;
					// unrelated Directory/Location sections were excluded above.
					$knownMedia=$name==='rewriterule' && $sections === [['directory','/var/www/html/sls_mass_notify']]
						&& str_starts_with($path,'/sls_mass_notify/') && in_array($value,[
						'^assets/[A-Za-z0-9_.-]+\\.(?:png|jpg|svg|ico)$ - [END]',
						'^([A-Za-z0-9][A-Za-z0-9_.-]{0,179}\\.(?:png|xml))$ /api/sls-mass-notify/media.php?file=$1 [END,QSA]',
						'^ - [F,END]'],true);
					if (!$knownMedia || $conditions) {
						$target['blocked']=true;
						if ($name==='rewriterule') { $rejectedRewrite=true; }
					}
				} elseif (!in_array($name,[
					// Native process, log, TLS, response presentation and SAPI
					// settings. SAPI identity is independently checked over HTTP.
					'serverroot','defaultruntimedir','defaulticon','addcharset','addicon','addiconbyencoding','addiconbytype','addlanguage',
					'addoutputfilterbytype','allowoverride','authname','authtype','authuserfile','browsermatch','customlog',
					'errorlog','extendedstatus','expiresactive','expiresbytype','forcelanguagepriority','group','header',
					'headername','hostnamelookups','indexignore','indexoptions','keepalive','keepalivetimeout','languagepriority',
					'logformat','loglevel','maxconnectionsperchild','maxkeepaliverequests','maxrequestworkers','maxspareservers',
					'minspareservers','minsparethreads','maxsparethreads','threadlimit','threadsperchild','options','pidfile','php_admin_value','php_admin_flag','php_value','php_flag','readmename',
					'requestreadtimeout','rewriteengine','serveradmin','serversignature','servertokens','setenv','setenvif',
					'setenvifnocase','sslcertificatechainfile','sslcertificatefile','sslcertificatekeyfile','sslciphersuite',
					'sslcryptodevice','sslhonorcipherorder','ssloptions','sslpassphrasedialog','sslprotocol','sslrandomseed',
					'sslsessioncache','sslsessioncachetimeout','sslsessiontickets','startservers','timeout','traceenable',
					'typesconfig','user','proxystatus','substitutemaxlinelength','slsrewriteboundary',
				],true)) {
					$target['blocked']=true;
				}
			}
			unset($target);
		}
		if ($record !== null || $sections || $pendingConditions) { throw new \RuntimeException('apache_inventory_invalid'); }
		// Unknown bindings can outrank a named wildcard route as well. Do not
		// send credentials using an incomplete account of address precedence.
		if ($unclassifiedBindings || $unclassifiedNativeBindings) { return []; }
		$used=[];
		foreach ($records as &$item) {
			foreach ($item['bindings'] as $binding) { foreach ($binding['addresses'] as $address) { $used[$binding['port']][$address]=true; } }
			if ($item['root']==='') { $item['root']=$main['root']; }
			if ($item['ssl']===null) { $item['ssl']=$main['ssl']; }
			$item['blocked']=$item['blocked']||$main['blocked'];
		}
		unset($item);
		foreach ($listeners as $binding) {
			$available=array_values(array_filter($binding['addresses'],static fn($address)=>!isset($used[$binding['port']][$address])));
			if ($available) { $binding['addresses']=$available; $item=$main; $item['bindings']=[$binding]; $item['main']=true; $records[]=$item; }
		}
		foreach ($records as &$item) {
			if (!$item['names'] && empty($item['main'])) {
				$found=[]; foreach ($item['bindings'] as $binding) { foreach ($known[$binding['key']]??[] as $name) { $found[$name]=true; } }
				if (count($found)===1) {
					$item['names']=array_keys($found);
					$item['names_inferred']=true;
					// Unsupported address/port syntax may hide a more specific
					// competing vhost; it cannot prove this nameless exception.
					$item['implicit_name']=!$item['name_declared'] && !$main['name_declared']
						&& !$unclassifiedBindings && !$unclassifiedNativeBindings;
				}
			}
		}
		unset($item);
		$targets=[]; $ports=[]; $reasons=[];
		foreach ($records as $index=>$item) {
			if ($origin !== null && (!$item['ssl'] || !empty($item['main']) || !empty($item['names_inferred'])
				|| !in_array($origin, $item['names'], true))) { continue; }
			if ($path==='/sll-admin' && (!$item['ssl'] || (empty($item['admin_alias']) && empty($main['admin_alias'])))) { continue; }
			if ($item['root']!=='/var/www/html') { $reasons['document_root']=true; continue; }
			if ($item['blocked']) {
				$reasons += (($main['reasons']??[]) + ($item['reasons']??[])) ?: ['routing_directive'=>true];
				continue;
			}
			if (!self::directoryOverridesQualified($dispatchPaths,$main['directory_overrides']??[],$item['directory_overrides']??[])) {
				$reasons['directory_override']=true; continue;
			}
			foreach ($dispatchPaths as $uri) {
				// VirtualHost directory sections apply after main-server sections.
				$auth=$item['directory_auth'][$uri]??$main['directory_auth'][$uri]??[];
				if ($auth) {
					uksort($auth,static fn($a,$b)=>strlen($a)<=>strlen($b));
					if (!end($auth)) { $reasons['directory_access']=true; continue 2; }
				}
			}
			$names=$item['names'];
			$chosen=$host;
			if ($chosen==='') {
				foreach ($names as $name) { if (preg_match($hostPattern,$name)) { $chosen=$name; break; } }
				if ($chosen==='' && !empty($item['main']) && !$names) { $chosen='127.0.0.1'; }
			}
			$matches=($host==='' && !empty($item['main']) && !$names) || !empty($item['implicit_name']);
			foreach ($names as $name) { if (fnmatch($name,$chosen)) { $matches=true; break; } }
			if (!$matches || $chosen==='') { $nameMismatch=true; continue; }
			foreach ($item['bindings'] as $binding) {
				if (empty($item['main'])) {
					$native=$known[$binding['key']]??[];
					if (!$native || ($names && !array_intersect($native,$names))) { continue; }
				}
				$port=$binding['port']; $addresses=$binding['addresses'];
				if ($listeners) { $allowed=[]; foreach ($listeners as $listener) { if ($listener['port']===$port) { $allowed=array_merge($allowed,$listener['addresses']); } } $addresses=array_values(array_intersect($addresses,$allowed)); }
				foreach ($addresses as $address) {
					if (self::selectedRoute($records, $chosen, $port, $address, $known, $reasons) !== $index) { continue; }
					$ports[$port]=true; if (count($ports)>16) { throw new \RuntimeException('More than sixteen actual PBX listeners require explicit route qualification.'); }
					$scheme=$item['ssl']?'https':'http'; $connectHost=$address==='::1'?'[::1]':$address;
					$key=$scheme.'://'.$chosen.':'.$port.'@'.$connectHost;
					$targets[$key]=['url'=>$scheme.'://'.$chosen.':'.$port,'connect_url'=>$scheme.'://'.$connectHost.':'.$port,
						'host'=>$chosen,'host_header'=>$chosen.(in_array($scheme.':'.$port,['http:80','https:443'],true)?'':':'.$port),
						'resolve'=>$chosen.':'.$port.':'.$connectHost,'host_matched'=>true,'route_authorized'=>true];
				}
			}
		}
		$observedPorts=array_unique(array_column($listeners,'port'));
		sort($observedPorts,SORT_NUMERIC);
		$diagnostics=['category'=>$targets?'qualified':($rejectedRewrite?'apache_rewrite_unqualified':($nameMismatch?'apache_hostname_mismatch':'apache_no_qualified_route')),
			'candidate_ports'=>array_slice($observedPorts,0,32),'candidate_count'=>count($targets),
			'rejection_codes'=>$targets ? [] : array_keys($reasons)];
		return array_values($targets);
	}

	private static function requestPath($path): string
	{
		if (!is_string($path) || !preg_match('#^/[A-Za-z0-9/_?&=.-]{1,511}$#D', $path)) {
			throw new \RuntimeException('Local Apache verification rejected an invalid probe path.');
		}
		$route = explode('?', $path, 2)[0];
		if (str_contains($route, '//') || preg_match('#(?:^|/)\.{1,2}(?:/|$)#D', $route)) {
			throw new \RuntimeException('Local Apache verification requires a canonical probe path.');
		}
		return $route;
	}

	public static function targets($publicHost, $vhostDump = null, $configurationDump = null, $path = '/api/sls-mass-notify/', ?array &$diagnostics = null)
	{
		return self::routeTargets($publicHost, $vhostDump, $configurationDump, self::requestPath($path), $diagnostics);
	}

	/** Doctor may use the explicit site origin for its two credential-free HTTP checks. */
	public static function diagnosticTargets(string $publicHost, string $vhosts, string $config, string $path, ?array &$diagnostics = null): array
	{
		if (!in_array($path, ['/api/sls-mass-notify/', '/admin/config.php'], true)) {
			throw new \InvalidArgumentException('Unsupported diagnostic route.');
		}
		return self::routeTargets($publicHost, $vhosts, $config, $path, $diagnostics, true);
	}


	/** Select the expected media bytes or the endpoint's documented unauthenticated reply. */
	public static function installerResponseMatches(string $path, int $code, string $body, string $mediaDigest): bool
	{
		if ($path==='/sll-admin') {
			if ($code===403) {
				return strlen($body)<=1024 && str_contains($body,'<title>SLL administration paused</title>')
					&& str_contains($body,'<h1>Dedicated page paused</h1>') && !str_contains($body,'<iframe');
			}
			return $code===200 && strlen($body)<=16384
				&& str_contains($body,'<meta name="application-name" content="SLL Mass Notify Admin">')
				&& preg_match('~<iframe [^>]*src="/admin/config\.php\?display=slsmassnotifyserver(?:_(?:other|scheduling|paging|locations|incidents|automations|nws|lightning|operators|enterprise|help)|&amp;view=compose)?"~D',$body)===1;
		}
		if ($mediaDigest !== '' && $code === 200) {
			return preg_match('/^[a-f0-9]{64}$/D', $mediaDigest) === 1 && hash_equals($mediaDigest, hash('sha256', $body));
		}
		if (strlen($body) > 8192) { return false; }
		$reply = json_decode($body, false, 8);
		if (!is_object($reply) || ($reply->ok ?? null) !== false || !is_string($reply->error ?? null)) { return false; }
		if ($mediaDigest !== '') {
			return $code === 403 && $reply->error === 'media_network_denied';
		}
		$expected = match ($path) {
			'/api/sipnotify/desktop','/api/sipnotify/desktop/stream','/api/sipnotify/desktop/page' => [401=>['unauthorized'],429=>['rate_limited']],
			'/api/sls-mass-notify/' => [401=>['unauthorized'],403=>['control_api_disabled','ip_not_allowed'],
				405=>['method_not_allowed'],429=>['rate_limited','preauthentication_busy']],
			'/api/sls-mass-notify/sms-callback.php' => [405=>['method_not_allowed']],
			default => [],
		};
		return in_array($reply->error, $expected[$code] ?? [], true);
	}

	/** Validate the bounded, loopback-only installer endpoint's complete v1 schema. */
	private static function servedRuntimeCategory(array $observation, string $expectedVersion, array &$missing): string
	{
		$status = $observation['status'] ?? 0;
		if (!$status) {
			return match ($observation['transport_error'] ?? '') {
				'timeout','budget_exhausted' => 'apache_probe_timeout',
				'response_limit' => 'apache_probe_response_limit',
				default => 'apache_listener_unreachable',
			};
		}
		if ($status >= 300 && $status < 400) { return 'apache_probe_redirected'; }
		if ($status === 403) { return 'apache_probe_forbidden'; }
		if ($status === 404) { return 'apache_probe_not_found'; }
		if (!in_array($status, [200,503], true)) { return 'apache_probe_http_error'; }
		$body = $observation['body'] ?? '';
		$report = is_string($body) && strlen($body) <= 8192 ? json_decode($body, false, 8) : null;
		if (!is_object($report)) { return 'apache_probe_invalid_json'; }
		if (($report->probe ?? null) !== 'sls_served_php_v1') { return 'apache_probe_identity_mismatch'; }
		if (!is_bool($report->ok ?? null) || !is_bool($report->runtime_account_ok ?? null)
			|| !is_string($report->module_version ?? null) || !preg_match('/^[0-9]{1,4}(?:\.[0-9]{1,4}){2}(?:-beta)?$/D', $report->module_version)
			|| !is_string($report->php_version ?? null) || !preg_match('/^[0-9]+\.[0-9]+\.[0-9]+(?:[-+~][A-Za-z0-9.+~:-]{1,64})?$/D', $report->php_version)
			|| !in_array($report->php_sapi ?? null, ['apache2handler','fpm-fcgi','cgi-fcgi','cli-server'], true)
			|| !is_object($report->extensions ?? null) || !is_object($report->functions ?? null)
			|| !is_array($report->missing ?? null) || !array_is_list($report->missing)) {
			return 'apache_probe_invalid_schema';
		}
		$expectedMissing = [];
		foreach (['extensions'=>['pdo_sqlite','curl','dom','mbstring','posix','openssl','sodium'],
			'functions'=>['fsync','sodium_crypto_pwhash','exec','proc_open','posix_geteuid','posix_getpwnam','openssl_encrypt','openssl_decrypt',
				'sodium_crypto_aead_xchacha20poly1305_ietf_encrypt','sodium_crypto_pwhash_str','sem_get','sem_acquire','sem_remove']] as $field=>$required) {
			$items = get_object_vars($report->{$field});
			if ($field === 'functions' && count($items) !== count($required)) {
				// Published v1 probes reported the exact capability set for their release.
				$omitted = match ($report->module_version) {
					'0.1.9-beta' => ['fsync','sodium_crypto_pwhash','sem_get','sem_acquire','sem_remove'],
					'0.2.0-beta' => ['fsync','sodium_crypto_pwhash'],
					default => [],
				};
				$required = array_diff($required, $omitted);
			}
			if (count($items) !== count($required)) { return 'apache_probe_invalid_schema'; }
			foreach ($required as $name) {
				if (!is_bool($items[$name] ?? null)) { return 'apache_probe_invalid_schema'; }
				if (!$items[$name]) { $expectedMissing[] = $field === 'functions' ? $name.'_enabled' : $name; }
			}
		}
		if (!$report->runtime_account_ok) { $expectedMissing[] = 'web_runtime_must_run_as_asterisk'; }
		if (version_compare($report->php_version, '8.2.0', '<')) { $expectedMissing[] = 'php_8_2_or_newer'; }
		// The served endpoint evaluates its authenticated distribution policy in the actual web SAPI.
		if (in_array('php_security_floor', $report->missing, true)) { $expectedMissing[] = 'php_security_floor'; }
		foreach ($report->missing as $name) { if (!is_string($name)) { return 'apache_probe_invalid_schema'; } }
		sort($expectedMissing, SORT_STRING); sort($report->missing, SORT_STRING);
		if ($report->missing !== $expectedMissing || $report->ok !== !$expectedMissing || $report->ok !== ($status === 200)) {
			return 'apache_probe_invalid_schema';
		}
		if ($report->module_version !== $expectedVersion) { return 'apache_probe_version_mismatch'; }
		foreach ($expectedMissing as $name) { $missing[$name] = true; }
		return $report->ok ? 'ok' : 'apache_probe_runtime_failed';
	}

	/** Inspect every qualified response. Preserve negative SLL evidence even if another listener is healthy. */
	public static function servedRuntimeResult(iterable $observations, string $expectedVersion): array
	{
		$categories = []; $ports = []; $statuses = []; $missing = []; $count = 0; $incomplete = false;
		$started = hrtime(true);
		foreach ($observations as $observation) {
			$count++;
			$category = self::servedRuntimeCategory($observation, $expectedVersion, $missing);
			$categories[$category] = true;
			$port = $observation['port'] ?? 0;
			if (is_int($port) && $port > 0 && $port <= 65535) { $ports[$port] = true; }
			$status = $observation['status'] ?? 0;
			if (is_int($status) && $status >= 0 && $status <= 599) { $statuses[$status] = true; }
			$incomplete = $incomplete || ($observation['transport_error'] ?? '') === 'budget_exhausted';
		}
		$category = 'apache_no_qualified_route'; $conflicting = false;
		foreach (['apache_probe_version_mismatch','apache_probe_runtime_failed','apache_probe_invalid_schema'] as $failure) {
			if (isset($categories[$failure])) {
				$category = $failure; $conflicting = isset($categories['ok']); break;
			}
		}
		if ($category === 'apache_no_qualified_route' && $count) {
			$category = $incomplete ? 'apache_probe_timeout' : (isset($categories['ok']) ? 'ok' : array_key_first($categories));
		}
		return ['category'=>$category,'conflicting'=>$conflicting,'attempts'=>$count,'ports'=>array_keys($ports),
			'missing'=>array_keys($missing),'statuses'=>array_keys($statuses),'elapsed_ms'=>(int)((hrtime(true)-$started)/1000000)];
	}

	/** The root-side observer answers only whether its effective inventory still matches. */
	private static function verifyAuthorityEpoch(): void
	{
		$descriptor=getenv('SLS_LOCAL_WEB_GUARD_FD');
		if ($descriptor===false) { return; }
		if (!preg_match('/^[1-9][0-9]{0,4}$/D',$descriptor) || (int)$descriptor<3) {
			throw new \RuntimeException('apache_inventory_invalid');
		}
		static $stream;
		if (!$stream) { $stream=@fopen('php://fd/'.$descriptor,'r+'); }
		if (!$stream || !stream_set_timeout($stream,8) || fwrite($stream,'?')!==1 || fread($stream,1)!=='+') {
			throw new \RuntimeException('apache_inventory_changed');
		}
	}

	public static function responses($publicHost, $path, array $headers, $timeoutSeconds, $vhostDump = null, $configurationDump = null, ?array &$diagnostics = null)
	{
			if ((!is_int($timeoutSeconds) && !is_float($timeoutSeconds)) || !is_finite((float)$timeoutSeconds) || $timeoutSeconds <= 0
				|| count($headers) > 32) { throw new \RuntimeException('Local Apache verification rejected invalid request bounds.'); }
		$route = self::requestPath($path);
			$requestHeaders = []; $sensitive = false;
		foreach ($headers as $header) {
				if (!is_string($header)) { throw new \RuntimeException('Local Apache verification rejected an invalid probe header.'); }
				$header = trim($header);
				if (!preg_match('/^[A-Za-z0-9-]{1,64}:[^\x00-\x08\x0a-\x1f\x7f]{0,8192}$/D', $header)) {
				throw new \RuntimeException('Local Apache verification rejected an invalid probe header.');
			}
				$name = strtolower(substr($header, 0, (int)strpos($header, ':')));
				if (!in_array($name, ['accept','cache-control','authorization'],true)) {
					throw new \RuntimeException('Local Apache verification rejected an unsupported request header.');
				}
				if (!in_array($name, ['accept','cache-control'], true)) { $sensitive = true; }
			$requestHeaders[] = $header;
		}
		$deadline = hrtime(true) / 1000000000 + 25;
			$targets = self::routeTargets($publicHost,$vhostDump,$configurationDump,$route,$diagnostics);
			if (!$targets && $sensitive) { throw new \RuntimeException('No independently qualified local PBX route matches this request. Credentials were not sent; run the root-assisted installation check.'); }

			foreach ($targets as $target) {
			if ($sensitive) {
				self::verifyAuthorityEpoch();
				$qualified=self::routeTargets($publicHost,$vhostDump,$configurationDump,$route);
				if (!in_array($target,$qualified,true)) {
					throw new \RuntimeException('apache_inventory_changed');
				}
			}
			$remaining = $deadline - hrtime(true) / 1000000000;
			if ($remaining <= 0) {
				yield ['status'=>0, 'headers'=>[], 'body'=>'', 'port'=>(int)parse_url($target['connect_url'], PHP_URL_PORT), 'transport_error'=>'budget_exhausted'];
				break;
			}
			if (!function_exists('curl_init') || !defined('CURLOPT_CONNECT_TO')) { throw new \RuntimeException('Local verification requires the qualified PHP cURL extension.'); }
			$body = ''; $responseHeaders = []; $headerBytes = 0; $headerLines = 0; $overflow = false;
			$milliseconds = max(1, (int)floor(min($remaining, max(1, min(10, (float)$timeoutSeconds))) * 1000));
			$handle = curl_init($target['url'] . $path);
			if ($handle === false) { throw new \RuntimeException('Local verification could not initialize its bounded transport.'); }
			try {
				$connection = parse_url($target['connect_url']);
				$options = [
					CURLOPT_HTTPGET => true, CURLOPT_RETURNTRANSFER => false,
					CURLOPT_RESOLVE => [$target['resolve']],
					// Match any URL spelling at this port: cURL canonicalizes
					// numeric host aliases before applying named DNS overrides.
					CURLOPT_CONNECT_TO => [':' . $connection['port'] . ':' . $connection['host'] . ':' . $connection['port']],
					CURLOPT_HTTPHEADER => array_merge(['Host: ' . $target['host_header']], $requestHeaders, ['Connection: close']),
					CURLOPT_PROXY => '', CURLOPT_NOPROXY => '*',
					CURLOPT_FOLLOWLOCATION => false, CURLOPT_MAXREDIRS => 0,
					CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
					CURLOPT_CONNECTTIMEOUT_MS => $milliseconds, CURLOPT_TIMEOUT_MS => $milliseconds,
					CURLOPT_NOSIGNAL => true,
					// Self-signed PBX TLS is checked over the independently qualified
					// loopback destination. The URL retains its real Host and SNI.
					CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0,
					CURLOPT_HEADERFUNCTION => static function ($unused, $line) use (&$responseHeaders, &$headerBytes, &$headerLines, &$overflow, $deadline) {
						$headerBytes += strlen($line); $headerLines++;
						if ($headerBytes > 32768 || $headerLines > 100 || hrtime(true) / 1000000000 >= $deadline) { $overflow = true; return 0; }
						$responseHeaders[] = rtrim($line, "\r\n"); return strlen($line);
					},
					CURLOPT_WRITEFUNCTION => static function ($unused, $chunk) use (&$body, &$overflow, $deadline) {
						if (strlen($body) + strlen($chunk) > 262144 || hrtime(true) / 1000000000 >= $deadline) { $overflow = true; return 0; }
						$body .= $chunk; return strlen($chunk);
					},
				];
				if (!curl_setopt_array($handle, $options)) { throw new \RuntimeException('Local verification could not enforce its transport bounds.'); }
				$complete = curl_exec($handle);
				$errno = curl_errno($handle);
				$failure = $errno === CURLE_OPERATION_TIMEDOUT ? 'timeout' : ($overflow ? 'response_limit' : 'unreachable');
				$status = $complete !== false && !$overflow && $errno === 0 ? (int)curl_getinfo($handle, CURLINFO_RESPONSE_CODE) : 0;
				if ($status === 0) { $responseHeaders = []; $body = ''; }
			} finally { curl_close($handle); }
			if ($sensitive) { self::verifyAuthorityEpoch(); }
			yield ['status' => $status, 'headers' => $responseHeaders, 'body' => $body,
				'port' => (int)$connection['port'], 'transport_error' => $status ? '' : $failure];
		}
	}
}
