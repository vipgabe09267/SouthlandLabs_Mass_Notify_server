<?php

namespace {
	if (!interface_exists('BMO')) {
		interface BMO
		{
		}
	}
	if (!function_exists('_')) {
		function _($message)
		{
			return $message;
		}
	}
	if (!class_exists('FreePBX')) {
		class FreePBX
		{
			public static function Config()
			{
				return new class {
					public function get($key)
					{
						return '';
					}
				};
			}
		}
	}
}

namespace FreePBX\modules\Backup {
	class BackupBase
	{
		protected $FreePBX;
		public $dependencies = [];
		public $configs = [];
		public $files = [];
		public $garbage = [];

		public function __construct($freepbx)
		{
			$this->FreePBX = $freepbx;
		}
		public function addDependency($dependency)
		{
			$this->dependencies[] = $dependency;
		}
		public function addConfigs($configs)
		{
			$this->configs = $configs;
		}
		public function addFile($filename, $path, $base, $type)
		{
			$this->files[] = compact('filename', 'path', 'base', 'type');
		}
		public function addGarbage($path)
		{
			$this->garbage[] = $path;
		}
	}

	class RestoreBase
	{
		protected $FreePBX;
		protected $tmpdir;
		protected $transactionId;
		public $data = [];
		private $configs;
		private $files;

		public function __construct($freepbx, array $configs, array $files, $tmpdir, $transactionId)
		{
			$this->FreePBX = $freepbx;
			$this->configs = $configs;
			$this->files = $files;
			$this->tmpdir = $tmpdir;
			$this->transactionId = $transactionId;
		}
		public function getConfigs()
		{
			return $this->configs;
		}
		public function getFiles()
		{
			return $this->files;
		}
	}
}

namespace {
	require_once __DIR__ . '/../slsmassnotifyserver/Slsmassnotifyserver.class.php';
	require_once __DIR__ . '/../slsmassnotifyserver/Backup.php';
	require_once __DIR__ . '/../slsmassnotifyserver/Restore.php';

	function slsAssert($condition, $message)
	{
		if (!$condition) {
			throw new \RuntimeException($message);
		}
	}

	function slsInvoke($object, $method, array $arguments = [])
	{
		$reflection = new \ReflectionMethod($object, $method);
		$reflection->setAccessible(true);
		return $reflection->invokeArgs($object, $arguments);
	}

	$moduleReflection = new \ReflectionClass(\FreePBX\modules\Slsmassnotifyserver::class);
	$module = $moduleReflection->newInstanceWithoutConstructor();
	$limits = [
		$module::SETTINGS_JSON => \FreePBX\modules\SlsConfigCrypto::MAX_FILE_BYTES,
		$module::PENDING_SETTINGS_JSON => \FreePBX\modules\SlsConfigCrypto::MAX_FILE_BYTES,
		$module::SCHEDULE_STATE_JSON => 10 * 1024 * 1024,
		$module::FREEPBX_RESTORE_MARKER => 32768,
		$module::TONES_DIR . '/Test_Tone-1.wav' => \SLS\MassNotify\SystemRecordings::MAX_TONE_BYTES,
	];
	foreach ($limits as $path => $size) {
		slsAssert(slsInvoke($module, 'nativeRestoreTargetLimit', [$path]) === $size, 'Restore size policy diverged.');
	}
	slsAssert($module::NATIVE_BACKUP_MAX_CONFIG_BYTES === \FreePBX\modules\SlsConfigCrypto::MAX_PLAIN_BYTES,
		'Plaintext backup capacity and configuration writer disagree.');
	foreach ([$module::TONES_DIR . '/Demo.mp3', $module::TONES_DIR . '/nested/Demo.wav', $module::SETTINGS_JSON . '.old'] as $path) {
		try { slsInvoke($module, 'nativeRestoreTargetLimit', [$path]); }
		catch (\RuntimeException $error) { continue; }
		throw new \RuntimeException('An unrelated file inherited a native restore limit.');
	}

	$pcm = pack('vvVVvv', 1, 1, 8000, 16000, 2, 16);
	$waveBody = 'WAVEfmt ' . pack('V', 16) . $pcm . 'data' . pack('V', 2) . "\0\0";
	$validWave = 'RIFF' . pack('V', strlen($waveBody)) . $waveBody;
	slsInvoke($module, 'validateNativeWaveContents', [$validWave, 'fixture']);
	foreach ([
		$validWave . "\0",
		'RIFF' . pack('V', strlen($waveBody)) . substr($waveBody, 0, 12) . pack('V', 44100) . substr($waveBody, 16),
		'RIFF' . pack('V', strlen($waveBody) - 1) . $waveBody,
	] as $invalidWave) {
		$rejected = false;
		try { slsInvoke($module, 'validateNativeWaveContents', [$invalidWave, 'fixture']); }
		catch (\RuntimeException $error) { $rejected = true; }
		slsAssert($rejected, 'A malformed or incompatible restored WAV was accepted.');
	}

	$ledgerRaw = json_encode([
		'version' => 1,
		'occurrences' => [
			'occ_past' => [
				'occurrence_id' => 'occ_past',
				'run_at_utc' => '2026-01-01T12:00:00Z',
				'state' => 'pending',
			],
		],
		'worker' => [],
	], JSON_PRETTY_PRINT) . "\n";
	$ledger = slsInvoke($module, 'validateNativeScheduleLedger', [$ledgerRaw]);
	slsAssert(($ledger['occurrences']['occ_past']['state'] ?? '') === 'pending', 'Valid schedule journal was rejected.');

	$ambiguousLedger = '{"version":1,"occurrences":{"completed":{"state":"success"}},"occurrences":{}}';
	$rejected = false;
	try { slsInvoke($module, 'validateNativeScheduleLedger', [$ambiguousLedger]); }
	catch (\Throwable $error) { $rejected = true; }
	slsAssert($rejected, 'Duplicate schedule fields silently discarded completed delivery history.');
	$optionalRoot=sys_get_temp_dir().'/sls-optional-backup-'.bin2hex(random_bytes(8)); mkdir($optionalRoot,0700);
	try {
		$path=$optionalRoot.'/journal';
		slsAssert(slsInvoke($module,'readOptionalNativeBackupFile',[$path,4096,'unsafe evidence'])===null,
			'An absent optional journal was fabricated.');
		symlink($optionalRoot.'/missing-target',$path); $rejected=false;
		try { slsInvoke($module,'readOptionalNativeBackupFile',[$path,4096,'unsafe evidence']); }
		catch (\RuntimeException $error) { $rejected=$error->getMessage()==='unsafe evidence'; }
		slsAssert($rejected && is_link($path),'A broken journal link was omitted or modified instead of rejected.');
		unlink($path); file_put_contents($path,$ledgerRaw);
		slsAssert(slsInvoke($module,'readOptionalNativeBackupFile',[$path,4096,'unsafe evidence'])===$ledgerRaw,
			'A valid optional journal was lost.');
	} finally { @unlink($optionalRoot.'/journal'); rmdir($optionalRoot); }

	$settings = [
		'enabled' => '0',
		'setup' => ['completed' => '1'],
		'ami' => ['username' => 'slsmassnotify', 'password' => 'test-secret', 'host' => '127.0.0.1', 'port' => 5038],
		'control_api' => ['enabled' => '0', 'api_key' => 'abcdefghijklmnopqrstuvwxyz123456'],
		'sipnotify' => [],
		'desktop_clients' => [],
		'announcement_groups' => [],
		'scheduled_announcements' => [[
			'id' => 'sched_one',
			'name' => 'Restore safety test',
			'enabled' => '1',
			'targets' => ['extensions' => ['1000']],
			'occurrences' => [
				['id' => 'occ_past', 'run_at_utc' => '2026-01-01T12:00:00Z'],
				['id' => 'occ_future', 'run_at_utc' => '2030-01-01T12:00:00Z'],
			],
		]],
		'discord_webhooks' => [],
		'generic_webhooks' => [],
	];
	$configRaw = json_encode($settings, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
	$validatedSettings = slsInvoke($module, 'validateNativeBackupConfig', [$configRaw]);
	// Saved optional configuration is portable even when its devices/accounts do
	// not yet exist on the replacement PBX. Native backup must validate these
	// namespaces structurally rather than reject them as unknown top-level keys.
	$featureSettings = $settings;
	$featureSettings['operator_access'] = ['schema' => 1, 'enabled' => true, 'accounts' => [[
		'id' => 'api_' . str_repeat('a', 24), 'username' => 'restored-admin', 'name' => 'Restored administrator',
		'role' => 'administrator', 'enabled' => true, 'source' => 'database', 'identity' => str_repeat('b', 64),
	]]];
	$featureSettings['automations'] = ['schema' => 1, 'rules' => [], 'actions' => []];
	$featureSettings['desktop_auth_key'] = base64_encode(random_bytes(32));
	$featureSettings['desktop_clients'] = [[
		'client_id' => 'cli_west', 'username' => 'west', 'enabled' => '1',
		'password_enc' => slsInvoke($module, 'encryptDesktopPassword', ['fixture-only', $featureSettings]),
	]];
	$featureSettings['live_paging'] = \SLS\MassNotify\LivePagingConfig::normalize([
		'enabled' => '1', 'extension' => '700', 'groups' => [[
			'group_id' => 'paging_staff', 'menu_number' => 1, 'name' => 'Staff',
			'extensions' => [], 'desktop_client_ids' => ['cli_west'], 'allowed_callers' => ['1000'],
			'pin_hash' => password_hash('0123', PASSWORD_DEFAULT),
		]],
	]);
	$featureRaw = json_encode($featureSettings, JSON_THROW_ON_ERROR);
	$featureValidated = slsInvoke($module, 'validateNativeBackupConfig', [$featureRaw]);
	slsAssert($featureValidated['operator_access'] === $featureSettings['operator_access']
		&& $featureValidated['automations'] === $featureSettings['automations'], 'Native backup discarded valid optional account/trigger settings.');
	foreach ([['operator_access', ['schema' => 1, 'accounts' => [['enabled' => true]]]],
		['automations', ['schema' => 1, 'rules' => [], 'actions' => [], 'unexpected' => true]],
		['unrecognized_namespace', []]] as [$key, $value]) {
		$invalidSettings = $featureSettings; $invalidSettings[$key] = $value; $rejected = false;
		try { slsInvoke($module, 'validateNativeBackupConfig', [json_encode($invalidSettings, JSON_THROW_ON_ERROR)]); }
		catch (\RuntimeException $error) { $rejected = true; }
		slsAssert($rejected, 'Native backup accepted structurally invalid or unknown configuration: ' . $key);
	}
	$timezone = slsInvoke($module, 'getPbxDateTimeZone');
	$featureRestored = slsInvoke($module, 'prepareNativeRestoredScheduleState', [[
		'raw' => $featureRaw, 'settings' => $featureValidated,
	], ['raw' => $ledgerRaw, 'data' => $ledger], $timezone->getName(), strtotime('2027-01-01T00:00:00Z')]);
	$restoredFeatures = json_decode($featureRestored['config_raw'], true);
	slsAssert($restoredFeatures['live_paging'] === $featureSettings['live_paging']
		&& $restoredFeatures['desktop_clients'] === $featureSettings['desktop_clients'],
		'Native restore changed a desktop listener, its group, caller scope or PIN.');
	slsAssert($restoredFeatures['operator_access']['accounts'][0]['enabled'] === false,
		'Native restore reactivated an operator account without administrator review.');
	slsAssert($restoredFeatures['operator_access']['accounts'][0]['identity'] === str_repeat('b', 64)
		&& $featureValidated['operator_access']['accounts'][0]['enabled'] === true,
		'Native restore lost account identity evidence or mutated its original settings.');
	$prepared = slsInvoke($module, 'prepareNativeRestoredScheduleState', [[
		'raw' => $configRaw,
		'settings' => $validatedSettings,
	], [
		'raw' => $ledgerRaw,
		'data' => $ledger,
	], $timezone->getName(), strtotime('2027-01-01T00:00:00Z')]);
	$preparedLedger = json_decode($prepared['schedule_raw'], true);
	slsAssert(($preparedLedger['occurrences']['occ_past']['state'] ?? '') === 'uncertain', 'Past pending occurrence was not made replay-safe.');
	slsAssert(!isset($preparedLedger['occurrences']['occ_future']), 'Future occurrence was incorrectly marked complete.');
	$preparedSettings = json_decode($prepared['config_raw'], true);
	slsAssert(($preparedSettings['control_api']['enabled'] ?? '1') === '0', 'Restore left the Control API enabled.');
	slsAssert(($preparedSettings['control_api']['api_key'] ?? '') !== $settings['control_api']['api_key'], 'Restore reused the source PBX legacy API key.');

	$withoutLedger = slsInvoke($module, 'prepareNativeRestoredScheduleState', [[
		'raw' => $configRaw,
		'settings' => $validatedSettings,
	], null, $timezone->getName(), strtotime('2027-01-01T00:00:00Z')]);
	$disabledSettings = json_decode($withoutLedger['config_raw'], true);
	slsAssert(($disabledSettings['scheduled_announcements'][0]['enabled'] ?? '1') === '0', 'Missing journal did not disable schedules.');
	slsAssert($withoutLedger['schedule_present'] === true, 'Replay-safe replacement journal was not created.');

	$voiceSettings = $validatedSettings;
	$voiceSettings['outbound_voice'] = ['enabled' => '1', 'daily_call_limit' => 20,
		'acknowledgement_required' => true, 'ack_timeout_seconds' => 10, 'recipients' => []];
	$voiceRaw = json_encode($voiceSettings, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
	$voiceRestored = slsInvoke($module, 'prepareNativeRestoredScheduleState', [[
		'raw' => $voiceRaw, 'settings' => slsInvoke($module, 'validateNativeBackupConfig', [$voiceRaw]),
	], ['raw' => $ledgerRaw, 'data' => $ledger], $timezone->getName(), strtotime('2027-01-01T00:00:00Z')]);
	$restoredVoice = json_decode($voiceRestored['config_raw'], true)['outbound_voice'];
	slsAssert($restoredVoice['enabled'] === '0', 'Restore left external calling enabled with unreviewed daily usage.');
	slsAssert($restoredVoice['daily_call_limit'] === 20 && $restoredVoice['acknowledgement_required'] === true,
		'Restore discarded the external call policy.');
	slsAssert(strpos(implode(' ', $voiceRestored['warnings']), 'Pre-restore call usage') !== false,
		'Restore did not explain why external calling needs review.');
	slsAssert($voiceSettings['outbound_voice']['enabled'] === '1', 'Restore mutated its source configuration.');
	$weatherSettings = $validatedSettings;
	$weatherSettings['enabled'] = '1';
	$weatherSettings['xweather'] = ['enabled' => '1'];
	$weatherRaw = json_encode($weatherSettings) . "\n";
	$weatherRestored = slsInvoke($module, 'prepareNativeRestoredScheduleState', [[
		'raw' => $weatherRaw, 'settings' => $weatherSettings,
	], ['raw' => $ledgerRaw, 'data' => $ledger], $timezone->getName(), strtotime('2027-01-01T00:00:00Z')]);
	$restoredWeather = json_decode($weatherRestored['config_raw'], true);
	slsAssert($restoredWeather['enabled'] === '0' && $restoredWeather['xweather']['enabled'] === '0', 'Restore automatically rearmed weather without live deduplication/storm state.');
	slsAssert(strpos(implode(' ', $weatherRestored['warnings']), 'do not assume a restored storm has cleared') !== false, 'Weather restore omitted its current-storm warning.');

	$configHash = str_repeat('a', 64);
	$manifest = [
		'schema_version' => 1,
		'module' => 'slsmassnotifyserver',
		'module_version' => '0.1.0',
		'created_at' => '2026-08-15T12:00:00Z',
		'source_timezone' => 'UTC',
		'files' => [
			'config' => [
				'type' => 'slsmassnotify-config',
				'archive_name' => 'protected-config.json',
				'restore_name' => 'mass-notifications.config',
				'bytes' => 100,
				'sha256' => $configHash,
			],
			'schedule' => null,
			'tones' => [],
		],
	];
	$validatedManifest = slsInvoke($module, 'validateNativeBackupManifest', [$manifest]);
	slsAssert(($validatedManifest['files']['config']['bytes'] ?? 0) === 100, 'Valid native manifest was rejected.');
	slsAssert($validatedManifest['files']['operational'] === null, 'Older backups were made incompatible by the recovery-evidence addition.');
	slsAssert(!isset($validatedManifest['admin_workspace']), 'A legacy backup must leave local page settings alone.');
	$page = ['access' => 'paused', 'start' => 'announce'];
	$withPage = slsInvoke($module, 'validateNativeBackupManifest', [$manifest + ['admin_workspace' => $page]]);
	slsAssert(($withPage['admin_workspace'] ?? null) === $page, 'Dedicated page settings were lost on restore.');
	foreach ([null, false, [], ['access' => 'open'], ['start' => 'unknown', 'access' => 'open'],
		['start' => ['logs'], 'access' => 'open'], ['access' => 'enabled', 'start' => 'logs'],
		$page + ['mode' => 'both'], $page + ['revision' => '0']] as $invalidPage) {
		$rejected = false;
		try { slsInvoke($module, 'validateNativeBackupManifest', [$manifest + ['admin_workspace' => $invalidPage]]); }
		catch (\RuntimeException $error) { $rejected = true; }
		slsAssert($rejected, 'Invalid page data was accepted for restore.');
	}
	$withEvidence = $manifest;
	$withEvidence['files']['operational'] = ['type' => 'slsmassnotify-operational', 'archive_name' => 'operational-evidence.jsonl',
		'restore_name' => 'operational-evidence.jsonl', 'bytes' => 100, 'sha256' => str_repeat('b', 64)];
	slsAssert(slsInvoke($module, 'validateNativeBackupManifest', [$withEvidence])['files']['operational']['bytes'] === 100, 'Operational evidence inventory was rejected.');
	$withEvidence['files']['operational']['bytes'] = 128 * 1024 * 1024 + 1;
	$overLimit = false;
	try { slsInvoke($module, 'validateNativeBackupManifest', [$withEvidence]); } catch (\RuntimeException $error) { $overLimit = true; }
	slsAssert($overLimit, 'Operational evidence exceeded the native manifest bound.');
	$unsafeManifest = $manifest;
	$unsafeManifest['files']['config']['archive_name'] = '../protected-config.json';
	$unsafeRejected = false;
	try {
		slsInvoke($module, 'validateNativeBackupManifest', [$unsafeManifest]);
	} catch (\RuntimeException $e) {
		$unsafeRejected = true;
	}
	slsAssert($unsafeRejected, 'Manifest traversal filename was accepted.');

	$restoreRoot = sys_get_temp_dir() . '/sls-native-restore-test-' . bin2hex(random_bytes(4));
	$restoreFiles = $restoreRoot . '/files/private';
	slsAssert(mkdir($restoreFiles, 0700, true), 'Unable to create test restore directory.');
	$restoreConfig = $restoreFiles . '/protected-config.json';
	slsAssert(file_put_contents($restoreConfig, $configRaw, LOCK_EX) === strlen($configRaw), 'Unable to create test restore config.');
	$restoreTone = $restoreFiles . '/tone--fixture.wav';
	slsAssert(file_put_contents($restoreTone, $validWave, LOCK_EX) === strlen($validWave), 'Unable to create test restore tone.');
	$payloadManifest = $manifest;
	$payloadManifest['files']['config']['bytes'] = strlen($configRaw);
	$payloadManifest['files']['config']['sha256'] = hash('sha256', $configRaw);
	$payloadManifest['files']['tones'][] = [
		'type' => 'slsmassnotify-tone',
		'archive_name' => 'tone--fixture.wav',
		'restore_name' => 'fixture.wav',
		'bytes' => strlen($validWave),
		'sha256' => hash('sha256', $validWave),
	];
	$payloadManifest = slsInvoke($module, 'validateNativeBackupManifest', [$payloadManifest]);
	$restoreFileObject = new class($restoreConfig) {
		private $path;
		public function __construct($path)
		{
			$this->path = $path;
		}
		public function getType()
		{
			return 'slsmassnotify-config';
		}
		public function getFilename()
		{
			return 'protected-config.json';
		}
		public function getPathname()
		{
			return $this->path;
		}
	};
	$restoreToneObject = new class($restoreTone) {
		private $path;
		public function __construct($path) { $this->path = $path; }
		public function getType() { return 'slsmassnotify-tone'; }
		public function getFilename() { return 'tone--fixture.wav'; }
		public function getPathname() { return $this->path; }
	};
	$loadedPayload = slsInvoke($module, 'loadNativeRestorePayload', [$payloadManifest, [$restoreFileObject, $restoreToneObject], $restoreRoot]);
	slsAssert(($loadedPayload['config']['raw'] ?? '') === $configRaw, 'Verified extracted config was not loaded byte-for-byte.');
	slsAssert(count($loadedPayload['tones'] ?? []) === 1 && ($loadedPayload['tones'][0]['name'] ?? '') === 'fixture',
		'A complete custom tone larger than its WAV header was rejected during native restore loading.');
	file_put_contents($restoreConfig, $configRaw . " ", LOCK_EX);
	$tamperRejected = false;
	try {
		slsInvoke($module, 'loadNativeRestorePayload', [$payloadManifest, [$restoreFileObject, $restoreToneObject], $restoreRoot]);
	} catch (\RuntimeException $e) {
		$tamperRejected = true;
	}
	slsAssert($tamperRejected, 'Tampered extracted config passed manifest verification.');

	// A native backup restores without access to the source PBX keyring.
	$keyId = bin2hex(random_bytes(16));
	$backupKeyring = ['format' => \FreePBX\modules\SlsConfigCrypto::KEYRING_FORMAT, 'active' => $keyId,
		'keys' => [$keyId => ['created_at' => time(), 'key' => base64_encode(random_bytes(32))]]];
	$encryptedConfig = \FreePBX\modules\SlsConfigCrypto::encodeWithKeyring($settings, $backupKeyring);
	$keyRaw = json_encode($backupKeyring, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n";
	$restoreKey = $restoreFiles . '/protected-config-key.json';
	file_put_contents($restoreConfig, $encryptedConfig);
	file_put_contents($restoreKey, $keyRaw);
	chmod($restoreConfig, 0600); chmod($restoreKey, 0600);
	$encryptedManifest = $manifest;
	$encryptedManifest['files']['config']['bytes'] = strlen($encryptedConfig);
	$encryptedManifest['files']['config']['sha256'] = hash('sha256', $encryptedConfig);
	$encryptedManifest['files']['key'] = ['type' => 'slsmassnotify-config-key', 'archive_name' => 'protected-config-key.json',
		'restore_name' => 'protected-config-key.json', 'bytes' => strlen($keyRaw), 'sha256' => hash('sha256', $keyRaw)];
	$encryptedManifest = slsInvoke($module, 'validateNativeBackupManifest', [$encryptedManifest]);
	$restoreKeyObject = new class($restoreKey) {
		private $path;
		public function __construct($path) { $this->path = $path; }
		public function getType() { return 'slsmassnotify-config-key'; }
		public function getFilename() { return 'protected-config-key.json'; }
		public function getPathname() { return $this->path; }
	};
	$encryptedPayload = slsInvoke($module, 'loadNativeRestorePayload', [$encryptedManifest, [$restoreFileObject, $restoreKeyObject], $restoreRoot]);
	slsAssert($encryptedPayload['config']['settings'] === $validatedSettings, 'Portable encrypted native backup changed restored settings.');
	slsAssert(json_decode($encryptedPayload['config']['raw'], true) === $settings, 'Encrypted backup was not decoded for replay-safe restore preparation.');
	$missingKeyManifest = $encryptedManifest;
	$missingKeyManifest['files']['key'] = null;
	$missingKeyRejected = false;
	try { slsInvoke($module, 'loadNativeRestorePayload', [$missingKeyManifest, [$restoreFileObject], $restoreRoot]); }
	catch (\RuntimeException $error) { $missingKeyRejected = strpos($error->getMessage(), 'missing its recovery key') !== false; }
	slsAssert($missingKeyRejected, 'Encrypted native backup silently relied on a machine-local key or plaintext fallback.');
	$wrongKeyring = $backupKeyring;
	$wrongKeyring['keys'][$keyId]['key'] = base64_encode(random_bytes(32));
	$wrongKeyRaw = json_encode($wrongKeyring, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n";
	file_put_contents($restoreKey, $wrongKeyRaw);
	$wrongKeyManifest = $encryptedManifest;
	$wrongKeyManifest['files']['key']['bytes'] = strlen($wrongKeyRaw);
	$wrongKeyManifest['files']['key']['sha256'] = hash('sha256', $wrongKeyRaw);
	$wrongKeyRejected = false;
	try { slsInvoke($module, 'loadNativeRestorePayload', [$wrongKeyManifest, [$restoreFileObject, $restoreKeyObject], $restoreRoot]); }
	catch (\RuntimeException $error) { $wrongKeyRejected = strpos($error->getMessage(), 'failed authentication') !== false; }
	slsAssert($wrongKeyRejected, 'Wrong native backup recovery key was accepted.');
	unlink($restoreKey);
	unlink($restoreConfig);
	unlink($restoreTone);
	rmdir($restoreFiles);
	rmdir(dirname($restoreFiles));
	rmdir($restoreRoot);

	$fakeSnapshotModule = new class {
		public $restoreArguments = null;
		public $repairs = [];
		public function postRestoreHook($id) { $this->repairs[] = $id; }
		public function createFreePbxBackupSnapshot($transaction)
		{
			return [
				'manifest' => ['transaction' => $transaction],
				'files' => [['filename' => 'protected-config.json', 'path' => '/tmp/private', 'type' => 'slsmassnotify-config']],
				'garbage' => '/tmp/private',
			];
		}
		public function restoreFreePbxBackupSnapshot(...$arguments)
		{
			$this->restoreArguments = $arguments;
		}
	};
	$fakeFreePbx = new \stdClass();
	$fakeFreePbx->Slsmassnotifyserver = $fakeSnapshotModule;
	$backupAdapter = new \FreePBX\modules\Slsmassnotifyserver\Backup($fakeFreePbx);
	$backupAdapter->runBackup('job', 'tx-123');
	slsAssert($backupAdapter->dependencies === ['recordings'], 'Recordings dependency was not registered.');
	slsAssert(count($backupAdapter->files) === 1 && $backupAdapter->garbage === ['/tmp/private'], 'Backup adapter did not register snapshot lifecycle data.');

	$restoreAdapter = new \FreePBX\modules\Slsmassnotifyserver\Restore(
		$fakeFreePbx,
		['native_backup' => $manifest],
		[],
		'/tmp/restore-test',
		'tx-restore'
	);
	$restoreAdapter->runRestore();
	slsAssert(($fakeSnapshotModule->restoreArguments[3] ?? '') === 'tx-restore', 'Restore adapter did not forward its transaction ID.');

	slsAssert(!$fakeSnapshotModule->repairs, 'An unknown restore type must await the native hook.');
	$restoreAdapter->data['backupInfo'] = ['modules' => ['slsmassnotifyserver', 'core']];
	$restoreAdapter->runRestore();
	slsAssert(!$fakeSnapshotModule->repairs, 'Multi-module repair ran before other modules completed.');
	slsAssert(($fakeSnapshotModule->restoreArguments[4] ?? null) === true, 'A restore without Manager must keep the local AMI account.');
	foreach ([['modules'=>['slsmassnotifyserver'=>'1','manager'=>'17']],
		['processorder'=>[['module'=>'slsmassnotifyserver'],['module'=>'manager']]]] as $batch) {
		$restoreAdapter->data['backupInfo'] = $batch;
		$restoreAdapter->runRestore();
		slsAssert(($fakeSnapshotModule->restoreArguments[4] ?? null) === false, 'A restore including the Manager table must use the paired account.');
	}
	$restoreAdapter->data['backupInfo'] = ['module' => ['rawname' => 'slsmassnotifyserver'], 'moddata' => ['dependencies' => ['recordings']]];
	$restoreAdapter->runRestore();
	slsAssert($fakeSnapshotModule->repairs === ['tx-restore'], 'Single-module restore left integration repair pending.');
	slsAssert(($fakeSnapshotModule->restoreArguments[4] ?? null) === true, 'Single-module restore did not retain local AMI.');

	$fakeBackupJobs = new class {
		public $data = [
			'backupList' => ['module-job' => true, 'files-only-job' => true],
			'modules_module-job' => ['core' => true, 'recordings' => true],
			'modules_files-only-job' => [],
		];
		public $storage = [];
		public function getStorageById($id) { return $this->storage[$id] ?? []; }
		public $changes = [];
		public function getAll($id)
		{
			return $this->data[$id] ?? [];
		}
		public function setConfig($setting, $value, $id)
		{
			$this->changes[] = [$setting, $value, $id];
			$this->data[$id][$setting] = $value;
		}
	};
	$fakeEnrollmentFreePbx = new \stdClass();
	$fakeEnrollmentFreePbx->Modules = new class {
		public function checkStatus($module)
		{
			return $module === 'backup';
		}
	};
	$fakeEnrollmentFreePbx->Backup = $fakeBackupJobs;
	$enrollmentModule = new \FreePBX\modules\Slsmassnotifyserver($fakeEnrollmentFreePbx);
	$enrollment = $enrollmentModule->ensureFreePbxBackupEnrollment();
	slsAssert($enrollment['success'] && $enrollment['changed'] === 0 && !$fakeBackupJobs->changes,
		'Installation must preserve module-based and custom-only jobs.');
	$fakeBackupJobs->data['modules_module-job']['slsmassnotifyserver'] = false;
	slsAssert($enrollmentModule->ensureFreePbxBackupEnrollment()['enrolled'] === 0 && !$fakeBackupJobs->changes,
		'Explicit backup exclusions must survive repair.');
	$fakeBackupJobs->data['modules_module-job']['slsmassnotifyserver'] = true;
	$health = $enrollmentModule->getFreePbxBackupHealth();
	slsAssert($health['state'] === 'warning' && $health['enrolled'] === 1 && !$health['with_storage'],
		'A selected job without a destination cannot provide backup coverage.');
	$fakeBackupJobs->storage['module-job'] = ['Local_fixture'];
	$health = $enrollmentModule->getFreePbxBackupHealth();
	slsAssert($health['state'] === 'ok' && $health['with_storage'] === 1 && !$fakeBackupJobs->changes,
		'Health must read the existing storage selection without editing the job.');
	$removeEnrollment = (new \ReflectionClass($enrollmentModule))->getMethod('removeFreePbxBackupEnrollment');
	$removeEnrollment->setAccessible(true);
	$removeEnrollment->invoke($enrollmentModule);
	slsAssert(count($fakeBackupJobs->changes) === 1
		&& $fakeBackupJobs->changes[0] === ['slsmassnotifyserver', false, 'modules_module-job'],
		'Uninstall did not remove only the stale Mass Notifications module selection.');

	$emptyBackupJobs = new class {
		public function getAll($id)
		{
			return [];
		}
	};
	$emptyJobsFreePbx = new \stdClass();
	$emptyJobsFreePbx->Modules = new class {
		public function checkStatus($module)
		{
			return $module === 'backup';
		}
	};
	$emptyJobsFreePbx->Backup = $emptyBackupJobs;
	$emptyJobsHealth = (new \FreePBX\modules\Slsmassnotifyserver($emptyJobsFreePbx))->getFreePbxBackupHealth();
	slsAssert(($emptyJobsHealth['state'] ?? '') === 'warning'
		&& ($emptyJobsHealth['native_adapter'] ?? false) === true
		&& (int)($emptyJobsHealth['jobs'] ?? -1) === 0,
		'An available adapter alone does not provide a retained backup.');

	echo "FreePBX native backup/restore tests passed.\n";
}
