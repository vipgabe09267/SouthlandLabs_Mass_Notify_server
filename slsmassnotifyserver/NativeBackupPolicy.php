<?php
namespace FreePBX\modules;

/** Native backup format and restore limits shared by FreePBX and local imports.
 * The module owns file locks, staging, activation and recovery.
 */
trait SlsNativeBackupPolicy
{
	const NATIVE_BACKUP_SCHEMA_VERSION = 1;
	const NATIVE_BACKUP_MAX_CONFIG_BYTES = SlsConfigCrypto::MAX_PLAIN_BYTES;
	const NATIVE_BACKUP_MAX_LEDGER_BYTES = 10 * 1024 * 1024;
	const NATIVE_BACKUP_MAX_TONES = \SLS\MassNotify\SystemRecordings::MAX_CUSTOM_TONES;
	const NATIVE_BACKUP_MAX_TONE_BYTES = \SLS\MassNotify\SystemRecordings::MAX_TONE_BYTES;
	const NATIVE_BACKUP_MAX_TONES_BYTES = \SLS\MassNotify\SystemRecordings::MAX_TOTAL_BYTES;

	private function normalizeNativeBackupTransactionId($value)
	{
		$value = preg_replace('/[^A-Za-z0-9_.-]+/', '-', trim((string)$value));
		$value = trim((string)$value, '.-');
		return substr($value !== '' ? $value : 'transaction', 0, 80);
	}

	private function nativeRestoreTargetLimit($path)
	{
		$path = (string)$path;
		if ($path === self::SETTINGS_JSON || $path === self::PENDING_SETTINGS_JSON) {
			return \FreePBX\modules\SlsConfigCrypto::MAX_FILE_BYTES;
		}
		if ($path === self::SCHEDULE_STATE_JSON) {
			return self::NATIVE_BACKUP_MAX_LEDGER_BYTES;
		}
		if ($path === self::FREEPBX_RESTORE_MARKER) {
			return 32768;
		}
		if (dirname($path) === self::TONES_DIR && substr($path, -4) === '.wav') {
			$this->assertNativeToneName(basename($path, '.wav'));
			return self::NATIVE_BACKUP_MAX_TONE_BYTES;
		}
		throw new \RuntimeException(_('A native restore attempted to modify an unsupported destination.'));
	}

	private function nativeBackupFileManifest($type, $archiveName, $restoreName, $path)
	{
		$bytes = @filesize($path);
		$hash = @hash_file('sha256', $path);
		if (!is_int($bytes) || $bytes < 1 || !is_string($hash) || !preg_match('/^[a-f0-9]{64}$/', $hash)) {
			throw new \RuntimeException(_('Unable to hash a protected backup staging file.'));
		}
		return [
			'type' => (string)$type,
			'archive_name' => (string)$archiveName,
			'restore_name' => (string)$restoreName,
			'bytes' => $bytes,
			'sha256' => $hash,
		];
	}

	private function validateNativeBackupManifest(array $manifest)
	{
		if ((int)($manifest['schema_version'] ?? 0) !== self::NATIVE_BACKUP_SCHEMA_VERSION) {
			throw new \RuntimeException(_('This Mass Notifications backup schema is not supported by the installed module.'));
		}
		if (!hash_equals('slsmassnotifyserver', (string)($manifest['module'] ?? ''))) {
			throw new \RuntimeException(_('The native backup manifest belongs to a different module.'));
		}
		$moduleVersion = trim((string)($manifest['module_version'] ?? ''));
		if (strlen($moduleVersion) > 64 || !preg_match('/^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.]+)?$/', $moduleVersion)) {
			throw new \RuntimeException(_('The native backup manifest has an invalid module version.'));
		}
		$createdAt = trim((string)($manifest['created_at'] ?? ''));
		if ($createdAt === '' || strtotime($createdAt) === false) {
			throw new \RuntimeException(_('The native backup manifest has an invalid creation time.'));
		}
		$sourceTimezone = trim((string)($manifest['source_timezone'] ?? ''));
		try {
			new \DateTimeZone($sourceTimezone);
		} catch (\Throwable $e) {
			throw new \RuntimeException(_('The native backup manifest has an invalid source timezone.'));
		}
		$files = is_array($manifest['files'] ?? null) ? $manifest['files'] : [];
		if (!is_array($files['config'] ?? null) || !array_key_exists('schedule', $files) || !is_array($files['tones'] ?? null)) {
			throw new \RuntimeException(_('The native backup manifest is missing its protected file inventory.'));
		}

		$normalized = [
			'schema_version' => self::NATIVE_BACKUP_SCHEMA_VERSION,
			'module' => 'slsmassnotifyserver',
			'module_version' => $moduleVersion,
			'created_at' => $createdAt,
			'source_timezone' => $sourceTimezone,
			'files' => [
				'config' => $this->validateNativeBackupManifestRecord(
					$files['config'],
					'slsmassnotify-config',
					basename(self::SETTINGS_JSON),
					SlsConfigCrypto::MAX_FILE_BYTES
				),
				'key' => null,
				'schedule' => null,
				'tones' => [],
			],
		];
		if (($files['key'] ?? null) !== null) {
			if (!is_array($files['key'])) { throw new \RuntimeException(_('The encrypted configuration recovery-key inventory is invalid.')); }
			$normalized['files']['key'] = $this->validateNativeBackupManifestRecord(
				$files['key'], 'slsmassnotify-config-key', 'protected-config-key.json', SlsConfigCrypto::MAX_KEYRING_BYTES
			);
		}
		if ($files['schedule'] !== null) {
			if (!is_array($files['schedule'])) {
				throw new \RuntimeException(_('The native backup scheduling inventory is invalid.'));
			}
			$normalized['files']['schedule'] = $this->validateNativeBackupManifestRecord(
				$files['schedule'],
				'slsmassnotify-schedule',
				basename(self::SCHEDULE_STATE_JSON),
				self::NATIVE_BACKUP_MAX_LEDGER_BYTES
			);
		}
		$normalized['files']['sms'] = null;
		if (($files['sms'] ?? null) !== null) {
			if (!is_array($files['sms'])) {
				throw new \RuntimeException(_('The SMS continuity inventory is invalid.'));
			}
			$normalized['files']['sms'] = $this->validateNativeBackupManifestRecord(
				$files['sms'], 'slsmassnotify-sms', 'sms-ledger.jsonl', \SLS\MassNotify\Sms\Store::BACKUP_MAX_BYTES
			);
		}
		$normalized['files']['operational'] = null;
		if (($files['operational'] ?? null) !== null) {
			if (!is_array($files['operational'])) { throw new \RuntimeException(_('The operational recovery inventory is invalid.')); }
			$normalized['files']['operational'] = $this->validateNativeBackupManifestRecord($files['operational'], 'slsmassnotify-operational', 'operational-evidence.jsonl', 128 * 1024 * 1024);
		}
		if (count($files['tones']) > self::NATIVE_BACKUP_MAX_TONES) {
			throw new \RuntimeException(_('The native backup contains too many custom tones.'));
		}
		$totalToneBytes = 0;
		$seenToneNames = [];
		foreach ($files['tones'] as $record) {
			if (!is_array($record)) {
				throw new \RuntimeException(_('The native backup contains an invalid custom-tone record.'));
			}
			$restoreName = (string)($record['restore_name'] ?? '');
			if (strtolower(pathinfo($restoreName, PATHINFO_EXTENSION)) !== 'wav') {
				throw new \RuntimeException(_('The native backup contains an unsafe custom-tone filename.'));
			}
			$toneName = basename($restoreName, '.wav');
			$this->assertNativeToneName($toneName);
			if (!hash_equals($toneName . '.wav', $restoreName) || isset($seenToneNames[$toneName])) {
				throw new \RuntimeException(_('The native backup contains an unsafe custom-tone restore path.'));
			}
			$seenToneNames[$toneName] = true;
			$normalizedRecord = $this->validateNativeBackupManifestRecord(
				$record,
				'slsmassnotify-tone',
				$restoreName,
				self::NATIVE_BACKUP_MAX_TONE_BYTES
			);
			$totalToneBytes += (int)$normalizedRecord['bytes'];
			if ($totalToneBytes > self::NATIVE_BACKUP_MAX_TONES_BYTES) {
				throw new \RuntimeException(_('The native backup custom tones exceed the restore size limit.'));
			}
			$normalized['files']['tones'][] = $normalizedRecord;
		}
		$seen = [];
		foreach (array_merge(
			[$normalized['files']['config']],
			$normalized['files']['key'] === null ? [] : [$normalized['files']['key']],
			$normalized['files']['schedule'] === null ? [] : [$normalized['files']['schedule']],
			($normalized['files']['sms'] ?? null) === null ? [] : [$normalized['files']['sms']],
			($normalized['files']['operational'] ?? null) === null ? [] : [$normalized['files']['operational']],
			$normalized['files']['tones']
		) as $record) {
			$key = $record['type'] . "\0" . $record['archive_name'];
			if (isset($seen[$key])) {
				throw new \RuntimeException(_('The native backup manifest contains duplicate archive entries.'));
			}
			$seen[$key] = true;
		}
		if (array_key_exists('admin_workspace', $manifest)) {
			$normalized['admin_workspace'] = \SLS\MassNotify\AdminWorkspace::validateBackupPreferences($manifest['admin_workspace']);
		}
		return $normalized;
	}

	private function validateNativeBackupManifestRecord(array $record, $requiredType, $requiredRestoreName, $maxBytes)
	{
		$type = trim((string)($record['type'] ?? ''));
		$archiveName = trim((string)($record['archive_name'] ?? ''));
		$restoreName = trim((string)($record['restore_name'] ?? ''));
		$bytes = filter_var($record['bytes'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => (int)$maxBytes]]);
		$hash = strtolower(trim((string)($record['sha256'] ?? '')));
		if (!hash_equals((string)$requiredType, $type)
			|| !hash_equals((string)$requiredRestoreName, $restoreName)
			|| $bytes === false
			|| !preg_match('/^[a-f0-9]{64}$/', $hash)
			|| strlen($archiveName) > 180
			|| !preg_match('/^[A-Za-z0-9][A-Za-z0-9_.-]*$/', $archiveName)
			|| !hash_equals($archiveName, basename($archiveName))
		) {
			throw new \RuntimeException(_('The native backup manifest contains an invalid file record.'));
		}
		return [
			'type' => $type,
			'archive_name' => $archiveName,
			'restore_name' => $restoreName,
			'bytes' => (int)$bytes,
			'sha256' => $hash,
		];
	}

	private function validateNativeBackupConfig($raw)
	{
		if (!is_string($raw) || strlen($raw) < 2 || strlen($raw) > SlsConfigCrypto::MAX_FILE_BYTES) {
			throw new \RuntimeException(_('The protected configuration exceeds the native backup limits.'));
		}
		$settings = SlsConfigCrypto::decode($raw);
		if (!is_array($settings) || empty($settings) || array_keys($settings) === range(0, count($settings) - 1)) {
			throw new \RuntimeException(_('The protected configuration is not a valid JSON object.'));
		}
		$settings = $this->migrateConfigCompatibility($settings);
		// Native restore must remain independent of restore order. In particular,
		// endpoint records may not exist yet when this module is restored, so this
		// intentionally validates structure and secrets without resolving live
		// extensions, SIP contacts, recordings, or network destinations.
		$errors = $this->validateConfigValueTypes($settings);
		$known = array_fill_keys(array_merge(array_keys($this->getDefaultSettings()), ['sound_map', 'test_sound_pool', 'operator_access', 'automations']), true);
		foreach (array_keys($settings) as $key) {
			if (!isset($known[$key])) {
				$errors[] = sprintf(_('Unknown config key: %s.'), (string)$key);
			}
		}
		foreach (['enabled', 'setup', 'ami', 'control_api', 'sipnotify'] as $requiredKey) {
			if (!array_key_exists($requiredKey, $settings)) {
				$errors[] = sprintf(_('Config is missing required key: %s.'), $requiredKey);
			}
		}
		foreach (['control_api', 'updates', 'setup', 'sipnotify', 'ami', 'xweather'] as $key) {
			if (isset($settings[$key]) && !is_array($settings[$key])) {
				$errors[] = sprintf(_('%s must be an object.'), $key);
			}
		}
		foreach (['alert_recipients', 'nws_zones', 'nws_optional_events', 'quiet_critical_events', 'announcement_groups', 'desktop_clients', 'scheduled_announcements', 'discord_webhooks', 'generic_webhooks', 'announcement_webhooks'] as $key) {
			if (isset($settings[$key]) && !is_array($settings[$key])) {
				$errors[] = sprintf(_('%s must be an array.'), $key);
			}
		}
		if (!empty($errors)) {
			$summary = implode(' ', array_slice(array_map(static function ($error) {
				return trim((string)$error);
			}, array_values(array_unique($errors))), 0, 3));
			throw new \RuntimeException(sprintf(
				_('The protected configuration failed validation: %s'),
				$this->sanitizeScheduleText($summary, 500, true)
			));
		}
		foreach (['operator_access' => \SLS\MassNotify\OperatorAccess::class,
			'automations' => \SLS\MassNotify\AutomationConfig::class] as $key => $normalizer) {
			if (!array_key_exists($key, $settings)) { continue; }
			try {
				$value = $normalizer::normalize($settings[$key]);
				if ($key === 'operator_access' && array_intersect(array_column($value['accounts'], 'id'),
					array_column($settings['control_api']['credentials'] ?? [], 'id'))) {
					throw new \DomainException('Operator and Control API identifiers must be distinct.');
				}
			} catch (\Throwable $error) { $errors[] = $error->getMessage(); }
		}
		if (is_array($settings['desktop_clients'] ?? null)) {
			$errors = array_merge($errors, $this->validateDesktopClientIdentifiers($settings['desktop_clients']));
			if (!empty($settings['desktop_clients'])) {
				$key = base64_decode((string)($settings['desktop_auth_key'] ?? ''), true);
				if (!is_string($key) || strlen($key) !== 32) {
					$errors[] = _('Config with desktop clients must include its valid desktop encryption key.');
				} else {
					foreach ($settings['desktop_clients'] as $client) {
						if (!is_array($client) || empty($client['password_enc']) || $this->decryptDesktopPassword((string)$client['password_enc'], $settings) === '') {
							$errors[] = _('One or more desktop client credentials cannot be decrypted with this config.');
							break;
						}
					}
				}
			}
		}
		$errors = array_merge($errors, $this->validateNwsZoneDesktopAssignments(
			$settings['nws_zones'] ?? [],
			$settings
		));
		if (!empty($settings['control_api']['enabled']) && !preg_match('/^[A-Za-z0-9_-]{24,128}$/', (string)($settings['control_api']['api_key'] ?? ''))) {
			$errors[] = _('Enabled Control API config must include a valid API key.');
		}
		if (isset($settings['nws_zone']) && trim((string)$settings['nws_zone']) !== ''
			&& !preg_match('/^[A-Z]{2}[CZ][0-9]{3}$/i', trim((string)$settings['nws_zone']))) {
			$errors[] = _('NWS zone must be a valid county or forecast-zone code.');
		}
		foreach ((array)($settings['nws_zones'] ?? []) as $zoneGroup) {
			$zoneExtensions = is_array($zoneGroup)
				? ($zoneGroup['extensions'] ?? $zoneGroup['recipients'] ?? null)
				: null;
			if (!is_array($zoneGroup)
				|| !preg_match('/^[A-Z]{2}[CZ][0-9]{3}$/i', trim((string)($zoneGroup['zone'] ?? '')))
				|| !is_array($zoneExtensions)) {
				$errors[] = _('One or more Weather Alert zone groups are structurally invalid.');
				break;
			}
			foreach ($zoneExtensions as $extension) {
				$normalizedExtension = $this->normalizeExtensionSelector($extension);
				if (!is_string($extension) || $normalizedExtension === '' || !hash_equals($extension, $normalizedExtension)) {
					$errors[] = _('One or more Weather Alert recipient extensions are invalid.');
					break 2;
				}
			}
			$zoneDesktops = $zoneGroup['desktop_clients'] ?? [];
			if (!is_array($zoneDesktops)) {
				$errors[] = _('One or more Weather Alert desktop recipient lists are invalid.');
				break;
			}
			foreach ($zoneDesktops as $username) {
				$normalizedUsername = $this->normalizeDesktopUsername($username);
				if (!is_string($username) || $normalizedUsername === '' || !hash_equals($username, $normalizedUsername)) {
					$errors[] = _('One or more Weather Alert desktop recipients are invalid.');
					break 2;
				}
			}
			$zoneEmails = $zoneGroup['email_recipients'] ?? [];
			if (!is_array($zoneEmails)) {
				$errors[] = _('One or more Weather Alert email recipient lists are invalid.');
				break;
			}
			$zoneEmailErrors = $this->validateEmailRecipientsInput($zoneEmails);
			if (!empty($zoneEmailErrors)) {
				$errors[] = _('One or more Weather Alert email recipients are invalid.');
				break;
			}
			if (!$this->nwsZoneHasDeliveryDestination($zoneGroup)) {
				$errors[] = _('One or more Weather Alert zone groups have no phone, external voice, SMS, desktop, email, Discord, or generic webhook destinations.');
				break;
			}
		}
		$errors = array_merge($errors, $this->validateNwsZoneEmailCapacity(
			$settings['nws_zones'] ?? [],
			$settings['mail_to'] ?? ''
		));
		if (is_string($settings['nws_api_base_url'] ?? null) && $settings['nws_api_base_url'] !== 'https://api.weather.gov') {
			$errors[] = _('NWS API base URL must be exactly https://api.weather.gov.');
		}
		$schedules = is_array($settings['scheduled_announcements'] ?? null) ? $settings['scheduled_announcements'] : [];
		if (count($schedules) > self::MAX_SCHEDULES) {
			$errors[] = _('The configuration contains too many scheduled announcements.');
		}
		foreach ($schedules as $schedule) {
			if (!is_array($schedule)
				|| !preg_match('/^[A-Za-z0-9_-]{1,64}$/', (string)($schedule['id'] ?? ''))
				|| !is_array($schedule['occurrences'] ?? null)
				|| count($schedule['occurrences']) > self::MAX_SCHEDULE_OCCURRENCES) {
				$errors[] = _('One or more scheduled announcements are structurally invalid.');
				break;
			}
			foreach ($schedule['occurrences'] as $occurrence) {
				if (!is_array($occurrence)
					|| !preg_match('/^[A-Za-z0-9_-]{1,64}$/', (string)($occurrence['id'] ?? ''))
					|| $this->parseScheduleUtcTimestamp((string)($occurrence['run_at_utc'] ?? '')) === false) {
					$errors[] = _('One or more scheduled-announcement occurrences are invalid.');
					break 2;
				}
			}
		}
		$errors = array_merge($errors, $this->validateScheduledAnnouncementRecurrences($schedules, (array)($settings['announcement_groups'] ?? [])));
		if (array_key_exists('mail_from_domain', $settings)) {
			$mailFromDomain = $this->normalizeEmailSenderDomain((string)$settings['mail_from_domain']);
			$mailFromLocalPart = $this->normalizeEmailSenderLocalPart((string)($settings['mail_from_local_part'] ?? 'no-reply'));
			if ($mailFromDomain === '' || $mailFromDomain !== strtolower(trim((string)$settings['mail_from_domain'], "@ \t\n\r\0\x0B.")) || $mailFromLocalPart === '') {
				$errors[] = _('The configured email sender identity is invalid.');
			}
		} elseif (isset($settings['mail_from_addr']) && !filter_var((string)$settings['mail_from_addr'], FILTER_VALIDATE_EMAIL)) {
			$errors[] = _('Legacy email sender address is invalid.');
		}
		$errors = array_merge(
			$errors,
			$this->validateWebhookDestinations($settings['discord_webhooks'] ?? [], 'discord'),
			$this->validateWebhookDestinations($settings['generic_webhooks'] ?? [], 'generic'),
			$this->validateWebhookDestinations($settings['announcement_webhooks'] ?? [], 'announcement')
		);
		try { $this->announcementEmailTargets($settings); }
		catch (\DomainException $error) { $errors[] = $error->getMessage(); }
		$errors = array_merge($errors, $this->validateNwsZoneDestinationAssignments(
			$settings['nws_zones'] ?? [],
			$settings
		));
		if (!empty($errors)) {
			$summary = implode(' ', array_slice(array_map(static function ($error) {
				return trim((string)$error);
			}, $errors), 0, 3));
			throw new \RuntimeException(sprintf(
				_('The protected configuration failed validation: %s'),
				$this->sanitizeScheduleText($summary, 500, true)
			));
		}
		return $settings;
	}

	private function assertNativeToneName($toneName)
	{
		$toneName = (string)$toneName;
		if ($toneName === '' || strlen($toneName) > 128 || !preg_match('/^[A-Za-z0-9][A-Za-z0-9_-]*$/', $toneName)) {
			throw new \RuntimeException(_('A custom announcement tone has an unsafe filename.'));
		}
		if (!hash_equals($toneName, $this->normalizeToneName($toneName))) {
			throw new \RuntimeException(_('A custom announcement tone filename cannot be normalized safely.'));
		}
	}

	private function validateNativeWaveContents($contents, $toneName = '')
	{
		$valid = is_string($contents) && strlen($contents) >= 44
			&& substr($contents, 0, 4) === 'RIFF' && substr($contents, 8, 4) === 'WAVE';
		$length = $valid ? strlen($contents) : 0;
		if ($valid) {
			$declared = unpack('Vsize', substr($contents, 4, 4));
			$valid = is_array($declared) && (int)$declared['size'] + 8 === $length;
		}
		$offset = 12;
		$format = false;
		$data = false;
		$chunks = 0;
		while ($valid && $offset + 8 <= $length && ++$chunks <= 64) {
			$kind = substr($contents, $offset, 4);
			$sizeField = unpack('Vsize', substr($contents, $offset + 4, 4));
			$size = is_array($sizeField) ? (int)$sizeField['size'] : -1;
			$start = $offset + 8;
			$end = $size >= 0 ? $start + $size : $length + 1;
			if ($end > $length) { $valid = false; break; }
			if ($kind === 'fmt ') {
				if ($format || $size < 16) { $valid = false; break; }
				$pcm = unpack('vformat/vchannels/Vrate/Vbytes/vblock/vbits', substr($contents, $start, 16));
				$format = $pcm === ['format' => 1, 'channels' => 1, 'rate' => 8000, 'bytes' => 16000, 'block' => 2, 'bits' => 16];
				if (!$format) { $valid = false; break; }
			} elseif ($kind === 'data') {
				if ($data || $size < 2 || $size % 2 !== 0) { $valid = false; break; }
				$data = true;
			}
			$offset = $end + ($size % 2);
		}
		$valid = $valid && $format && $data && $chunks <= 64 && $offset === $length;
		if (!$valid) {
			throw new \RuntimeException(sprintf(
				_('Custom tone %s must be a complete 8 kHz, mono, 16-bit PCM RIFF/WAVE file.'),
				$this->sanitizeScheduleText($toneName !== '' ? $toneName : _('unknown'), 128, true)
			));
		}
	}
}
