<?php
declare(strict_types=1);
namespace SlsNativeRecoveryFixture {
    final class SlsConfigCrypto {
        public static function encode(array $settings): string {
            return \FreePBX\modules\SlsConfigCrypto::encodeWithKeyring($settings, $GLOBALS['native_crypto_keyring']);
        }
    }
    function sys_get_temp_dir() { return $GLOBALS['native_recovery_fixture']; }
    function fopen($path, $mode) {
        if (($GLOBALS['native_swap_fifo'] ?? '') === $path && $mode === 'r+b') {
            unset($GLOBALS['native_swap_fifo']); unlink($path); posix_mkfifo($path, 0600);
        }
        return \fopen($path, $mode);
    }
    function fwrite($handle, $body) {
        if (!empty($GLOBALS['native_short_write'])) { return \fwrite($handle, substr($body, 0, 3)); }
        return \fwrite($handle, $body);
    }
	function fsync($handle) {
		$uri = (string)(stream_get_meta_data($handle)['uri'] ?? '');
		if (($GLOBALS['native_sync_path'] ?? '') !== '' && $uri === $GLOBALS['native_sync_path']
			&& ($GLOBALS['native_sync_path_skip'] ?? 0) > 0) {
			$GLOBALS['native_sync_path_skip']--;
			return \fsync($handle);
		}
		return empty($GLOBALS['native_sync_failure'])
			&& (($GLOBALS['native_sync_path'] ?? '') === '' || $uri !== $GLOBALS['native_sync_path'])
			&& \fsync($handle);
	}
    function rename($from, $to) {
		if (str_contains($from, '/.freepbx-restore-stage-')) {
			$GLOBALS['native_activation_order'][] = basename($to);
			if (!empty($GLOBALS['native_fail_config_activation']) && str_ends_with($to, '/mass-notifications.config')) { return false; }
		}
        if (str_contains($from, '.restore-rollback-')) {
            if (($GLOBALS['rollback_fault'] ?? '') === 'rename') { return false; }
            if (($GLOBALS['rollback_fault'] ?? '') === 'corrupt') { file_put_contents($from, 'changed-during-rollback'); }
        }
        return \rename($from, $to);
    }
}
namespace {
    interface BMO {}
    require dirname(__DIR__) . '/slsmassnotifyserver/Slsmassnotifyserver.class.php';
    function recoveryCheck(bool $condition, string $message): void {
        if (!$condition) { throw new RuntimeException($message); }
    }
    $root = sys_get_temp_dir() . '/sls-native-recovery-' . bin2hex(random_bytes(8));
    mkdir($root, 0700); mkdir($root . '/live', 0700); mkdir($root . '/live/tones', 0700);
    $GLOBALS['native_recovery_fixture'] = $root;
    $keyId = bin2hex(random_bytes(16));
    $GLOBALS['native_crypto_keyring'] = ['format' => \FreePBX\modules\SlsConfigCrypto::KEYRING_FORMAT, 'active' => $keyId,
        'keys' => [$keyId => ['created_at' => time(), 'key' => base64_encode(random_bytes(32))]]];
    $reflection = new ReflectionClass(FreePBX\modules\Slsmassnotifyserver::class);
    $methods = '';
	foreach (['commitNativeRestorePayload', 'backupNativeRestoreTargets', 'restoreNativeRestoreTargets',
		'postRestoreHook', 'repairInstallation', 'localAmiForRecovery',
		'writeNativeSnapshotFile', 'syncNativeDirectory', 'setNativeFileMetadata', 'nativeRestoreTargetLimit',
		'activateNativeRestoreFile', 'removeNativeRestoreTarget', 'readNativeBackupFile', 'removeNativeBackupDirectory',
		'unlinkNamedFileIfIdentity', 'normalizeDeploymentProfile', 'assertDeploymentProfileUnchanged'] as $name) {
        $method = $reflection->getMethod($name);
        $lines = file($method->getFileName());
        $methods .= implode('', array_slice($lines, $method->getStartLine() - 1, $method->getEndLine() - $method->getStartLine() + 1));
    }
    foreach (['nativeRestoreStagingDirectory', 'writePrivateAtomicFile', 'setPrivateOwnership'] as $name) {
        $method = $reflection->getMethod($name);
        $lines = file($method->getFileName());
        $definition = implode('', array_slice($lines, $method->getStartLine() - 1, $method->getEndLine() - $method->getStartLine() + 1));
        $methods .= $name === 'writePrivateAtomicFile'
            ? str_replace('function writePrivateAtomicFile(', 'function publishPrivateMarker(', $definition)
            : $definition;
    }
    eval('namespace SlsNativeRecoveryFixture;
        class Module {
            const PLUGIN_DATA_DIR=' . var_export($root . '/live', true) . ';
            const TONES_DIR=self::PLUGIN_DATA_DIR . "/tones";
            const SETTINGS_JSON=self::PLUGIN_DATA_DIR . "/mass-notifications.config";
            const PENDING_SETTINGS_JSON=self::PLUGIN_DATA_DIR . "/mass-notifications.pending.config";
            const SCHEDULE_STATE_JSON=self::PLUGIN_DATA_DIR . "/schedule-executions.json";
            const FREEPBX_RESTORE_MARKER=self::PLUGIN_DATA_DIR . "/freepbx-restore-pending.json";
            const REPAIR_REQUEST_FILE=self::PLUGIN_DATA_DIR . "/repair.request";
            function loadNativeRestoreMarker(){return json_decode(file_get_contents(self::FREEPBX_RESTORE_MARKER),true);}
            function writeMaintenanceProgress(...$args){}
            function stagingActive(){return $this->nativeRestoreStagingDir !== null;}
            const SCHEDULE_LOCK_FILE=self::PLUGIN_DATA_DIR . "/schedule.lock";
            const ANNOUNCEMENT_LOCK_FILE=self::PLUGIN_DATA_DIR . "/announcement.lock";
            const MAINTENANCE_PROGRESS_FILE=self::PLUGIN_DATA_DIR . "/unused-maintenance-marker";
            const DEFAULT_ANNOUNCEMENT_OPENING_TONE="open";
            const DEFAULT_ANNOUNCEMENT_CLOSING_TONE="close";
            const DEFAULT_NWS_OPENING_TONE="weather";
            const DEFAULT_LIGHTNING_OPENING_TONE="lightning";
			const NATIVE_BACKUP_MAX_CONFIG_BYTES=2097152;
			const NATIVE_BACKUP_MAX_LEDGER_BYTES=10485760;
			const NATIVE_BACKUP_MAX_TONE_BYTES=20971520;
			const NATIVE_BACKUP_MAX_TONES_BYTES=209715200;
            public $status=[];
            private $nativeRestoreStagingDir=null;
            function principalRun(){
                $this->nativeRestoreStagingDir=$this->nativeRestoreStagingDirectory();
                $config = ["enabled"=>"0","ami"=>["username"=>"oldpbx","password"=>str_repeat("b",32),"host"=>"127.0.0.1","port"=>5038]];
                try { $this->commitNativeRestorePayload(json_encode($config), null, false, [], "fixture", [], null, null, null, true); }
                finally { $this->nativeRestoreStagingDir=null; }
            }
            function snapshotRead($path,$max=1024){return $this->readNativeBackupFile($path,$max,"fixture read refused");}
            function snapshotWrite($path,$body){return $this->writeNativeSnapshotFile($path,$body,0600);}
			function cleanup($path){return $this->removeNativeBackupDirectory($path);}
            function run($configRaw="{\"enabled\":\"0\"}\n"){ $this->commitNativeRestorePayload($configRaw, null, false, [], "fixture", []); }
            function ensurePluginDataDir(){}
            function validateNativeBackupConfig($raw){return json_decode($raw,true,32,JSON_THROW_ON_ERROR);}
            function normalizeNativeBackupTransactionId($id){return $id;}
			function nativeRestoreMarkerContents($id,$warnings,$state="committed"){return json_encode(["version"=>2,"transaction_id"=>$id,"restored_at"=>gmdate("c"),"commit_state"=>$state])."\n";}
			function writePrivateAtomicFile($path,$body,$maximum){
				if(!empty($GLOBALS["native_final_marker_failure"]))throw new \RuntimeException("fixture final marker failure");
				return $this->publishPrivateMarker($path,$body,$maximum);
			}
            function acquireNativeBackupFileLock($path,$message){$h=fopen($path,"c+b");flock($h,LOCK_EX);return $h;}
            function acquireSettingsLock($exclusive){return $this->acquireNativeBackupFileLock(self::PLUGIN_DATA_DIR . "/settings.lock", "");}
            function releaseNativeBackupFileLock($h){if(is_resource($h)){flock($h,LOCK_UN);fclose($h);}}
            function releaseSettingsLock($h){$this->releaseNativeBackupFileLock($h);}
            function assertDesktopCapacityChange($a,$b){}
            function loadSettingsFile($path){return is_file($path)?json_decode(file_get_contents($path),true):[];}
            function backupAppliedSettings(){}
            function rememberSettingsFingerprint($path){}
            function updateStatusData($data){$this->status=$data;if(!empty($GLOBALS["status_fault"]))throw new \\RuntimeException("fixture status write failed");}
            ' . $methods . '}');
    $module = new SlsNativeRecoveryFixture\Module();
    $original = "{\"enabled\":\"1\"}\n";
    try {
		file_put_contents($root . '/live/mass-notifications.config', "{\"enabled\":\"1\",\"deployment_profile\":\"standard\"}\n");
		chmod($root . '/live/mass-notifications.config', 0640);
		$profileRefused = false;
		try {
			$module->run("{\"enabled\":\"0\",\"deployment_profile\":\"lite\"}\n");
		} catch (DomainException $error) {
			$profileRefused = str_contains($error->getMessage(), '--lite');
		}
		recoveryCheck($profileRefused, 'Native restore accepted a deployment-profile change.');
		recoveryCheck(json_decode((string)file_get_contents($root . '/live/mass-notifications.config'), true)['deployment_profile'] === 'standard',
			'Deployment-profile rejection changed the active configuration.');
        $file = $root . '/io-fixture';
        $GLOBALS['native_short_write'] = true;
        $module->snapshotWrite($file, 'complete bytes despite short writes');
        unset($GLOBALS['native_short_write']);
        recoveryCheck($module->snapshotRead($file) === 'complete bytes despite short writes', 'Snapshot lost bytes during short writes.');
        $refused = false;
        try { $module->snapshotWrite($file, 'must not overwrite'); } catch (RuntimeException $error) { $refused = true; }
        recoveryCheck($refused && $module->snapshotRead($file) === 'complete bytes despite short writes', 'Snapshot replaced an existing file.');
        link($file, $root . '/hardlink');
        $refused = false;
        try { $module->snapshotRead($file); } catch (RuntimeException $error) { $refused = true; }
        recoveryCheck($refused, 'Native snapshot accepted a hard-linked source.'); unlink($root . '/hardlink');
        $GLOBALS['native_swap_fifo'] = $file; $refused = false;
        try { $module->snapshotRead($file); } catch (RuntimeException $error) { $refused = true; }
        recoveryCheck($refused, 'Native snapshot accepted a FIFO substituted after its initial check.'); unlink($file);
        $GLOBALS['native_sync_failure'] = true; $refused = false;
        try { $module->snapshotWrite($file, 'not synchronized'); } catch (RuntimeException $error) { $refused = true; }
        unset($GLOBALS['native_sync_failure']);
        recoveryCheck($refused && !file_exists($file), 'Unsynchronized snapshot was retained as successful.');
		mkdir($root . '/unapproved', 0700);
		mkdir($root . '/unapproved/slsmassnotify-backup-outside', 0700);
		file_put_contents($root . '/unapproved/slsmassnotify-backup-outside/evidence', 'keep');
		$module->cleanup($root . '/unapproved/slsmassnotify-backup-outside');
		recoveryCheck(is_file($root . '/unapproved/slsmassnotify-backup-outside/evidence'),
			'Cleanup escaped its approved immediate parent.');
		$approvedCleanup = $root . '/slsmassnotify-backup-approved';
		mkdir($approvedCleanup, 0700); file_put_contents($approvedCleanup . '/evidence', 'remove');
		$module->cleanup($approvedCleanup);
		recoveryCheck(!file_exists($approvedCleanup), 'Cleanup did not remove an approved private workspace.');
		foreach (['none', 'rename', 'corrupt', 'status', 'directory_sync'] as $fault) {
			$GLOBALS['native_activation_order'] = [];
			$GLOBALS['native_fail_config_activation'] = true;
			$GLOBALS['native_final_marker_failure'] = false;
            $GLOBALS['rollback_fault'] = $fault === 'status' ? 'rename' : $fault;
            $GLOBALS['status_fault'] = $fault === 'status';
			$GLOBALS['native_sync_path'] = $fault === 'directory_sync' ? $root . '/live' : '';
			$GLOBALS['native_sync_path_skip'] = $fault === 'directory_sync' ? 1 : 0;
            file_put_contents($root . '/live/mass-notifications.config', $original); chmod($root . '/live/mass-notifications.config', 0640);
            $error = null;
            try { $module->run(); } catch (RuntimeException $caught) { $error = $caught; }
            recoveryCheck($error !== null, 'Failed restore reported success.');
			recoveryCheck(($GLOBALS['native_activation_order'][0] ?? '') === 'freepbx-restore-pending.json',
				'Restore changed live data before activating its recovery marker (' . $fault . ': '
				. json_encode($GLOBALS['native_activation_order']) . ').');
            $rollback = glob($root . '/slsmassnotify-rollback-fixture-*');
            $stage = glob($root . '/live/.freepbx-restore-stage-fixture-*');
			if ($fault === 'none') {
                recoveryCheck(!$rollback && !$stage, 'Verified rollback left obsolete recovery material.');
                recoveryCheck(file_get_contents($root . '/live/mass-notifications.config') === $original, 'Successful rollback did not recover original bytes.');
            } else {
                recoveryCheck(count($rollback) === 1 && count($stage) === 1, 'Incomplete rollback deleted a recovery directory.');
                recoveryCheck(strpos($error->getMessage(), $rollback[0]) !== false && strpos($error->getMessage(), $stage[0]) !== false,
                    'Recovery locations were omitted from the actionable error.');
                recoveryCheck(file_get_contents($rollback[0] . '/0000.rollback') === $original, 'Original recovery copy was lost or altered.');
            }
            foreach (array_merge($rollback, $stage) as $directory) {
                foreach (glob($directory . '/*') ?: [] as $path) { unlink($path); }
                rmdir($directory);
            }
        }
		$GLOBALS['native_activation_order'] = [];
		$GLOBALS['native_fail_config_activation'] = false;
		$GLOBALS['native_final_marker_failure'] = true;
		$GLOBALS['native_sync_path'] = '';
		$GLOBALS['rollback_fault'] = '';
		file_put_contents($root . '/live/mass-notifications.config', $original); chmod($root . '/live/mass-notifications.config', 0640);
		$error = null;
		try { $module->run(); } catch (RuntimeException $caught) { $error = $caught; }
		recoveryCheck($error !== null && file_get_contents($root . '/live/mass-notifications.config') === $original,
			'Failure to commit the final restore marker did not roll back the activated configuration.');
		recoveryCheck(!file_exists($root . '/live/freepbx-restore-pending.json'),
			'Rollback retained a preparing marker that did not exist before restore.');
		$GLOBALS['native_activation_order'] = [];
		$GLOBALS['native_final_marker_failure'] = false;
		$module->run();
		$committedMarker = json_decode((string)file_get_contents($root . '/live/freepbx-restore-pending.json'), true);
		recoveryCheck(($GLOBALS['native_activation_order'][0] ?? '') === 'freepbx-restore-pending.json'
			&& ($committedMarker['commit_state'] ?? '') === 'committed',
			'A successful restore did not durably transition its first marker from preparing to committed.');
		unset($GLOBALS['native_sync_path']);
        $account = posix_getpwnam('asterisk');
        recoveryCheck(posix_geteuid() === 0 && $account['uid'] > 0 && $account['gid'] > 0, 'Disposable root/service identities required.');
        $data = $root . '/live';
        $work = $data . '/.sll-native-restore';
        $original = json_encode(['enabled'=>'1','ami'=>['username'=>'target','password'=>str_repeat('a',32),'host'=>'::1','port'=>5041]]);
        mkdir($data . '/config-backups', 0750);
        foreach ([$root, $data, $data.'/tones', $data.'/config-backups'] as $dir) {
            chown($dir, $account['uid']); chgrp($dir, $account['gid']);
        }
        foreach (glob($data . '/*') as $entry) {
            if (is_file($entry)) { unlink($entry); }
        }
        function principalRestore($group, $expectSuccess, $injectFailure = false) {
            global $account, $data, $original, $module, $work;
            $live = $data . '/mass-notifications.config';
            file_put_contents($live, $original); chown($live, $account['uid']); chgrp($live, $account['gid']); chmod($live, 0640);
            $pid = pcntl_fork();
            if ($pid === 0) {
                try {
                    recoveryCheck(posix_setgid($group) && posix_setuid($account['uid']), 'Could not enter vendor service identity.');
                    recoveryCheck($group === $account['gid'] || !in_array($account['gid'], posix_getgroups(), true), 'Unexpected service group membership.');
                    $GLOBALS['native_fail_config_activation'] = $injectFailure;
                    $GLOBALS['native_activation_order'] = [];
                    $originalIdentity = lstat($live);
                    $caught = null;
                    try { $module->principalRun(); } catch (Throwable $error) { $caught = $error; }
                    recoveryCheck(($caught === null) === $expectSuccess, $caught ? $caught->getMessage() : 'Unqualified native restore succeeded.');
                    $marker = $data . '/freepbx-restore-pending.json';
                    if ($expectSuccess) {
                        $published = json_decode(file_get_contents($marker), true);
                        recoveryCheck($published['commit_state'] === 'committed' && file_get_contents($live) !== $original, 'Native service restore did not commit.');
                        $applied = \FreePBX\modules\SlsConfigCrypto::decodeWithKeyring(file_get_contents($live), $GLOBALS['native_crypto_keyring']);
                        recoveryCheck($applied['enabled']==='0' && $applied['ami'] === json_decode($original,true)['ami'],
                            'Native restore replaced the dedicated AMI identity or loopback endpoint on the receiving PBX.');
                        $repair = $data . '/repair.request';
                        recoveryCheck($module->postRestoreHook('other') && !file_exists($repair), 'Unrelated restore queued a repair.');
                        if ($group === 0) {
                            rename($work, $work . '-missing');
                            $rejected = false;
                            try { $module->postRestoreHook('fixture'); }
                            catch (RuntimeException $error) { $rejected = true; }
                            finally { rename($work . '-missing', $work); }
                            recoveryCheck($rejected && !$module->stagingActive() && !file_exists($repair) && is_file($marker)
                                && $module->status['last_native_restore_status'] === 'fault', 'Missing staging did not prevent a late repair.');
                        }
                        recoveryCheck($module->postRestoreHook('fixture') && !$module->stagingActive()
                            && $module->status['last_native_restore_status'] === 'warning', 'Committed restore did not queue the repair.');
                        foreach ([$live,$marker,$repair] as $path) {
                            $info = lstat($path);
                            recoveryCheck($info['uid'] === $account['uid'] && $info['gid'] === $account['gid'] && ($info['mode'] & 07777) === 0640, 'Published file has incorrect metadata.');
                        }
                    } else {
                        recoveryCheck(!file_exists($marker) && file_get_contents($live) === $original, 'Refused or reversed restore changed live state.');
                        if ($injectFailure) {
                            recoveryCheck($caught->getMessage() === 'Unable to activate a protected restored file.'
                                && $GLOBALS['native_activation_order'] === ['freepbx-restore-pending.json', 'mass-notifications.config'],
                                'Failure injection did not exercise rollback after the preparing marker.');
                            $info = lstat($live);
                            recoveryCheck($info['uid'] === $account['uid'] && $info['gid'] === $account['gid'] && ($info['mode'] & 07777) === 0640,
                                'Rollback installed an original with different ownership or permissions.');
                        } else {
                            recoveryCheck(!$GLOBALS['native_activation_order'] && lstat($live)['ino'] === $originalIdentity['ino'],
                                'Unqualified staging changed a live inode.');
                        }
                    }
                    exit(0);
                } catch (Throwable $error) { fwrite(STDERR, $error->getMessage()."\n"); exit(1); }
            }
            recoveryCheck($pid > 0 && pcntl_waitpid($pid, $status) === $pid && pcntl_wifexited($status) && pcntl_wexitstatus($status) === 0, 'Vendor restore principal regression.');
            if (is_dir($work) && !is_link($work)) { recoveryCheck(count(scandir($work)) === 2, 'Private stage residue remained.'); }
            if ($expectSuccess) { unlink($data . '/freepbx-restore-pending.json'); unlink($data . '/repair.request'); }
        }
        principalRestore($account['gid'], true);
        principalRestore(0, false);
        symlink($data . '/tones', $work);
        principalRestore(0, false);
        unlink($work);
        mkdir($work, 0700); chown($work,$account['uid']); chgrp($work,$account['gid']);
        principalRestore(0, false);
        chmod($work,02700);
        chown($work,0);
        principalRestore(0, false);
        chown($work,$account['uid']); chgrp($work,$account['gid']); chmod($work,02700);
        principalRestore(0, false, true);
        principalRestore(0, true);
		echo "Native restore: marker ordering, rollback verification, cleanup containment, corruption, rename, status and directory-sync faults passed.\n";
    } finally {
        $iterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($iterator as $file) { $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname()); }
        rmdir($root);
    }
}
