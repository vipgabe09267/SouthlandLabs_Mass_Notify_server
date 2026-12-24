<?php

namespace FreePBX\modules\Slsmassnotifyserver;

use FreePBX\modules\Backup as Base;

/** Native FreePBX 17 restore adapter for Mass Notifications. */
class Restore extends Base\RestoreBase
{
	/**
	 * Keep the currently installed module available until the protected backup
	 * payload has been validated. The normal module reset would install against
	 * a temporary/default config before the real config is restored.
	 */
	public function reset()
	{
	}

	public function runRestore()
	{
		$configs = $this->getConfigs();
		$manifest = is_array($configs['native_backup'] ?? null) ? $configs['native_backup'] : [];
		$master = $this->data['backupInfo'] ?? null;
		$single = is_array($master) && count($master) === 2 && is_array($master['moddata'] ?? null)
			&& ($master['module']['rawname'] ?? null) === 'slsmassnotifyserver';
		// A combined restore can replace the Manager table. Keep the paired
		// backup credential in that case, regardless of module ordering.
		$modules = $master['processorder'] ?? $master['modules'] ?? null;
		$keepLocalAmi = $single || (is_array($modules) && $modules !== []);
		if (is_array($modules)) {
			foreach ($modules as $key => $entry) {
				$name = is_string($key) ? $key : (is_array($entry) ? ($entry['module'] ?? null) : $entry);
				if (!is_string($name) || strcasecmp($name, 'manager') === 0) {
					$keepLocalAmi = false;
					break;
				}
			}
		}
		$this->FreePBX->Slsmassnotifyserver->restoreFreePbxBackupSnapshot(
			$manifest,
			$this->getFiles(),
			$this->tmpdir,
			$this->transactionId,
			$keepLocalAmi
		);
		// FreePBX 17 Single::process skips postRestoreHook. Only its two-key
		// master manifest signifies that no other modules remain to be restored.
		if ($single) {
			$this->FreePBX->Slsmassnotifyserver->postRestoreHook($this->transactionId);
		}
	}
}
