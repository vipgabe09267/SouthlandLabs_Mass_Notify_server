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
		$this->FreePBX->Slsmassnotifyserver->restoreFreePbxBackupSnapshot(
			$manifest,
			$this->getFiles(),
			$this->tmpdir,
			$this->transactionId
		);
		// FreePBX 17 Single::process skips postRestoreHook. Only its two-key
		// master manifest signifies that no other modules remain to be restored.
		$master = $this->data['backupInfo'] ?? null;
		if (is_array($master) && count($master) === 2 && is_array($master['moddata'] ?? null)
			&& ($master['module']['rawname'] ?? null) === 'slsmassnotifyserver') {
			$this->FreePBX->Slsmassnotifyserver->postRestoreHook($this->transactionId);
		}
	}
}
