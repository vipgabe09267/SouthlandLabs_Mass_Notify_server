"""Run signed repair and menu PHP callbacks against isolated FreePBX return contracts."""
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / 'tools/install_release.sh'
REPAIR = ROOT / 'slsmassnotifyserver/bin/sls_mass_notify_maintenance.sh'
ACTIONS = {
    'retireLegacyFrameworkMenu': INSTALLER,
    'installUnprivilegedPhase': REPAIR,
    'verifyUnprivilegedIntegration': REPAIR,
    'finalizeVerifiedUnprivilegedRestore': REPAIR,
}


class NativeCliCompletion(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.marker = self.root / 'restore-pending.json'
        self.bootstrap = self.root / 'freepbx.php'
        self.bootstrap.write_text(r'''<?php
if (getenv("CASE") === "bootstrap_exit") { exit(0); }
class FakeModule {
    const FREEPBX_RESTORE_MARKER = __DIR__ . "/restore-pending.json";
    function outcome() {
        switch (getenv("CASE")) {
            case "method_exit": exit(0);
            case "exception": throw new RuntimeException("fixture exception");
            case "false": return false;
            case "invalid": return 1;
        }
        return true;
    }
    function installUnprivilegedPhase() { return $this->outcome(); }
    function verifyUnprivilegedIntegration() { return $this->outcome(); }
    function finalizeVerifiedUnprivilegedRestore() { return $this->outcome(); }
    function retireLegacyFrameworkMenu($before, $after): void {
        if ($before !== "approved-before" || $after !== "approved-after") { throw new Exception(); }
        $this->outcome();
    }
}
class FreePBX {
    public $Slsmassnotifyserver;
    static function Create() { $self = new self(); $self->Slsmassnotifyserver = new FakeModule(); return $self; }
}
''')

    def call(self, method, mode):
        source = ACTIONS[method].read_text()
        chunks = re.findall(r"""(?:/usr/bin/)?php -r '([^']*)'""", source)
        body, = [body for body in chunks if '->' + method + '(' in body]
        self.assertIn('require "/etc/freepbx.conf";', body)
        body = body.replace('require "/etc/freepbx.conf";', 'require "' + str(self.bootstrap) + '";')
        return subprocess.run(
            ['/usr/bin/php', '-r', body, 'approved-before', 'approved-after'],
            env=dict(os.environ, CASE=mode), capture_output=True, timeout=5,
        ).returncode

    def test_successful_callbacks(self):
        for method in ACTIONS:
            with self.subTest(method=method):
                self.assertEqual(self.call(method, 'ok'), 0)

    def test_early_exit_or_exception_must_fail(self):
        for method in ACTIONS:
            for mode in ('bootstrap_exit', 'method_exit', 'exception'):
                with self.subTest(method=method, mode=mode):
                    self.assertNotEqual(self.call(method, mode), 0)

    def test_install_and_verify_require_strict_success(self):
        for method in ('installUnprivilegedPhase', 'verifyUnprivilegedIntegration'):
            for mode in ('false', 'invalid'):
                with self.subTest(method=method, mode=mode):
                    self.assertNotEqual(self.call(method, mode), 0)

    def test_finalize_requires_completed_or_provably_absent_restore(self):
        method = 'finalizeVerifiedUnprivilegedRestore'
        self.assertEqual(self.call(method, 'false'), 0)
        self.assertNotEqual(self.call(method, 'invalid'), 0)
        self.marker.write_text('incomplete')
        for mode in ('ok', 'false'):
            self.assertNotEqual(self.call(method, mode), 0)
        self.marker.unlink()
        self.marker.symlink_to(self.root / 'missing')
        self.assertNotEqual(self.call(method, 'false'), 0)


if __name__ == '__main__':
    unittest.main()
