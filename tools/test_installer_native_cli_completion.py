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
    'repairUpdateSensitiveIntegration': REPAIR,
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
    function repairUpdateSensitiveIntegration() { return $this->outcome(); }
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

    def call(self, method, mode, authority=b'{"vhosts":"fixture-vhost","config":"fixture-config"}'):
        source = ACTIONS[method].read_text()
        chunks = re.findall(r"""(?:/usr/bin/)?php -r '([^']*)'""", source)
        body, = [body for body in chunks if '->' + method + '(' in body]
        self.assertIn('require "/etc/freepbx.conf";', body)
        body = body.replace('require "/etc/freepbx.conf";', 'require "' + str(self.bootstrap) + '";')
        return subprocess.run(
            ['/usr/bin/php', '-r', body, 'approved-before', 'approved-after'],
            env=dict(os.environ, CASE=mode), capture_output=True, timeout=5,
            input=authority,
        ).returncode

    def test_verification_requires_sanitized_route_input(self):
        for invalid in (b'', b'{}', b'{"config":true,"vhosts":"fixture"}', b'{"config":"bad\\u0000value","vhosts":"fixture"}'):
            with self.subTest(invalid=invalid):
                self.assertNotEqual(self.call('verifyUnprivilegedIntegration', 'ok', invalid), 0)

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
        for method in ('installUnprivilegedPhase', 'verifyUnprivilegedIntegration', 'repairUpdateSensitiveIntegration'):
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


class InstallerNativeChecks(unittest.TestCase):
    # Each anchor identifies the actual inline PHP from one installer boundary.
    checks = {
        'platform': 'FreePBX ASTMANAGERPORT is invalid',
        'registration snapshot': 'Scoped installation recovery metadata exceeds',
        'registration restore': 'Invalid registration snapshot',
        'version and enabled state': '=== $argv[1]',
        'native module install': 'Native FreePBX module installation and registration verified.',
        'module signatures': '$result = $gpg->verifyModule(',
        'backup': 'Mass Notify backup enrollment verification failed.',
        'system recordings': 'Missing System Recordings entry:',
    }

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='sll-native-check-')
        self.addCleanup(self.temporary.cleanup)
        self.bootstrap = Path(self.temporary.name) / 'freepbx.php'
        self.bootstrap.write_text(r'''<?php
if (getenv("CASE") === "bootstrap_exit") { exit(0); }
class FreePBX {
    public $timeout;
    public static function __callStatic($name, $args) {
        if (getenv("CASE") === "method_exit") { exit(0); }
        return new self;
    }
    public function __get($property) { return $this; }
    public function query($sql) { return true; }
    public function prepare($sql) { return $this; }
    public function execute($args) { return true; }
    public function fetchColumn() { return 1; }
    public function fetchAll($mode) { return [["version" => "fixture", "enabled" => "1"]]; }
    public function get($key) { return $key === "ASTMANAGERPORT" ? 5038 : "localhost"; }
    public function checkStatus($key) { return true; }
    public function getModules() { return ["slsmassnotifyserver" => true]; }
    public function getFreePbxBackupHealth() { return ["state" => "ok", "jobs" => 2, "enrolled" => 2]; }
    public function verifyModule($name) { return ["status" => getenv("CASE") === "untrusted" ? 1 : 129, "details" => []]; }
    public function getConfig($key) { return []; }
    public function setConfig($key, $hooks) {
        // Native DB_Helper::setConfig removes the setting when passed false.
        if ($hooks === false) { return true; }
        if ($key !== "allhooks" || $hooks !== [["entries" => [["rawname" => "OtherSection"]]]]) {
            throw new Exception("Unrelated hook lost");
        }
        return getenv("CASE") !== "write_refused";
    }
}
class DashboardHooks {
    public static function genHooks($order) {
        if (getenv("CASE") === "invalid_hooks") { return false; }
        return [["entries" => [["rawname" => getenv("CASE") === "stale_hook" ? "SlsMassNotifyAnnouncement" : "OtherSection"]]]];
    }
}
''')
        chunks = re.findall(r"""php -r '([^']*)'""", INSTALLER.read_text())
        self.programs = {}
        for name, anchor in self.checks.items():
            matches = [chunk for chunk in chunks if anchor in chunk and 'require "/etc/freepbx.conf";' in chunk]
            self.assertEqual(len(matches), 1, name)
            self.programs[name] = matches[0].replace('/etc/freepbx.conf', str(self.bootstrap))
        uninstaller = (ROOT / 'tools/uninstall_release.sh').read_text()
        signature = uninstaller.split("verify_stock_module() {", 1)[1].split(" -r '\n", 1)[1].split("\n'\n", 1)[0]
        hooks = uninstaller.split("refresh_dashboard_hook_index() {", 1)[1].split("<?php\n", 1)[1].split("\nPHP\n", 1)[0]
        self.programs['removed module signatures'] = signature.replace('/etc/freepbx.conf', str(self.bootstrap))
        self.programs['removed Dashboard hook'] = hooks.replace('/etc/freepbx.conf', str(self.bootstrap)).replace(
            '/var/www/html/admin/modules/dashboard/classes/DashboardHooks.class.php', str(self.bootstrap))

    def run_check(self, name, scenario):
        return subprocess.run(['/usr/bin/php', '-r', self.programs[name], 'fixture'],
                              env=dict(os.environ, CASE=scenario, SLS_MASS_NOTIFY_MODULE='slsmassnotifyserver',
                                       SLS_NATIVE_INSTALL_MODULE='slsmassnotifyserver', SLS_NATIVE_INSTALL_ACTION='install'),
                              input='', text=True, capture_output=True, timeout=5)

    def test_early_bootstrap_exit_never_confirms_a_native_operation(self):
        for name in self.programs:
            with self.subTest(name=name):
                self.assertNotEqual(self.run_check(name, 'bootstrap_exit').returncode, 0)

    def test_early_native_method_exit_never_confirms_verification(self):
        for name in ('platform', 'version and enabled state', 'module signatures', 'backup', 'system recordings'):
            with self.subTest(name=name):
                self.assertNotEqual(self.run_check(name, 'method_exit').returncode, 0)

    def test_completed_native_read_checks_succeed(self):
        for name in ('platform', 'version and enabled state', 'module signatures', 'backup', 'system recordings'):
            with self.subTest(name=name):
                result = self.run_check(name, 'success')
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_stock_signature_and_hook_removal_require_native_confirmation(self):
        for name, cases in [('removed module signatures', ('untrusted', 'method_exit')),
                            ('removed Dashboard hook', ('stale_hook', 'invalid_hooks', 'write_refused', 'method_exit'))]:
            with self.subTest(name=name):
                ok = self.run_check(name, 'success')
                self.assertEqual(ok.returncode, 0, ok.stderr)
            for case in cases:
                with self.subTest(name=name, case=case):
                    self.assertNotEqual(self.run_check(name, case).returncode, 0)


if __name__ == '__main__':
    unittest.main()
