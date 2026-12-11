#!/usr/bin/python3
"""Private Dashboard repair and installer verification fixtures."""
import grp
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import subprocess
import tempfile
import unittest

if os.environ.get('SLS_TEST_NAMESPACE') != 'entered':
    raise RuntimeError('Run only through tools/run_isolated_tests.sh')
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'slsmassnotifyserver/Slsmassnotifyserver.class.php').read_text()


def method(name):
    found = re.search(r'^\t(?:private|public|protected) function ' + re.escape(name)
                      + r'\([^\n]*\)[^\n]*\n\t\{\n.*?^\t\}', SOURCE,
                      re.MULTILINE | re.DOTALL)
    if found is None:
        raise RuntimeError('Cannot locate the unchanged product method: ' + name)
    return found.group(0)


class DashboardCurrentSourcePreservation(unittest.TestCase):
    def observe(self, saved_legacy, hook_failure):
        account = pwd.getpwnam('asterisk')
        with tempfile.TemporaryDirectory(prefix='sll-audit-final-dashboard-', dir='/run') as temporary:
            base = Path(temporary)
            base.chmod(0o755)
            web = base / 'web'
            data = base / 'data'
            overview = web / 'admin/modules/dashboard/sections/Overview.class.php'
            backup = data / 'backups/dashboard/Overview.class.php'
            view = web / 'admin/modules/dashboard/views/sections'
            for destination in (overview.parent, backup.parent, view):
                destination.mkdir(parents=True, exist_ok=True)
            for directory in [web, data, *web.rglob('*'), *data.rglob('*')]:
                if directory.is_dir():
                    os.chown(directory, account.pw_uid, account.pw_gid)
                    directory.chmod(0o755)
            current = b'<?php /* independently updated Dashboard: new vendor Overview */\n'
            legacy = b'<?php /* older saved Dashboard: legacy vendor Overview */\n'
            overview.write_bytes(current)
            os.chown(overview, account.pw_uid, account.pw_gid)
            overview.chmod(0o644)
            if saved_legacy:
                backup.write_bytes(legacy)
                os.chown(backup, account.pw_uid, account.pw_gid)
                backup.chmod(0o600)
            selected = '\n'.join(method(name) for name in (
                'ensureDashboardWidget', 'readNativeBackupFile', 'readManagedTextFile',
                'writeManagedTextFile', 'unlinkNamedFileIfIdentity',
                'removeLegacyDashboardOverviewPatch'))
            selected = selected.replace('/var/www/html', str(web))
            # The real whitelist remains in effect, with its fixed web prefix
            # relocated to the same private tree as the fixed target path.
            fixture = '''<?php
class AuditDashboardRestore {
 const PLUGIN_DATA_DIR = DATA_VALUE;
 public function run() { $this->ensureDashboardWidget(); }
 private function copyRuntimeFile($source,$target,$mode=0644,$overwrite=true) {
  $this->writeManagedTextFile($target,"<?php /* inert current widget */\\n",$mode);
 }
 private function refreshDashboardHookIndex() {
  if (getenv('AUDIT_HOOK_FAILURE') === '1') { throw new \\RuntimeException('inert hook-discovery failure'); }
 }
 ACTUAL_METHODS
}
$failure = null;
try { (new AuditDashboardRestore)->run(); }
catch (\\Throwable $error) { $failure = $error->getMessage(); }
echo json_encode(['uid'=>posix_geteuid(),'failure'=>$failure]),"\\n";
'''.replace('DATA_VALUE', "'" + str(data) + "'").replace('ACTUAL_METHODS', selected)
            php = base / 'fixture.php'
            php.write_text(fixture)
            php.chmod(0o644)
            result = subprocess.run(['/usr/sbin/runuser', '-u', 'asterisk', '--',
                                     '/usr/bin/php', str(php)], capture_output=True,
                                    text=True, timeout=15,
                                    env={**os.environ, 'AUDIT_HOOK_FAILURE': '1' if hook_failure else '0'})
            self.assertEqual(result.returncode, 0, result.stderr)
            observed = json.loads(result.stdout)
            self.assertEqual(observed['uid'], account.pw_uid)
            self.assertEqual(observed['failure'], 'inert hook-discovery failure' if hook_failure else None)
            self.assertEqual(overview.read_bytes(), current, 'A stale saved backup must never replace the current native Dashboard source')
            self.assertEqual(backup.exists(), saved_legacy, 'Retain the original recovery evidence instead of deleting it')
            if saved_legacy: self.assertEqual(backup.read_bytes(), legacy)
            self.assertTrue((overview.parent / 'SlsMassNotifyAnnouncement.class.php').is_file())

    def test_stale_saved_overview_preserves_current_vendor_source_and_evidence(self):
        self.observe(True, False)

    def test_hook_failure_preserves_both_current_vendor_source_and_old_evidence(self):
        self.observe(True, True)

    def test_no_legacy_backup_preserves_unpatched_new_vendor_overview(self):
        self.observe(False, False)


class InstallerDashboardVerification(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='sll-dashboard-verify-', dir='/run')
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.base.chmod(0o755)
        web = self.base / 'web'
        module = web / 'admin/modules/slsmassnotifyserver'
        dashboard = web / 'admin/modules/dashboard'
        product = ROOT / 'slsmassnotifyserver'
        shutil.copytree(product / 'views', module / 'views')
        for name in ('AudiencePicker.php', 'LocationDirectory.php', 'GeographicTargeting.php',
                     'api/sls-mass-notify/security.php'):
            (module / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(product / name, module / name)
        section = 'sections/SlsMassNotifyAnnouncement.class.php'
        view = 'views/sections/sls-mass-notify-announcement.php'
        self.views = []
        self.sections = []
        for overlay in (module / 'dashboard', dashboard):
            (overlay / section).parent.mkdir(parents=True)
            shutil.copy2(product / 'dashboard' / section, overlay / section)
            self.sections.append(overlay / section)
            (overlay / view).parent.mkdir(parents=True)
            shutil.copy2(product / 'dashboard' / view, overlay / view)
            self.views.append(overlay / view)
        bootstrap = self.base / 'bootstrap.php'
        bootstrap.write_text('''<?php
if (getenv('DASHBOARD_CASE') === 'bootstrap_exit') { exit(0); }
class FreePBX {
    public static function Dashboard() { return new self; }
    public function getConfig($key) {
        return getenv('DASHBOARD_CASE') === 'hook_missing' ? [] : [['entries' => [
            ['rawname' => 'SlsMassNotifyAnnouncement', 'section' => 'sls_mass_notify_announcement']
        ]]];
    }
}
function load_view($path, $data) {
    extract($data, EXTR_SKIP);
    ob_start();
    include $path;
    return ob_get_clean();
}
''')
        for path in self.base.rglob('*'):
            path.chmod(0o755 if path.is_dir() else 0o644)
        installer = (ROOT / 'tools/install_release.sh').read_text()
        function = re.search(r'^verify_dashboard_integration\(\) \{\n.*?^\}(?=\n\n\w+\(\) \{)', installer,
                             re.MULTILINE | re.DOTALL).group()
        self.script = function.replace('/var/www/html', str(web)).replace('/etc/freepbx.conf', str(bootstrap))

    def verify(self, scenario, expected):
        log_file = self.base / 'verification.log'
        result = subprocess.run(
            ['/bin/bash', '-c', 'set -eu\nlog() { echo "$@"; }\n'
             'php() { /usr/sbin/runuser -u asterisk -- /usr/bin/php "$@"; }\n'
             + self.script + '\nverify_dashboard_integration'],
            env={**os.environ, 'MODULE': 'slsmassnotifyserver', 'LOG_FILE': str(log_file),
                 'DASHBOARD_CASE': scenario, 'SELECTED_ADMIN_UI': 'freepbx'},
            capture_output=True, text=True, timeout=15)
        output = result.stdout + result.stderr + (log_file.read_text() if log_file.exists() else '')
        self.assertEqual(result.returncode, expected, output)

    def test_no_session_section_and_both_installed_view_states(self):
        self.verify('healthy', 0)

    def test_hook_missing(self):
        self.verify('hook_missing', 1)

    def test_native_bootstrap_and_section_must_return(self):
        self.verify('bootstrap_exit', 1)
        self.replace_section('exit(0);')
        self.verify('section_exit', 1)

    def replace_section(self, content):
        for section in self.sections:
            section.write_text(r'<?php namespace FreePBX\modules\Dashboard\Sections; '
                               'class SlsMassNotifyAnnouncement { public function getContent($section) { '
                               + content + ' } }')

    def test_css_marker_does_not_prove_rendered_controls(self):
        self.replace_section('return "<style>#dashboard-sls-mass-notify-announcement {}</style>";')
        self.verify('css_only', 1)

    def test_installed_view_must_render_wizard_and_composer(self):
        original = self.views[0].read_text()
        for incomplete in ('!$setup_complete', '$setup_complete'):
            with self.subTest(incomplete=incomplete):
                for view in self.views:
                    view.write_text('<?php if (' + incomplete + ') { echo "<style>#dashboard-sls-mass-notify-announcement{}</style>"; return; } ?>' + original)
                self.verify('healthy', 1)


class ReloadCronPreservation(unittest.TestCase):
    def test_native_cron_edits_stay_inside_the_reload_process(self):
        self.assertNotEqual(os.environ['SLS_TEST_PARENT_MOUNT_NS'], os.readlink('/proc/self/ns/mnt'))
        temporary = tempfile.TemporaryDirectory(prefix='sll-cron-view-', dir='/run')
        self.addCleanup(temporary.cleanup)
        helper = Path(temporary.name) / 'sls_installer_recovery.py'
        shutil.copyfile(ROOT / 'slsmassnotifyserver/bin/sls_mass_notify' / helper.name, helper)
        spool = Path('/var/spool/cron/crontabs')
        gid = grp.getgrnam('crontab').gr_gid
        subprocess.run(['mount', '-t', 'tmpfs', '-o', f'mode=1730,gid={gid}', 'tmpfs', str(spool)], check=True)
        self.addCleanup(subprocess.run, ['umount', str(spool)], check=True)
        original = b'37 4 * * * /usr/bin/true # existing schedule\n'
        table = ['/usr/bin/crontab', '-u', 'asterisk']
        private = ['/usr/bin/python3', '-I', str(helper), '--private-reload', '/usr/sbin/runuser', '-u', 'asterisk', '--']
        for existing in (False, True):
            if existing:
                subprocess.run([*table, '-'], input=original, check=True)
            rewrite = 'test "$(id -un)" = asterisk && { crontab -l 2>/dev/null || :; } && ' \
                      'echo "15 9 * * * /usr/bin/true" | crontab - && crontab -l'
            seen = subprocess.check_output([*private, '/bin/sh', '-ec', rewrite])
            if existing:
                self.assertIn(original, seen)
                self.assertEqual(subprocess.check_output([*table, '-l']), original)
            else:
                self.assertFalse((spool / 'asterisk').exists())
            self.assertIn(b'15 9 * * * /usr/bin/true', seen)


if __name__ == '__main__':
    unittest.main()
