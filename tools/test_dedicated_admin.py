#!/usr/bin/env python3
"""Exercise the dedicated admin page and native authorization in an isolated PBX namespace."""
import json
import hashlib
import os
from pathlib import Path
import pty
import pwd
import re
import shutil
import subprocess
import tempfile
import unittest
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / 'slsmassnotifyserver'
APACHE = Path('/etc/apache2/conf-available')
ALIAS = 'AliasMatch "^/sll-admin/?$" "/var/www/html/mass-notify/index.php"'
BOTH = ALIAS + '\n# SLL admin UI: both\n'
TEMPLATE = Path('/etc/sls-mass-notify/admin-ui.html')
OPTION = ROOT / 'tools/sll-admin.html'
PREFERENCES = Path('/var/lib/asterisk/SLS_Mass_Notifications_Plugin/admin-workspace.json')
RENDER = r'''
require $argv[1];
$_SERVER = json_decode($argv[2], true);
$_GET = json_decode($argv[3], true);
http_response_code(200);
ob_start();
\SLS\MassNotify\AdminWorkspace::render();
echo json_encode([http_response_code(), ob_get_clean(), session_status()]);
'''


class DedicatedAdminTests(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.environ.get('SLS_TEST_NAMESPACE'), 'entered')
        self.assertNotEqual(os.environ['SLS_TEST_PARENT_MOUNT_NS'], os.readlink('/proc/self/ns/mnt'))
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        os.chmod(private.name, 0o755)
        subprocess.run(['mount', '--bind', private.name, str(APACHE)], check=True)
        self.addCleanup(subprocess.run, ['umount', str(APACHE)], check=True)
        self.config = APACHE / 'sls-mass-notify.conf'
        self.config.write_text(ALIAS + '\n')
        self.config.chmod(0o644)
        PREFERENCES.parent.mkdir(mode=0o750, exist_ok=True)
        for path in (PREFERENCES, PREFERENCES.with_suffix('.json.lock'), TEMPLATE):
            self.addCleanup(path.unlink, missing_ok=True)
        if OPTION.exists():
            shutil.copyfile(OPTION, TEMPLATE)
            TEMPLATE.chmod(0o644)

    def render(self, args=None, **server):
        environment = {'REQUEST_METHOD': 'GET', 'HTTPS': 'on', **server}
        raw = subprocess.check_output(['php', '-n', '-r', RENDER, str(MODULE / 'AdminWorkspace.php'),
                                       json.dumps(environment), json.dumps(args or {})], text=True)
        code, body, session_status = json.loads(raw)
        self.assertEqual(session_status, 1)  # PHP_SESSION_NONE
        return code, body

    def settings(self, values=None):
        php = r'''
require $argv[1];
$settings = \SLS\MassNotify\AdminWorkspace::class;
if (getenv('SLL_FIXTURE_WEB_USER') === '1') {
    require_once dirname($argv[1]).'/bin/sls_mass_notify/sls_atomic_json.php';
    $user = posix_getpwnam('asterisk');
    if (!posix_setgid($user['gid']) || !posix_setuid($user['uid'])) { exit(1); }
}
echo json_encode($argc === 2 ? $settings::status() : $settings::save(json_decode($argv[2], true)));
'''
        command = ['php', '-r', php, str(MODULE / 'AdminWorkspace.php')]
        if values is not None:
            command.append(json.dumps(values))
        env = dict(os.environ, SLL_FIXTURE_WEB_USER='1' if getattr(self, 'service_user', False) else '0')
        return json.loads(subprocess.check_output(command, env=env))

    def test_page_is_an_optional_verified_asset_not_available_with_just_an_alias(self):
        TEMPLATE.unlink(missing_ok=True)
        self.assertEqual(self.render(), (503, ''))
        self.assertEqual(self.settings()['state'], 'unavailable')
        TEMPLATE.write_text('Unrecognized page')
        self.assertEqual(self.render(), (503, ''))
        TEMPLATE.unlink()
        TEMPLATE.symlink_to(OPTION)
        self.assertEqual(self.render(), (503, ''))
        TEMPLATE.unlink()
        shutil.copyfile(OPTION, TEMPLATE)
        TEMPLATE.chmod(0o644)
        self.assertEqual(self.render()[0], 200)
        self.assertFalse(list(MODULE.rglob('sll-admin.html')))
        self.assertNotIn('<iframe ', (MODULE / 'AdminWorkspace.php').read_text())
        self.assertNotIn('<?', OPTION.read_text())
        self.assertLess(OPTION.stat().st_size, 14336)
        self.config.unlink()
        self.assertEqual(self.render(), (404, ''))
        self.assertEqual(self.settings()['state'], 'not_installed')
        self.assertFalse(self.settings(dict(access='open', start='help', revision='0'))['success'])
        self.assertFalse(PREFERENCES.exists())

    def test_workspace_changes_persist_independently_and_cannot_overwrite_a_newer_choice(self):
        self.config.write_text(BOTH)
        initial = self.settings()
        self.assertEqual((initial['mode'], initial['state'], initial['start']), ('both', 'available', 'general'))
        self.assertFalse(PREFERENCES.exists())
        values = dict(access='open', start='announce', revision=initial['revision'])
        self.assertTrue(self.settings(values)['success'])
        self.assertIn('src="/admin/config.php?display=slsmassnotifyserver&amp;view=compose"', self.render()[1])
        self.assertIn('src="/admin/config.php?display=slsmassnotifyserver_help"', self.render({'section':'help'})[1])
        values.update(access='paused')
        self.assertFalse(self.settings(values)['success'])
        values.update(revision=self.settings()['revision'])
        self.assertTrue(self.settings(values)['success'])
        self.assertEqual(self.settings()['state'], 'paused')
        for query in ({}, {'section':'announce'}, {'section':'general'}):
            code, body = self.render(query)
            self.assertEqual(code, 403)
            self.assertNotIn('<iframe', body)
            self.assertNotIn('<script', body)
        self.assertEqual(self.render(REQUEST_METHOD='HEAD'), (403, ''))
        self.assertTrue(self.settings(dict(values, access='open', revision=self.settings()['revision']))['success'])
        self.assertEqual(self.render()[0], 200)
        self.assertFalse((PREFERENCES.parent / '.config').exists())

    def service_workspace(self):
        account = pwd.getpwnam('asterisk')
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        os.chown(private.name, account.pw_uid, account.pw_gid)
        subprocess.run(['mount', '--bind', private.name, str(PREFERENCES.parent)], check=True)
        self.addCleanup(subprocess.run, ['umount', str(PREFERENCES.parent)], check=True)
        self.service_user = True
        return account

    def snapshot(self, restore=None, retained_group=False):
        php = r"""
interface BMO {}
require $argv[1];
if ($argc >= 3) {
    $type = new ReflectionClass(\FreePBX\modules\Slsmassnotifyserver::class);
    $module = $type->newInstanceWithoutConstructor();
    if ($argc === 4) {
        if (!posix_setuid(posix_getpwnam('asterisk')['uid'])) { exit(1); }
        $type->getProperty('nativeRestoreStagingDir')->setValue($module, $type->getMethod('nativeRestoreStagingDirectory')->invoke($module));
    }
    $type->getMethod('restoreAdminWorkspacePreferences')->invoke($module, json_decode($argv[2], true));
}
echo json_encode(\SLS\MassNotify\AdminWorkspace::backupPreferences());
"""
        command = ['php', '-r', php, str(MODULE / 'Slsmassnotifyserver.class.php')]
        if restore is not None:
            command.append(json.dumps(restore))
        if retained_group:
            command.append('retained')
        return json.loads(subprocess.check_output(command, stderr=None if retained_group else subprocess.PIPE))

    def test_native_backup_carries_only_page_choices_and_never_reopens_access(self):
        self.service_workspace()
        snapshot = self.snapshot
        self.assertIsNone(snapshot())
        self.assertFalse(PREFERENCES.with_suffix('.json.lock').exists())
        saved = dict(access='paused', start='announce')
        self.assertTrue(self.settings(dict(saved, revision='0'))['success'])
        self.assertEqual(snapshot(), saved)
        revision = self.settings()['revision']
        self.config.unlink()
        self.assertEqual(snapshot(dict(access='open', start='help')), dict(access='paused', start='help'))
        self.assertEqual(self.render()[0], 404)
        self.config.write_text(BOTH)
        self.config.chmod(0o644)
        self.assertEqual(self.render()[0], 403)
        self.assertFalse(self.settings(dict(access='open', start='logs', revision=revision))['success'])
        self.assertTrue(self.settings(dict(access='open', start='logs', revision=self.settings()['revision']))['success'])
        self.assertEqual(snapshot(saved), saved)
        self.assertEqual(self.render()[0], 403)
        PREFERENCES.unlink()
        with self.assertRaises(subprocess.CalledProcessError):
            snapshot()
        with self.assertRaises(subprocess.CalledProcessError):
            snapshot(dict(access='open', start='help'))
        self.assertEqual(self.render()[0], 503)

    def test_restore_can_write_to_a_service_owned_workspace(self):
        account = self.service_workspace()
        self.snapshot(dict(access='paused', start='logs'))
        self.assertEqual(self.settings()['state'], 'paused')
        for path in (PREFERENCES, PREFERENCES.with_suffix('.json.lock')):
            info = path.stat()
            self.assertEqual((info.st_uid,info.st_gid,info.st_mode & 0o777), (account.pw_uid,account.pw_gid,0o640))

    def test_restore_with_service_uid_and_retained_group(self):
        account = self.service_workspace()
        for name in ('config-backups', 'sounds', 'sounds/tones', '.sll-native-restore'):
            path = PREFERENCES.parent / name
            path.mkdir()
            os.chown(path, account.pw_uid, account.pw_gid)
            path.chmod(0o2700 if name == '.sll-native-restore' else 0o750)
        self.snapshot(dict(access='paused', start='logs'), retained_group=True)
        self.assertEqual(self.settings()['state'], 'paused')
        for path in (PREFERENCES, PREFERENCES.with_suffix('.json.lock')):
            self.assertEqual(path.stat().st_gid,account.pw_gid)
        self.assertTrue(self.settings(dict(access='open', start='logs', revision=self.settings()['revision']))['success'])

    def test_unreadable_policy_and_unrecognized_options_do_not_enable_the_workspace(self):
        values = dict(access='open', start='general', revision=self.settings()['revision'])
        for bad in (dict(start='unknown'),dict(start=[]),dict(access=''),dict(access=['open']),dict(revision=[])):
            self.assertFalse(self.settings(dict(values, **bad))['success'])
        self.assertFalse(PREFERENCES.exists())
        self.assertTrue(self.settings(dict(values, access='paused'))['success'])
        previous = PREFERENCES.read_bytes()
        PREFERENCES.unlink()
        self.assertEqual(self.render()[0], 503)
        for bad in (b'{}', b'not-json', b' ' * 4096, previous.replace(b'"paused"',b'"ignored"')):
            PREFERENCES.write_bytes(bad)
            PREFERENCES.chmod(0o640)
            self.assertEqual(self.render()[0], 503)
            self.assertEqual(self.settings()['state'], 'unavailable')
            self.assertFalse(self.settings(values)['success'])
            self.assertEqual(PREFERENCES.read_bytes(), bad)

    def test_installer_checks_the_optional_view_only_when_selected(self):
        installer = str(ROOT / 'tools/install_release.sh')
        command = r'''
source "$1"
SELECTED_ADMIN_UI="$2"; DOWNLOAD_DIR="$3"; OFFLINE_ASSET_DIR="$4"; URL=""
stage_admin_ui_asset
'''
        with tempfile.TemporaryDirectory() as directory:
            offline = Path(directory, 'offline')
            offline.mkdir()
            def stage(mode):
                staged = Path(tempfile.mkdtemp(dir=directory))
                result = subprocess.run(['bash','-c',command,'test',installer,mode,str(staged),str(offline)],
                                        text=True, capture_output=True)
                return result, list(staged.iterdir())
            result, files = stage('freepbx')
            self.assertEqual((result.returncode, files), (0, []), result.stderr)
            TEMPLATE.unlink(missing_ok=True)
            self.assertNotEqual(stage('dedicated')[0].returncode, 0)
            asset = offline / 'sll-admin.html'
            asset.write_text('wrong version')
            self.assertNotEqual(stage('both')[0].returncode, 0)
            shutil.copyfile(OPTION, asset)
            for choice in ('both', 'dedicated'):
                result, files = stage(choice)
                self.assertEqual(result.returncode, 0, result.stderr)
                view, = files
                self.assertEqual(hashlib.sha256(view.read_bytes()).digest(), hashlib.sha256(OPTION.read_bytes()).digest())

    def test_signed_updater_uses_one_optional_download_and_no_second_package_download(self):
        installer = str(ROOT / 'tools/install_release.sh')
        command = r'''
source "$1"
SELECTED_ADMIN_UI="$2"; DOWNLOAD_DIR="$3"; OFFLINE_ASSET_DIR="$4"; URL=""
SLS_MASS_NOTIFY_UPDATE_ASSET_BASE="https://github.com/vipgabe09267/SouthlandLabs_Mass_Notify_server/releases/download/v$INSTALLER_RELEASE_VERSION"
view="$5"
fetch_release_asset() { printf 'fetch %s\n' "$1"; cp "$view" "$2"; }
stage_admin_ui_asset
'''
        TEMPLATE.unlink()
        for mode in ['freepbx','dedicated','both']:
            with tempfile.TemporaryDirectory() as directory:
                result = subprocess.run(['bash','-c',command,'test',installer,mode,directory,directory,str(OPTION)],
                                        text=True, capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                downloads = [line for line in result.stdout.splitlines() if line.startswith('fetch ')]
                self.assertEqual(len(downloads), int(mode!='freepbx'))
                if downloads: self.assertTrue(downloads[0].endswith('/sll-admin.html'))

    def test_workspace_contains_every_native_settings_section_and_the_composer(self):
        code, body = self.render()
        self.assertEqual(code, 200)
        icon = '/admin/assets/slsmassnotifyserver/southlandservers-favicon.png'
        self.assertIn(f'<link rel="icon" type="image/png" href="{icon}"', body)
        self.assertIn(f'<img src="{icon}"', body)
        self.assertTrue((MODULE / 'assets' / Path(icon).name).is_file())
        self.assertIn('src="/admin/config.php?display=slsmassnotifyserver_other"', body)
        self.assertIn('href="#sll-admin-panel"', body)
        sections = re.findall(r'href="/sll-admin\?section=([a-z]+)"', body)
        self.assertEqual(len(sections), len(set(sections)))
        displays = set()
        for section in sections:
            code, html = self.render({'section': section})
            self.assertEqual(code, 200)
            self.assertLessEqual(len(html.encode()), 16384)
            display, = re.findall(r'<iframe [^>]*src="/admin/config.php\?display=([^"]+)"', html)
            self.assertIn(f'href="/admin/config.php?display={display}"', html)
            selected, = re.findall(r'href="/sll-admin\?section=([a-z]+)" aria-current="page"', html)
            self.assertEqual(selected, section)
            label, = re.findall(r'<iframe [^>]*title="([^"]+)"', html)
            self.assertRegex(html, r'aria-controls="sll-sections"[^>]*><span>Sections</span><strong>' + re.escape(label))
            displays.add(display)
        native = ElementTree.parse(MODULE / 'module.xml').getroot().find('menuitems')
        self.assertEqual(displays, {item.tag for item in native if not item.get('href')}
                         | {'slsmassnotifyserver&amp;view=compose'})

    def test_only_explicit_tls_read_requests_and_literal_destinations_are_admitted(self):
        self.assertEqual(self.render(HTTPS='', HTTP_X_FORWARDED_PROTO='https')[0], 403)
        self.assertEqual(self.render(REQUEST_METHOD='HEAD'), (200, ''))
        self.assertEqual(self.render(REQUEST_METHOD='POST')[0], 405)
        for args in [{'section': []}, {'section': '//example.test'}, {'next': '/other'}]:
            self.assertEqual(self.render(args)[0], 404)
        self.config.write_text('# '+ALIAS+'\n')
        self.assertEqual(self.render()[0], 404)

    def test_dedicated_only_leaves_the_dashboard_untouched_but_checks_sll_pages(self):
        php = r'''
interface BMO {}
require $argv[1];
class AdminHookFixture extends \FreePBX\modules\Slsmassnotifyserver {
    public function __construct() {}
    public function enforceOperatorPageAccess(string $page): void { echo "authorize:$page;"; }
    public function renderBetaNotice(): string { return 'notice'; }
}
$module = new AdminHookFixture();
foreach (['index', 'slsmassnotifyserver_other'] as $page) {
    ob_start();
    $module->doConfigPageInit($page);
    $pages[] = ob_get_clean();
}
echo json_encode($pages);
'''
        for config in (ALIAS + '\n', BOTH, ''):
            self.config.write_text(config)
            dashboard, general = json.loads(subprocess.check_output(
                ['php', '-r', php, str(MODULE / 'Slsmassnotifyserver.class.php')]))
            self.assertEqual(general, 'authorize:slsmassnotifyserver_other;notice')
            if config == ALIAS + '\n':
                self.assertEqual(dashboard, '')
            else:
                self.assertIn('dashboard_assets.js', dashboard)
                self.assertTrue(dashboard.endswith('notice'))

    def test_dashboard_widget_follows_the_selected_mode(self):
        modules = Path('/var/www/html/admin/modules')
        with tempfile.TemporaryDirectory() as directory:
            module = Path(directory) / 'slsmassnotifyserver'
            module.mkdir()
            shutil.copyfile(MODULE / 'AdminWorkspace.php', module / 'AdminWorkspace.php')
            subprocess.run(['mount', '--bind', directory, str(modules)], check=True)
            try:
                php = r'''require $argv[1]; $s=new \FreePBX\modules\Dashboard\Sections\SlsMassNotifyAnnouncement();
                    echo json_encode($s->getSections(['sls_mass_notify_announcement' => '5']));'''
                command = ['php', '-r', php, str(MODULE / 'dashboard/sections/SlsMassNotifyAnnouncement.class.php')]
                self.assertEqual(json.loads(subprocess.check_output(command)), [])
                self.config.write_text(BOTH)
                combined, = json.loads(subprocess.check_output(command))
                self.assertEqual((combined['section'], combined['order']), ('sls_mass_notify_announcement', '5'))
                self.assertEqual(self.render({'section': 'announce'})[0], 200)
                subprocess.run(['php', str(ROOT / 'tools/test_dashboard_section.php')], check=True)
                self.config.unlink()
                native, = json.loads(subprocess.check_output(command))
                self.assertEqual(native, combined)
                self.assertEqual(self.render()[0], 404)
            finally:
                subprocess.run(['umount', str(modules)], check=True)

    def test_installer_workspace_check_keeps_only_the_verified_status(self):
        harness = r'''
source "$1"
INSTALL_TEMP_ROOT="$2"
SELECTED_ADMIN_UI=dedicated
cmp() { return 0; }
capture_local_web_probe_authority() { return 0; }
authenticated_local_web_probe_program() { return 0; }
sls_supervised_as_asterisk() { printf '%s' "$FIXTURE_RESPONSE"; }
log() { :; }
verify_dashboard_integration
'''
        installer = str(ROOT / 'tools/install_release.sh')
        for response, should_pass in [('200\n', True), ('403\n', False), ('200\nunexpected body', False)]:
            with self.subTest(response=response), tempfile.TemporaryDirectory() as scratch:
                result = subprocess.run(['bash', '-c', harness, 'fixture', installer, scratch],
                    capture_output=True, text=True, env={**os.environ, 'FIXTURE_RESPONSE': response})
                self.assertEqual(result.returncode == 0, should_pass, result.stderr)
                self.assertEqual(list(Path(scratch).iterdir()), [])
                self.assertNotIn('unexpected body', result.stdout + result.stderr)

    def test_saved_page_preferences_reach_the_supervised_installation_probe(self):
        # Exercise sls_runtime_account, including its mandatory timeout and kill grace.
        harness = r'''
source "$1"
DATA_DIR="$2"
SELECTED_ADMIN_UI="$3"
INSTALL_LOG_OUTPUT=/dev/null
LOG_FILE=/dev/null
cmp() { return 0; }
log() { echo "$*" >&2; }
php() { echo widget >&3; }
run_without_install_maintenance_lock() {
    [[ $1 = sls_bounded_native_command && $2 = 10 && $3 = 2 ]] || return 64
    [[ "${*: -3:2}" = "/usr/bin/php -r" && "${!#}" = *AdminWorkspace::status* ]] || return 64
    printf '%s' "$FIXTURE_STATE"
}
local_web_probe() { echo "$1 $3 $4" >&3; }
exec 3>&1
verify_dashboard_integration
'''
        installer = str(ROOT / 'tools/install_release.sh')
        for state,expected in [('paused',403),('available',200),('unavailable',None)]:
            for mode in ('both','dedicated'):
                with self.subTest(state=state,mode=mode), tempfile.TemporaryDirectory() as scratch:
                    (Path(scratch)/'admin-workspace.json').write_text('{}')
                    result = subprocess.run(['bash','-c',harness,'fixture',installer,scratch,mode],
                        capture_output=True, text=True, env={**os.environ,'FIXTURE_STATE':state})
                    self.assertEqual(result.returncode == 0, expected is not None, result.stderr)
                    lines = [f'/sll-admin ^{expected}$ application'] if expected else []
                    if expected and mode == 'both':
                        lines.append('widget')
                    self.assertEqual(result.stdout.splitlines(), lines)

    def test_both_requires_workspace_and_dashboard_verification(self):
        harness = r'''
source "$1"
SELECTED_ADMIN_UI=both
INSTALL_LOG_OUTPUT=/dev/null
LOG_FILE=/dev/null
cmp() { return 0; }
log() { :; }
local_web_probe() { echo workspace; return "$PROBE_STATUS"; }
php() { echo widget >&3; return "$WIDGET_STATUS"; }
exec 3>&1
verify_dashboard_integration
'''
        installer = str(ROOT / 'tools/install_release.sh')
        for web, widget in [(0, 0), (1, 0), (0, 1)]:
            with self.subTest(web=web, widget=widget):
                result = subprocess.run(['bash', '-c', harness, 'fixture', installer],
                    capture_output=True, text=True, env={**os.environ, 'PROBE_STATUS': str(web), 'WIDGET_STATUS': str(widget)})
                self.assertEqual(result.returncode == 0, not web and not widget, result.stderr)
                self.assertEqual('widget' in result.stdout, not web)

    def test_native_login_and_section_permission_are_both_required(self):
        php = r'''
require $argv[1];
class SettingsFixture {
    use \FreePBX\modules\SlsOperators;
    public function getActiveSettings() { return []; }
}
class ScopedAccount {
    public function checkSection($page) { return $page === 'slsmassnotifyserver'; }
}
$site = new SettingsFixture();
foreach (['database', 'usermanager', 'none', 'webserver'] as $auth) {
    $GLOBALS['amp_conf']['AUTHTYPE'] = $auth;
    unset($_SESSION['AMP_user']);
    $states = [$site->operatorPageAllowed('slsmassnotifyserver')];
    $_SESSION['AMP_user'] = new ScopedAccount();
    $states[] = $site->operatorPageAllowed('slsmassnotifyserver');
    $states[] = $site->operatorPageAllowed('slsmassnotifyserver_other');
    $results[$auth] = $states;
}
echo json_encode($results);
'''
        for config in (ALIAS + '\n', BOTH):
            self.config.write_text(config)
            result = json.loads(subprocess.check_output(['php', '-r', php, str(MODULE / 'Operators.php')]))
            self.assertEqual(result, {kind: [False, kind in ('database', 'usermanager'), False]
                                      for kind in ('database', 'usermanager', 'none', 'webserver')})

    def test_only_authenticated_full_freepbx_admin_can_change_availability_over_https(self):
        php = r'''
require $argv[1];
class AdminFixture {
    use \FreePBX\modules\SlsOperators;
    public function getActiveSettings() { return []; }
}
class AccountFixture {
    public string $username = 'maintainer';
    public bool $allowed = true;
    public bool $full = false;
    public function checkSection($page) { return $this->allowed && $page === 'slsmassnotifyserver_other'; }
    public function getAmpUser($name) { return ['sections'=> $this->full ? ['*'] : ['slsmassnotifyserver_other'], 'mode'=>'database']; }
}
$site = new AdminFixture();
$data = ['workspace_access'=>'paused','workspace_start'=>'general','workspace_revision'=>'0'];
$GLOBALS['amp_conf']['AUTHTYPE'] = 'database';
$_SERVER['HTTPS']='on';
$try = static fn() => $site->saveAdminWorkspace($data)['success'];
$result = [$try()];
$user = $_SESSION['AMP_user'] = new AccountFixture;
$result[] = $try();
$user->full = true;
$user->allowed = false;
$result[] = $try();
$user->allowed = true;
$GLOBALS['sls_operator_portal_principal'] = ['id'=>'recovery_admin'];
$result[] = $try();
unset($GLOBALS['sls_operator_portal_principal']);
$_SERVER['HTTPS']='off';
$result[] = $try();
$_SERVER['HTTPS']='on';
$GLOBALS['amp_conf']['AUTHTYPE']='none';
$result[] = $try();
$GLOBALS['amp_conf']['AUTHTYPE']='database';
$result[] = $try();
echo json_encode($result);
'''
        states = json.loads(subprocess.check_output(['php','-r',php,str(MODULE/'Operators.php')]))
        self.assertEqual(states, [False]*6 + [True])
        self.assertEqual(self.render()[0],403)

    def test_installer_accepts_only_the_expected_workspace_response_for_each_state(self):
        php = r'''require $argv[1]; echo (int)\FreePBX\modules\SlsLocalWebProbe::installerResponseMatches(
            '/sll-admin', (int)$argv[2], stream_get_contents(STDIN), '');'''
        def matches(code,body):
            return bool(int(subprocess.check_output(['php','-r',php,str(MODULE/'LocalWebProbe.php'),str(code)],input=body,text=True)))
        state = self.settings()
        for section in state['sections']:
            code, body = self.render({'section':section})
            self.assertTrue(matches(code, body), section)
            self.assertFalse(matches(403, body))
        self.assertTrue(self.settings(dict(access='paused',start='logs',revision=state['revision']))['success'])
        code, body = self.render()
        self.assertTrue(matches(code, body))
        self.assertFalse(matches(200,body))
        self.assertFalse(matches(403,'Forbidden'))
        self.assertFalse(matches(200,'<meta name="application-name" content="SLL Mass Notify Admin"><iframe src="/admin/config.php?display=other">'))

    def test_help_only_account_cannot_export_a_profile_without_an_sll_role(self):
        php = r'''
interface BMO {}
require $argv[1];
class HelpOnlyUser extends \FreePBX\modules\Slsmassnotifyserver {
    public function currentOperator(): array { throw new DomainException('No assigned SLL identity'); }
}
$site = (new ReflectionClass(HelpOnlyUser::class))->newInstanceWithoutConstructor();
$available = new ReflectionMethod($site, 'canExportInstallationProfile');
echo json_encode([$available->invoke($site), $site->getInstallationProfile()['success']]);
'''
        result = subprocess.check_output(['php', '-r', php, str(MODULE / 'Slsmassnotifyserver.class.php')])
        self.assertEqual(json.loads(result), [False, False])

    def test_verified_auth_type_finishes_explicitly(self):
        from pathlib import Path
        # A successful FreePBX bootstrap can leave a nonzero implicit CLI exit.
        text = (Path(__file__).resolve().parents[1] / 'tools/install_release.sh').read_text()
        probe, = [line.split("php -r '", 1)[1].split("'", 1)[0] for line in text.splitlines() if 'if ! auth_mode=' in line]
        self.assertIn('require "/etc/freepbx.conf";', probe)
        fixture = 'class FreePBX { static function Config(){return new self;} function get($key){return $key==="AUTHTYPE"?$GLOBALS["argv"][1]:"";}}'
        body = probe.replace('require "/etc/freepbx.conf";', fixture) + ' exit(151);'
        for value in ('database', 'usermanager', 'webserver', 'none', ''):
            r = subprocess.run(['php', '-r', body, '--', value], text=True, capture_output=True)
            if value in ('database', 'usermanager'):
                self.assertEqual((r.returncode, r.stdout), (0, 'sll-auth-' + value))
            else:
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(r.stdout, '')

    def test_upgrade_retains_mode_and_requires_an_explicitly_qualified_native_pair(self):
        harness = r'''
source "$1"
module_registry_state() {
    if [ "$1" = framework ]; then printf 'enabled\t%s\n' "$FIXTURE_FRAMEWORK";
    else printf 'enabled\t17.0.5\n'; fi
}
php() { printf '%s' "$FIXTURE_AUTH"; }
REQUESTED_ADMIN_UI="$2"
choose_admin_ui && printf 'selected=%s\n' "$SELECTED_ADMIN_UI"
'''
        installer = str(ROOT / 'tools/install_release.sh')
        def choice(version, requested='', auth='sll-auth-usermanager'):
            return subprocess.run(['bash', '-c', harness, 'fixture', installer, requested],
                text=True, capture_output=True, stdin=subprocess.DEVNULL, env={**os.environ, 'FIXTURE_FRAMEWORK': version, 'FIXTURE_AUTH': auth})
        self.assertIn('selected=dedicated', choice('17.0.35').stdout)
        self.config.write_text(BOTH)
        self.assertIn('selected=both', choice('17.0.35').stdout)
        self.assertIn('selected=dedicated', choice('17.0.35', 'dedicated').stdout)
        self.assertIn('selected=freepbx', choice('17.0.35', 'freepbx').stdout)
        self.assertNotEqual(choice('17.0.36').returncode, 0)
        self.config.unlink()
        self.assertIn('selected=freepbx', choice('17.0.35').stdout)
        self.assertIn('selected=both', choice('17.0.35', 'both').stdout)
        self.assertNotEqual(choice('17.0.36', 'both').returncode, 0)
        self.assertNotEqual(choice('17.0.35', 'both', auth='').returncode, 0)
        self.assertNotEqual(choice('17.0.36', 'freepbx').returncode, 0)
        self.assertIn('selected=dedicated', choice('17.0.36', 'dedicated').stdout)
        self.assertNotEqual(choice('17.0.35', 'dedicated', auth='').returncode, 0)

        def interactive(version, answers):
            master, slave = pty.openpty()
            try:
                os.write(master, answers.encode())
                return subprocess.run(['bash', '-c', harness, 'fixture', installer, ''],
                    stdin=slave, capture_output=True, text=True, timeout=8,
                    env={**os.environ, 'FIXTURE_FRAMEWORK': version, 'FIXTURE_AUTH': 'sll-auth-usermanager'})
            finally:
                os.close(master)
                os.close(slave)
        result = interactive('17.0.36', '1\n2\n')
        self.assertEqual(result.returncode, 0)
        self.assertIn('selected=dedicated', result.stdout)
        self.assertIn('selected=freepbx', interactive('17.0.35', 'wrong\n1\n').stdout)
        self.assertIn('selected=both', interactive('17.0.35', '3\n').stdout)
        self.assertIn('selected=both', interactive('17.0.35', 'both\n').stdout)
        self.assertNotEqual(interactive('17.0.36', '\nq\n').returncode, 0)
        review = interactive('17.0.36', '3\n')
        self.assertNotEqual(review.returncode, 0)
        self.assertIn('/admin/config.php?display=modules', review.stdout + review.stderr)
        self.assertNotEqual(interactive('17.0.35', 'q\n').returncode, 0)

    def test_only_the_signed_alias_can_qualify_the_https_entry_and_its_dispatch(self):
        native = '*:443 primary.test (/fixture/site.conf:1)\n alias admin.test'
        site = 'Listen 443\n<VirtualHost *:443>\nServerName primary.test\nServerAlias admin.test\nDocumentRoot /var/www/html\nSSLEngine on\n'
        php = r'require $argv[1]; echo count(\FreePBX\modules\SlsLocalWebProbe::targets("admin.test", $argv[2], $argv[3], "/sll-admin"));'
        for alias, ssl, tail, expected in [(ALIAS, True, '', 2), ('', True, '', 0), (ALIAS, False, '', 0),
                (ALIAS, True, 'ProxyPassReverse /mass-notify/ http://backend.invalid/', 0),
                (ALIAS, True, 'ProxyPassReverse /sll-admin http://backend.invalid/', 0),
                (ALIAS, True, 'ProxyPassReverse /epm/ http://backend.invalid/', 2),
                (ALIAS, True, '<Location /mass-notify/index.php>\nRequire all denied\n</Location>', 0)]:
            raw = alias + '\n' + (site if ssl else site.replace('SSLEngine on', '')) + tail + '\n</VirtualHost>'
            result = subprocess.check_output(['python3', '-I', str(MODULE / 'bin/sls_mass_notify/sls_apache_probe_inventory.py')],
                text=True, input=native+'\n# In file: /fixture/site.conf\n'+raw)
            for conf in (raw, json.loads(result)['config']):
                with self.subTest(ssl=ssl, alias=alias, tail=tail):
                    self.assertEqual(int(subprocess.check_output(['php', '-r', php, str(MODULE/'LocalWebProbe.php'), native, conf])), expected)


if __name__ == '__main__':
    unittest.main()
