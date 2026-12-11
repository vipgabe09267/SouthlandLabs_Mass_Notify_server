#!/usr/bin/env python3
"""Exercise the dedicated admin page and native authorization in an isolated PBX namespace."""
import json
import os
from pathlib import Path
import pty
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
        subprocess.run(['mount', '--bind', private.name, str(APACHE)], check=True)
        self.addCleanup(subprocess.run, ['umount', str(APACHE)], check=True)
        self.config = APACHE / 'sls-mass-notify.conf'
        self.config.write_text(ALIAS + '\n')

    def render(self, args=None, **server):
        environment = {'REQUEST_METHOD': 'GET', 'HTTPS': 'on', **server}
        raw = subprocess.check_output(['php', '-n', '-r', RENDER, str(MODULE / 'AdminWorkspace.php'),
                                       json.dumps(environment), json.dumps(args or {})], text=True)
        code, body, session_status = json.loads(raw)
        self.assertEqual(session_status, 1)  # PHP_SESSION_NONE
        return code, body

    def test_workspace_contains_every_native_settings_section_and_the_composer(self):
        code, body = self.render()
        self.assertEqual(code, 200)
        self.assertIn('src="/admin/config.php?display=slsmassnotifyserver_other"', body)
        self.assertIn('href="#sll-admin-panel"', body)
        sections = re.findall(r'href="/sll-admin\?section=([a-z]+)"', body)
        self.assertEqual(len(sections), len(set(sections)))
        displays = set()
        for section in sections:
            code, html = self.render({'section': section})
            self.assertEqual(code, 200)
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

    def test_dashboard_widget_follows_the_selected_mode(self):
        modules = Path('/var/www/html/admin/modules')
        with tempfile.TemporaryDirectory() as directory:
            module = Path(directory) / 'slsmassnotifyserver'
            module.mkdir()
            shutil.copyfile(MODULE / 'AdminWorkspace.php', module / 'AdminWorkspace.php')
            subprocess.run(['mount', '--bind', directory, str(modules)], check=True)
            try:
                php = r'''require $argv[1]; $s=new \FreePBX\modules\Dashboard\Sections\SlsMassNotifyAnnouncement();
                    echo json_encode($s->getSections(null));'''
                command = ['php', '-r', php, str(MODULE / 'dashboard/sections/SlsMassNotifyAnnouncement.class.php')]
                self.assertEqual(json.loads(subprocess.check_output(command)), [])
                self.config.unlink()
                native, = json.loads(subprocess.check_output(command))
                self.assertEqual((native['section'], native['order']), ('sls_mass_notify_announcement', '50'))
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
        result = json.loads(subprocess.check_output(['php', '-r', php, str(MODULE / 'Operators.php')]))
        self.assertEqual(result, {kind: [False, kind in ('database', 'usermanager'), False]
                                  for kind in ('database', 'usermanager', 'none', 'webserver')})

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
        self.config.unlink()
        self.assertIn('selected=freepbx', choice('17.0.35').stdout)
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
        self.assertIn('selected=freepbx', interactive('17.0.35', '3\nwrong\n1\n').stdout)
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
