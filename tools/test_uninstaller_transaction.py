#!/usr/bin/env python3
"""Offline authenticated teardown fixtures; never uninstall the host PBX."""
import importlib.util
import fcntl
import json
import os
from pathlib import Path
import pwd
import shutil
import shlex
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from contextlib import redirect_stdout
import io

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / 'slsmassnotifyserver/bin/sls_mass_notify'


def load(name):
    spec = importlib.util.spec_from_file_location('uninstall_fixture_' + name, RUNTIME / (name + '.py'))
    value = importlib.util.module_from_spec(spec); spec.loader.exec_module(value)
    return value


TRUST, CRYPTO = load('sls_module_trust'), load('sls_config_crypto')


class OfflineUninstaller(unittest.TestCase):
    def test_workspace_creation_flushes_new_directory_and_each_parent_before_publication(self):
        source=self.script.read_text().split("<<'PYUNINSTALLSPACE'\n",1)[1].split('\nPYUNINSTALLSPACE',1)[0]
        events=[];real_sync=os.fsync
        def sync(fd):events.append(os.readlink('/proc/self/fd/'+str(fd)));return real_sync(fd)
        with patch('sys.argv',['private-inline','sls-uninstall-transaction']),patch.object(os,'fsync',sync),redirect_stdout(io.StringIO()) as output:
            exec(compile(source,'private-uninstall-workspace','exec'),{'__name__':'private_fixture'})
        workspace=Path(output.getvalue().strip())
        self.assertIn(str(workspace),events)
        self.assertLess(events.index(str(workspace)),len(events)-1)
        self.assertEqual(events[-1],str(workspace.parent))
        self.assertIn(str(workspace.parent.parent),events)

    def test_prepared_record_is_not_published_after_evidence_flush_failure(self):
        folder=self.base/'transaction';folder.mkdir(mode=0o700)
        result=self.shell('UNINSTALL_TRANSACTION_DIR='+shlex.quote(str(folder))+'''\nseal_uninstall_recovery_inputs() { return 43; }
record_uninstall_stage prepared
''')
        self.assertEqual(result.returncode,43,result.stdout+result.stderr)
        self.assertFalse((folder/'transaction.json').exists())

    def test_signer_decoder_and_transaction_entries_are_durable_before_prepared(self):
        directories=[self.base/name for name in ('transaction','signer','decoder')]
        for folder in directories:
            folder.mkdir(mode=0o700);(folder/'private-evidence').write_text('inert recovery evidence')
            (folder/'private-evidence').chmod(0o600)
        source=self.script.read_text().split("<<'PYSYNCUNINSTALL'\n",1)[1].split('\nPYSYNCUNINSTALL',1)[0]
        events=[];real_sync=os.fsync
        def sync(fd):events.append(os.readlink('/proc/self/fd/'+str(fd)));return real_sync(fd)
        with patch('sys.argv',['private-inline',*map(str,directories)]),patch.object(os,'fsync',sync):
            exec(compile(source,'private-uninstall-seal','exec'),{'__name__':'private_fixture'})
        for folder in directories:
            self.assertLess(events.index(str(folder/'private-evidence')),events.index(str(folder)))
            self.assertIn(str(folder.parent),events[events.index(str(folder))+1:])

    def setUp(self):
        self.workspace = tempfile.TemporaryDirectory(prefix='sls-uninstall-offline-', dir='/run')
        self.addCleanup(self.workspace.cleanup)
        self.base = Path(self.workspace.name); self.base.chmod(0o755)
        self.command_workspace = tempfile.TemporaryDirectory(prefix='sls-uninstall-commands-', dir='/tmp')
        self.addCleanup(self.command_workspace.cleanup)
        self.systemctl = Path(self.command_workspace.name) / 'systemctl'
        self.account = pwd.getpwnam('asterisk')
        self.store = self.base / 'trust'
        self.installed = self.base / 'runtime'; self.installed.mkdir(mode=0o700)
        self.web = self.base / 'web'
        self.data = self.base / 'data'; self.data.mkdir(mode=0o750)
        os.chown(self.data, self.account.pw_uid, self.account.pw_gid)
        self.names = {
            'bin/sls_mass_notify_uninstall.sh': ROOT / 'tools/uninstall_release.sh',
            'bin/slsconsole': ROOT / 'slsmassnotifyserver/bin/slsconsole',
            'bin/sign_sls_mass_notify_local_sig.sh': ROOT / 'slsmassnotifyserver/bin/sign_sls_mass_notify_local_sig.sh',
            'bin/sls_mass_notify/sls_module_trust.py': RUNTIME / 'sls_module_trust.py',
            'bin/sls_mass_notify/sls_config_crypto.php': RUNTIME / 'sls_config_crypto.php',
            'PhoneEventService.php': ROOT / 'slsmassnotifyserver/PhoneEventService.php',
            'AmiUserOwnership.php': ROOT / 'slsmassnotifyserver/AmiUserOwnership.php',
        }
        for name in ('sls_install_guard', 'sls_install_idle', 'sls_audio_state', 'sls_config_crypto', 'sls_legacy_permissions', 'sls_installer_recovery'):
            self.names['bin/sls_mass_notify/' + name + '.py'] = RUNTIME / (name + '.py')
        for name in ('sls_phone_admission', 'sls_nws_delivery_claims', 'sls_cluster_guard', 'sls_atomic_json'):
            self.names['bin/sls_mass_notify/' + name + '.py'] = RUNTIME / (name + '.py')
        files = {name: path.read_bytes() for name, path in self.names.items()}
        admission = 'bin/sls_mass_notify/sls_phone_admission.py'
        files[admission] = files[admission].replace(b'/var/lib/asterisk/SLS_Mass_Notifications_Plugin', os.fsencode(self.data))
        # Only private channel/spool/module locations are adapted. The actual
        # authenticated idle checker, guard and all safety branches run intact.
        self.channels = self.base / 'channels.txt'; self.channels.write_text(''); self.channels.chmod(0o644)
        self.outgoing = self.base / 'outgoing'; self.outgoing.mkdir()
        self.spool_tmp = self.base / 'spool-tmp'; self.spool_tmp.mkdir()
        self.proc = self.base / 'stopped-proc'; self.proc.mkdir()
        self.unit = self.base / 'collector.service'
        idle_name = 'bin/sls_mass_notify/sls_install_idle.py'
        idle_source = files[idle_name].decode().replace("['/usr/sbin/asterisk', '-rx', 'core show channels concise']", "['/usr/bin/cat', " + repr(str(self.channels)) + "]")
        idle_source = idle_source.replace('/var/spool/asterisk/outgoing', str(self.outgoing)).replace('/var/spool/asterisk/tmp', str(self.spool_tmp))
        idle_source = idle_source.replace('/var/www/html/admin/modules/slsmassnotifyserver/module.xml', str(self.web / 'admin/modules/slsmassnotifyserver/module.xml'))
        files[idle_name] = idle_source.encode()
        data = {'schema': 1, 'module': 'slsmassnotifyserver', 'version': '0.1.5-beta',
                'source': {'kind': 'publisher-ed25519', 'archive_sha256': 'a' * 64},
                'files': {name: {'sha256': TRUST.digest(body), 'target': 'admin/modules/slsmassnotifyserver/' + name}
                          for name, body in files.items()}}
        raw = json.dumps(data).encode()
        self.generation = self.store / TRUST.store_manifest(self.store, data, raw)
        for name, body in files.items():
            target = self.generation / 'module' / name
            target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            target.write_bytes(body); target.chmod(0o600)
            installed = self.installed / Path(name).name
            installed.write_bytes(body); installed.chmod(0o700)
        # Replace only absolute deployment locations in a private script copy.
        # Authentication, source validation and helper snapshots remain real.
        body = (ROOT / 'tools/uninstall_release.sh').read_text()
        body = body.replace('/var/lib/sls-mass-notify-trust', str(self.store))
        body = body.replace('/var/www/html', str(self.web))
        body = body.replace('/etc/systemd/system/sls-mass-notify-phone-events.service', str(self.unit))
        body = body.replace("Path('/proc')", 'Path(' + repr(str(self.proc)) + ')')
        body = body.replace("os.readlink('/proc/' + name + '/exe')", 'os.readlink(' + repr(str(self.proc) + '/') + " + name + '/exe')")
        for name, path in {
            'bin/sls_mass_notify_uninstall.sh': '/usr/local/bin/sls_mass_notify/sls_mass_notify_uninstall.sh',
            'bin/slsconsole': '/usr/local/bin/slsconsole',
            'bin/sign_sls_mass_notify_local_sig.sh': '/usr/local/sbin/sign_sls_mass_notify_local_sig.sh',
            'bin/sls_mass_notify/sls_module_trust.py': '/usr/local/bin/sls_mass_notify/sls_module_trust.py',
            'bin/sls_mass_notify/sls_config_crypto.php': '/usr/local/bin/sls_mass_notify/sls_config_crypto.php',
            **{'bin/sls_mass_notify/' + name + '.py': '/usr/local/bin/sls_mass_notify/' + name + '.py'
               for name in ('sls_install_guard', 'sls_install_idle', 'sls_audio_state', 'sls_config_crypto', 'sls_legacy_permissions', 'sls_installer_recovery')},
        }.items():
            body = body.replace(path, str(self.installed / Path(name).name))
        body = body.replace(' /usr/local/bin/sls_mass_notify \\\n', ' ' + str(self.installed) + ' \\\n')
        body=body.replace('/var/lib/sls-mass-notify-uninstaller',str(self.base/'root-recovery'))
        body=body.replace('/var/lib/asterisk/SLS_Mass_Notifications_Plugin',str(self.data))
        body=body.replace('/usr/bin/systemctl',str(self.systemctl))
        self.script = self.base / 'private-uninstall.sh'; self.script.write_text(body); self.script.chmod(0o700)

    def shell(self, body, *, env=None):
        return subprocess.run(['bash', '-c', 'source "$1"\nDATA_DIR="$2"\n' + body,
                               'fixture', str(self.script), str(self.data)],
                              capture_output=True, text=True, timeout=20,
                              env=dict(os.environ, **(env or {})))

    def test_all_supported_recovery_workspace_roles_are_accepted(self):
        for role in ('signer', 'decoder', 'transaction', 'stock-review'):
            with self.subTest(role=role):
                result = self.shell('uninstall_recovery_workspace ' + shlex.quote('sls-uninstall-' + role) + '\n')
                self.assertEqual(result.returncode, 0, result.stderr)
                folder = Path(result.stdout.strip())
                self.assertEqual(folder.parent, self.base / 'root-recovery')
                self.assertEqual((folder.stat().st_uid, stat.S_IMODE(folder.stat().st_mode)), (0, 0o700))
        for role in ('../stock-review', 'stock-review/../../escape', 'unknown', 'signer.extra'):
            with self.subTest(rejected_role=role):
                result = self.shell('uninstall_recovery_workspace ' + shlex.quote('sls-uninstall-' + role) + '\n')
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('Invalid uninstall recovery workspace', result.stderr)

    def test_changed_stock_enters_the_local_reconciliation_branch(self):
        retained = self.base / 'retained'; retained.mkdir(mode=0o700)
        (retained / 'sls_module_trust.py').write_text('raise SystemExit(1)\n')
        report = self.base / 'stock-review-invoked.json'
        (retained / 'sls_upgrade_trust.py').write_text('''import argparse,json,os,pathlib,stat
p=argparse.ArgumentParser();p.add_argument('--workspace',type=pathlib.Path);p.add_argument('--reconcile-stock',action='store_true');p.add_argument('--coordination-fd',type=int);p.add_argument('--coordination-lock',type=pathlib.Path);a=p.parse_args()
m=a.workspace.stat();held=os.fstat(a.coordination_fd);named=a.coordination_lock.lstat()
assert m.st_uid==0 and stat.S_IMODE(m.st_mode)==0o700
assert a.workspace.name.startswith('sls-uninstall-stock-review.')
assert stat.S_ISREG(held.st_mode) and (held.st_dev,held.st_ino)==(named.st_dev,named.st_ino)
pathlib.Path(os.environ['SLS_TEST_RECONCILE_REPORT']).write_text(json.dumps({'workspace':str(a.workspace),'reconcile':a.reconcile_stock,'lock':str(a.coordination_lock)}))
''')
        lock = self.base / 'maintenance.lock'
        result = self.shell(
            'RECOVERY_SIGNER_DIR=' + shlex.quote(str(retained)) + '\n'
            'SLS_MASS_NOTIFY_MAINTENANCE_LOCK=' + shlex.quote(str(lock)) + '\n'
            'exec 15>"$SLS_MASS_NOTIFY_MAINTENANCE_LOCK"\n'
            'flock -n 15\nUNINSTALL_MAINTENANCE_LOCK_FD=15\n'
            'refresh_uninstall_stock_approvals\n',
            env={'SLS_TEST_RECONCILE_REPORT': str(report)},
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        invoked = json.loads(report.read_text())
        self.assertTrue(invoked['reconcile'])
        self.assertEqual(invoked['lock'], str(lock))
        self.assertEqual(Path(invoked['workspace']).parent, self.base / 'root-recovery')
        self.assertIn('retained local signed packages', result.stdout)

    def test_approved_stock_does_not_open_a_reconciliation_workspace(self):
        retained = self.base / 'retained'; retained.mkdir(mode=0o700)
        (retained / 'sls_module_trust.py').write_text('raise SystemExit(0)\n')
        result = self.shell('RECOVERY_SIGNER_DIR=' + shlex.quote(str(retained)) + '\nrefresh_uninstall_stock_approvals\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.base / 'root-recovery').exists())

    def test_runtime_removal_rejects_replaced_web_parent(self):
        self.web.mkdir(mode=0o755)
        os.chown(self.web, self.account.pw_uid, self.account.pw_gid)
        api = self.web / 'api'; api.mkdir(mode=0o755)
        os.chown(api, self.account.pw_uid, self.account.pw_gid)
        outside = self.base / 'root-only'; outside.mkdir(mode=0o700)
        victim = outside / 'sls-mass-notify'; victim.mkdir(mode=0o700)
        sentinel = victim / 'config-keys.json'; sentinel.write_text('root-private key sentinel')
        sentinel.chmod(0o600)
        def drop_privileges():
            os.setgroups([self.account.pw_gid]); os.setgid(self.account.pw_gid); os.setuid(self.account.pw_uid)
        replaced = subprocess.run(['/usr/bin/python3', '-I', '-c',
            'import os,sys;os.rename(sys.argv[1],sys.argv[1]+".old");os.symlink(sys.argv[2],sys.argv[1]);print(os.geteuid())',
            str(api), str(outside)], preexec_fn=drop_privileges, capture_output=True, text=True, check=True)
        self.assertEqual(replaced.stdout.strip(), str(self.account.pw_uid))
        result = self.shell('''remove_piper_wrapper() { :; }
remove_managed_sound_link() { :; }
eval "$(declare -f remove_managed_path | sed '1s/remove_managed_path/remove_managed_path_real/')"
remove_managed_path() {
  if [[ "$1" = "$SLS_TEST_WEB/"* ]]; then remove_managed_path_real "$@"; fi
}
remove_runtime_files
''', env={'SLS_TEST_WEB':str(self.web)})
        print('WEB_PARENT_REMOVAL_OBSERVATION ' + json.dumps({'replacement_uid':int(replaced.stdout.strip()),
            'root_only_parent_mode':oct(stat.S_IMODE(outside.stat().st_mode)),
            'sentinel_exists_after_removal':sentinel.exists(),'shell_status':result.returncode}), flush=True)
        self.assertTrue(sentinel.exists(), 'Root teardown followed an Asterisk-replaced web parent and deleted a root-private sentinel')
        self.assertNotEqual(result.returncode, 0, 'Unsafe parent replacement must stop teardown')

    def test_signed_teardown_accepts_missing_operational_and_required_helpers(self):
        for path in self.installed.iterdir(): path.unlink()
        missing_installer = self.installed / 'sls_privileged_install.py'
        self.assertFalse(missing_installer.exists())
        result = self.shell('admit_root_runtime\nprintf "%s\\n" "$UNINSTALL_APPROVED_SOURCE"\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), str(self.generation / 'module'))
        self.assertFalse(missing_installer.exists())
        self.assertFalse((self.installed / 'sls_phone_events.py').exists())

    def test_invalid_purge_flag_is_rejected_before_host_checks(self):
        result = subprocess.run(
            ['bash', str(self.script)], capture_output=True, text=True, timeout=10,
            env=dict(os.environ, SLS_MASS_NOTIFY_PURGE_CONFIG='yes'),
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn('must be 0 or 1', result.stderr)

    def test_maintenance_lock_never_creates_an_unreviewed_parent(self):
        lock = self.base / 'absent-lock-parent' / 'maintenance.lock'
        result = self.shell(
            'SLS_MASS_NOTIFY_MAINTENANCE_LOCK="$SLS_TEST_LOCK"\n'
            'acquire_maintenance_coordination\n',
            env={'SLS_TEST_LOCK': str(lock)},
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('must already exist', result.stdout)
        self.assertFalse(lock.parent.exists())

    def test_durable_removal_stages_preserve_recovery_and_reject_linked_state(self):
        result=self.shell('admit_root_runtime\nUNINSTALL_TRANSACTION_DIR="$(uninstall_recovery_workspace sls-uninstall-transaction)"\nrecord_uninstall_stage prepared\nrecord_uninstall_stage verification\nrecord_uninstall_stage failed\nprintf "%s\\n" "$UNINSTALL_TRANSACTION_DIR"\n')
        self.assertEqual(result.returncode,0,result.stderr)
        folder=Path(result.stdout.strip());path=folder/'transaction.json'
        record=json.loads(path.read_text())
        self.assertEqual([row['phase'] for row in record['history']],['prepared','verification','failed'])
        self.assertEqual(record['approved_source'],str(self.generation/'module'))
        self.assertEqual(path.stat().st_mode&0o777,0o600)
        path.unlink();target=folder/'retained';target.write_text('preserved');path.symlink_to(target)
        result=self.shell('UNINSTALL_TRANSACTION_DIR='+shlex.quote(str(folder))+'\nrecord_uninstall_stage complete\n')
        self.assertNotEqual(result.returncode,0);self.assertEqual(target.read_text(),'preserved')

    def test_tampered_and_linked_teardown_helpers_are_rejected(self):
        path = self.installed / 'sls_config_crypto.php'
        path.write_text('<?php /* changed */')
        result = self.shell('admit_root_runtime\n')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('differs from its signed release', result.stderr)
        path.unlink(); path.symlink_to(self.generation / 'module/bin/sls_mass_notify/sls_config_crypto.php')
        self.assertNotEqual(self.shell('admit_root_runtime\n').returncode, 0)

    def test_snapshot_and_ami_capture_survive_runtime_deletion(self):
        settings = {'ami': {'username': 'fixture_sls_ami', 'password': 'not-output'}}
        config = self.data / 'mass-notifications.config'
        CRYPTO._atomic_write(config, CRYPTO.encode_config(settings), self.account.pw_uid, self.account.pw_gid)
        before = config.stat(); content = config.read_bytes()
        result = self.shell('''admit_root_runtime
trap cleanup_recovery_signer EXIT
snapshot_local_signer
rm -rf "$(dirname "$RECOVERY_CONFIG_DECODER")/nonexistent"
rm -rf "''' + str(self.installed) + '''"
capture_configured_ami_username
printf '%s\\n' "$CONFIGURED_AMI_USERNAME"
test "$(stat -c '%a %U:%G' "$RECOVERY_SIGNER")" = '700 root:root'
test "$(stat -c '%a %U:%G' "$RECOVERY_CONFIG_DECODER")" = '640 root:asterisk'
bash -n "$RECOVERY_SIGNER"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), 'fixture_sls_ami')
        self.assertEqual(config.read_bytes(), content)
        self.assertEqual((config.stat().st_ino, config.stat().st_mode), (before.st_ino, before.st_mode))
        source = self.script.read_text()
        for first, last in [('remove_freepbx_manager_users()', 'remove_bundled_system_recordings()'),
                            ('verify_freepbx_cleanup()', 'verify_stock_module()')]:
            function = source[source.index(first):source.index(last)]
            self.assertNotIn('sls_config_crypto.php', function)
            self.assertIn('SLS_CONFIGURED_AMI_USERNAME', function)

    def test_uninstall_menu_preserves_customized_or_partial_legacy_code(self):
        directory = self.base / 'menu-fixture'
        directory.mkdir(mode=0o750)
        os.chown(directory, self.account.pw_uid, self.account.pw_gid)
        target = directory / 'menu_items.php'
        marker = "\t// SLS Mass Notifications menu placement: keep Mass Notify after UCP/User Panel.\n"
        anchor = "\telse if ($a == 'other')\n\t\treturn true;\n"
        partial = "<?php\n" + marker + "\t/* a site-maintained change */\n" + anchor
        target.write_text(partial)
        os.chown(target, self.account.pw_uid, self.account.pw_gid)
        env = {'SLS_TEST_MENU': str(target)}
        refused = self.shell('rewrite_managed_text_file "$SLS_TEST_MENU" menu\n', env=env)
        self.assertNotEqual(refused.returncode, 0)
        self.assertEqual(target.read_text(), partial)

        # Isolated fragments can be unrelated administrator code.
        fragment = "<?php\n\telse if ($b == 'mass notify')\n\t\treturn -1;\n"
        target.write_text(fragment)
        before = target.stat().st_ino
        untouched = self.shell('rewrite_managed_text_file "$SLS_TEST_MENU" menu\n', env=env)
        self.assertEqual(untouched.returncode, 0, untouched.stderr)
        self.assertEqual(target.read_text(), fragment)
        self.assertEqual(target.stat().st_ino, before)

    def test_managed_text_rewrite_is_atomic_and_rejects_links_and_oversize_input(self):
        directory = self.base / 'asterisk-text'
        directory.mkdir(mode=0o750)
        os.chown(directory, self.account.pw_uid, self.account.pw_gid)
        target = directory / 'extensions_custom.conf'
        target.write_text('keep\n; BEGIN Fixture\nremove\n; END Fixture\n')
        os.chown(target, self.account.pw_uid, self.account.pw_gid)
        target.chmod(0o640)
        before = target.stat()
        result = self.shell(
            'rewrite_managed_text_file "$SLS_TEST_TEXT" managed-block Fixture check\n',
            env={'SLS_TEST_TEXT': str(target)},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(target.read_text(), 'keep\n; BEGIN Fixture\nremove\n; END Fixture\n')
        self.assertEqual(target.stat().st_ino, before.st_ino)
        result = self.shell(
            'rewrite_managed_text_file "$SLS_TEST_TEXT" managed-block Fixture\n',
            env={'SLS_TEST_TEXT': str(target)},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(target.read_text(), 'keep\n')
        after = target.stat()
        self.assertNotEqual(after.st_ino, before.st_ino)
        self.assertEqual((after.st_uid, after.st_gid, stat.S_IMODE(after.st_mode)),
                         (self.account.pw_uid, self.account.pw_gid, 0o640))

        formatting = directory / 'formatting.conf'
        original = ('\n\nkeep-before\n; BEGIN Fixture\nremove\n; END Fixture\n'
                    '\nkeep-after\n\n')
        formatting.write_text(original)
        os.chown(formatting, self.account.pw_uid, self.account.pw_gid)
        formatting.chmod(0o640)
        result = self.shell(
            'rewrite_managed_text_file "$SLS_TEST_TEXT" managed-block Fixture\n',
            env={'SLS_TEST_TEXT': str(formatting)},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(formatting.read_text(), '\n\nkeep-before\n\nkeep-after\n\n')

        crlf = directory / 'legacy-crlf.conf'
        crlf.write_bytes(b'keep\r\n;-- BEGIN Fixture --\r\nremove\r\n;-- END Fixture --\r\ntail\r\n')
        os.chown(crlf, self.account.pw_uid, self.account.pw_gid)
        crlf.chmod(0o640)
        result = self.shell(
            'rewrite_managed_text_file "$SLS_TEST_TEXT" managed-block Fixture\n',
            env={'SLS_TEST_TEXT': str(crlf)},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(crlf.read_bytes(), b'keep\r\ntail\r\n')

        protected = directory / 'protected'
        protected.write_text('; BEGIN Fixture\nkeep-target\n; END Fixture\n')
        os.chown(protected, self.account.pw_uid, self.account.pw_gid)
        linked = directory / 'linked'
        linked.symlink_to(protected.name)
        result = self.shell(
            'rewrite_managed_text_file "$SLS_TEST_TEXT" managed-block Fixture\n',
            env={'SLS_TEST_TEXT': str(linked)},
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('keep-target', protected.read_text())

        hardlink = directory / 'hardlink'
        os.link(protected, hardlink)
        result = self.shell(
            'rewrite_managed_text_file "$SLS_TEST_TEXT" managed-block Fixture\n',
            env={'SLS_TEST_TEXT': str(hardlink)},
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('keep-target', protected.read_text())

        oversized = directory / 'oversized'
        with oversized.open('wb') as handle:
            handle.truncate(8 * 1024 * 1024 + 1)
        os.chown(oversized, self.account.pw_uid, self.account.pw_gid)
        result = self.shell(
            'rewrite_managed_text_file "$SLS_TEST_TEXT" managed-block Fixture\n',
            env={'SLS_TEST_TEXT': str(oversized)},
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(oversized.stat().st_size, 8 * 1024 * 1024 + 1)

        unsafe = directory / 'world-writable'
        unsafe.write_text('; BEGIN Fixture\nkeep\n; END Fixture\n')
        os.chown(unsafe, self.account.pw_uid, self.account.pw_gid)
        unsafe.chmod(0o666)
        result = self.shell(
            'rewrite_managed_text_file "$SLS_TEST_TEXT" managed-block Fixture\n',
            env={'SLS_TEST_TEXT': str(unsafe)},
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('keep', unsafe.read_text())

    def test_apache_removal_accepts_each_signed_ui_template_and_preserves_site_edits(self):
        source = RUNTIME / 'sls_privileged_install.py'
        self.replace_signed_fixture('bin/sls_mass_notify/' + source.name, source.read_bytes())
        templates = load('sls_privileged_install')
        path = self.base / 'sls-apache.conf'
        command = 'admit_root_runtime\nremove_managed_root_file "$SLS_TEST_ROOT_FILE" apache-available\n'
        for body in (templates.APACHE.encode(), templates.DEDICATED_APACHE, templates.BOTH_APACHE):
            path.write_bytes(body)
            result = self.shell(command, env={'SLS_TEST_ROOT_FILE': str(path)})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(path.exists())
        custom = templates.BOTH_APACHE + b'# local edit\n'
        path.write_bytes(custom)
        result = self.shell(command, env={'SLS_TEST_ROOT_FILE': str(path)})
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(path.read_bytes(), custom)

    def test_uninstaller_only_removes_authenticated_optional_page(self):
        source = RUNTIME / 'sls_privileged_install.py'
        self.replace_signed_fixture('bin/sls_mass_notify/' + source.name, source.read_bytes())
        path = self.base / 'admin-ui.html'
        command = 'admit_root_runtime\nremove_managed_root_file "$SLS_TEST_ROOT_FILE" admin-ui\n'
        original = (ROOT / 'tools/sll-admin.html').read_bytes()
        for data, remove in ((original+b'site edit', False), (original, True)):
            path.write_bytes(data)
            path.chmod(0o644)
            result = self.shell(command, env={'SLS_TEST_ROOT_FILE':str(path)})
            self.assertEqual(result.returncode == 0, remove, result.stderr)
            self.assertEqual(path.exists(), not remove)
            if not remove: self.assertEqual(path.read_bytes(),data)

    def test_logrotate_removal_accepts_only_the_exact_bounded_template(self):
        path = self.base / 'sls-logrotate'
        canonical = (
            '/var/log/sls_mass_notify.log {\n'
            '    daily\n'
            '    maxsize 2M\n'
            '    rotate 90\n'
            '    maxage 90\n'
            '    missingok\n'
            '    notifempty\n'
            '    compress\n'
            '    delaycompress\n'
            '    copytruncate\n'
            '    su root asterisk\n'
            '}\n'
        )
        path.write_text(canonical)
        path.chmod(0o644)
        result = self.shell(
            'admit_root_runtime\nremove_managed_root_file "$SLS_TEST_ROOT_FILE" logrotate check\n',
            env={'SLS_TEST_ROOT_FILE': str(path)},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(path.read_text(), canonical)
        result = self.shell(
            'admit_root_runtime\nremove_managed_root_file "$SLS_TEST_ROOT_FILE" logrotate\n',
            env={'SLS_TEST_ROOT_FILE': str(path)},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(path.exists())

        path.write_text(canonical + '# local policy\n')
        path.chmod(0o644)
        result = self.shell(
            'admit_root_runtime\nremove_managed_root_file "$SLS_TEST_ROOT_FILE" logrotate\n',
            env={'SLS_TEST_ROOT_FILE': str(path)},
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(path.read_text(), canonical + '# local policy\n')

        peer = self.base / 'sls-logrotate-peer'
        path.write_text(canonical)
        os.link(path, peer)
        result = self.shell(
            'admit_root_runtime\nremove_managed_root_file "$SLS_TEST_ROOT_FILE" logrotate\n',
            env={'SLS_TEST_ROOT_FILE': str(path)},
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(path.exists())
        self.assertEqual(peer.read_text(), canonical)

    def test_default_preserves_full_history_in_place_and_purge_is_explicit(self):
        for purge in ['0', '1']:
            with self.subTest(purge=purge):
                path = self.data / 'phone-admission.json'; path.write_text('{"history":"retained"}')
                os.chown(path, self.account.pw_uid, self.account.pw_gid); path.chmod(0o644)
                before = path.stat(); content = path.read_bytes()
                # All host paths are intercepted. Only the disposable DATA
                # directory may be removed, exercising the actual purge branch.
                result = self.shell('''PURGE_CONFIG="$SLS_TEST_PURGE"
remove_piper_wrapper() { :; }
remove_managed_sound_link() { :; }
remove_managed_path() { if [ "$1" = "$DATA_DIR" ]; then /bin/rm -rf -- "$DATA_DIR"; fi; }
rm() {
  local value
  for value in "$@"; do
    if [ "$value" = "$DATA_DIR" ]; then /bin/rm -rf -- "$DATA_DIR"; fi
  done
}
remove_runtime_files
purge_uninstall_data
''', env={'SLS_TEST_PURGE': purge})
                self.assertEqual(result.returncode, 0, result.stderr)
                if purge == '1': self.assertFalse(self.data.exists())
                else:
                    self.assertEqual(path.read_bytes(), content)
                    self.assertEqual((path.stat().st_ino, path.stat().st_mode), (before.st_ino, before.st_mode))

    def cron_backend(self, tables, mode='normal'):
        """Only the crontab executable is private; native IPC locks stay real."""
        fixture=self.base/'cron-backend';fixture.mkdir(mode=0o700)
        for account,body in tables.items():(fixture/account).write_bytes(body)
        (fixture/'mode').write_text(mode)
        executable=fixture/'crontab'
        executable.write_text('''#!/usr/bin/python3
import json,sys
from pathlib import Path
folder=Path(__file__).parent
user=sys.argv[2]; operation=sys.argv[3]
assert sys.argv[1]=='-u' and user in ('root','asterisk') and operation in ('-l','-')
mode=(folder/'mode').read_text(); table=folder/user
with (folder/'calls').open('a') as stream:stream.write(json.dumps([user,operation])+'\\n')
if operation=='-l':
    if mode=='read-failure' and user=='asterisk':
        print('temporary spool failure',file=sys.stderr);sys.exit(2)
    if not table.exists():
        print('no crontab for '+user,file=sys.stderr);sys.exit(1)
    sys.stdout.buffer.write(table.read_bytes());sys.exit(0)
body=sys.stdin.buffer.read()
counter=folder/'writes';count=int(counter.read_text())+1 if counter.exists() else 1;counter.write_text(str(count))
if mode=='second-write-failure' and user=='asterisk' or mode=='rollback-failure' and count>1:
    print('fixture write failure',file=sys.stderr);sys.exit(2)
table.write_bytes(body)
''')
        executable.chmod(0o700)
        retained=self.base/'cron-helper';retained.mkdir(mode=0o700)
        helper=retained/'sls_installer_recovery.py'
        helper.write_text((RUNTIME/'sls_installer_recovery.py').read_text().replace("['/usr/bin/crontab',",'['+repr(str(executable))+','))
        helper.chmod(0o700)
        evidence=self.base/'cron-transaction';evidence.mkdir(mode=0o700)
        return fixture,retained,evidence

    def cron_shell(self,fixture,action='remove_cron'):
        state,retained,evidence=fixture
        return self.shell('RECOVERY_SIGNER_DIR='+shlex.quote(str(retained))+'\n'
                          'UNINSTALL_TRANSACTION_DIR='+shlex.quote(str(evidence))+'\n'+action+'\n')

    def test_new_and_legacy_cron_jobs_removed_without_touching_other_jobs(self):
        vectors=json.loads((ROOT/'tools/fixtures/installer_cron_ownership.json').read_text())
        tables={};expected={}
        for account in ('root','asterisk'):
            cases=[row for row in vectors if row['account']==account and row['classification']!='review']
            tables[account]=('\n'.join(row['line'] for row in cases)+'\n').encode()
            expected[account]=('\n'.join(row['line'] for row in cases if row['classification']=='unrelated')+'\n').encode()
        fixture=self.cron_backend(tables)
        result=self.cron_shell(fixture)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        for account in ('root','asterisk'):
            self.assertEqual((fixture[0]/account).read_bytes(),expected[account])
            self.assertEqual(next(fixture[2].glob('cron-removal.*')).joinpath(account+'.original').read_bytes(),tables[account])
        self.assertEqual(self.cron_shell(fixture,'verify_removed_cron').returncode,0)

    def test_database_errors_do_not_look_like_absent_module_registration(self):
        result = self.shell('''module_registry_exists() { return 2; }
rm() { printf 'UNSAFE DELETE\\n'; }
remove_module_registration
''')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('registry could not be read', result.stdout)
        self.assertNotIn('UNSAFE DELETE', result.stdout)

    def test_cron_read_failures_never_authorize_any_replacement(self):
        fixture=self.cron_backend({'root':b'* * * * * /usr/local/bin/sls_mass_notify/sls_mass_notify_maintenance.sh\n'},'read-failure')
        result=self.cron_shell(fixture)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('crontab operation failed',result.stderr)
        self.assertFalse((fixture[0]/'writes').exists())

    def test_exact_absent_crontab_does_not_need_an_empty_replacement(self):
        fixture=self.cron_backend({})
        result=self.cron_shell(fixture,'remove_cron\nverify_removed_cron')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((fixture[0]/'writes').exists())

    def test_second_cron_write_failure_rolls_back_first_replacement(self):
        tables={'root':b'* * * * * /usr/local/bin/sls_mass_notify/sls_mass_notify_maintenance.sh\n',
                'asterisk':b'* * * * * /usr/local/bin/sls_mass_notify/sls_mass_notify_nws_poll.sh\n'}
        fixture=self.cron_backend(tables,'second-write-failure')
        result=self.cron_shell(fixture)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Earlier replacements were rolled back',result.stderr)
        for user,body in tables.items():self.assertEqual((fixture[0]/user).read_bytes(),body)

    def test_cron_rollback_failure_preserves_recovery_workspace(self):
        tables={'root':b'* * * * * /usr/local/bin/sls_mass_notify/sls_mass_notify_maintenance.sh\n',
                'asterisk':b'* * * * * /usr/local/bin/sls_mass_notify/sls_mass_notify_nws_poll.sh\n'}
        fixture=self.cron_backend(tables,'rollback-failure')
        result=self.cron_shell(fixture)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Cron rollback was incomplete',result.stderr)
        archive=next(fixture[2].glob('cron-removal.*'))
        self.assertIn(str(archive),result.stderr)
        for account,body in tables.items():self.assertEqual((archive/(account+'.original')).read_bytes(),body)

    def test_cron_verification_reads_long_output_without_sigpipe_false_negative(self):
        body=b'* * * * * /usr/local/bin/sls_mass_notify/sls_mass_notify_maintenance.sh\n'+b''.join(('0 4 * * * /usr/local/bin/unrelated-job-'+str(i)+'\n').encode() for i in range(10000))
        fixture=self.cron_backend({'root':body})
        result=self.cron_shell(fixture,'verify_removed_cron')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('scheduled job remains',result.stderr)

    def prepare_web_inventories(self):
        module = self.web / 'admin/modules/slsmassnotifyserver'
        shutil.copytree(self.generation / 'module', module)
        for name in ['dashboard', 'framework']:
            directory = self.web / 'admin/modules' / name; directory.mkdir()
            files = {'safe.php': b'<?php /* independently reviewed stock file */'}
            uninstall = {'remove': [], 'replace': {}}
            if name == 'dashboard':
                files['sections/SlsMassNotifyAnnouncement.class.php'] = b'<?php /* approved SLS widget */'
                uninstall['remove'] = ['sections/SlsMassNotifyAnnouncement.class.php']
            else:
                files['amp_conf/htdocs/admin/views/menu_items.php'] = b'<?php /* reviewed menu with SLS entry */'
                uninstall['replace'] = {'amp_conf/htdocs/admin/views/menu_items.php': TRUST.digest(b'<?php /* reviewed menu after SLS removal */')}
            data = {'schema': 1, 'module': name, 'version': '17.0',
                    'source': {'kind': 'reviewed-upstream-and-overlays', 'archive_sha256': 'b' * 64},
                    'files': {}, 'uninstall': uninstall}
            for filename, body in files.items():
                target = filename[16:] if filename.startswith('amp_conf/htdocs/') else 'admin/modules/' + name + '/' + filename
                path = self.web / target; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(body)
                data['files'][filename] = {'sha256': TRUST.digest(body), 'target': target}
            TRUST.store_manifest(self.store, data, json.dumps(data).encode())

    def inventory_shell(self, body):
        return self.shell('''admit_root_runtime
trap cleanup_recovery_signer EXIT
snapshot_local_signer
module_registry_exists() { test ! -e "$DATA_DIR/registry-absent"; }
''' + body)

    def test_interrupted_teardown_can_resume_only_exact_approved_uninstall_variants(self):
        self.prepare_web_inventories()
        result = self.inventory_shell('''verify_uninstall_inventories
rm -rf "''' + str(self.web / 'admin/modules/slsmassnotifyserver') + '''"
touch "$DATA_DIR/registry-absent"
rm "''' + str(self.web / 'admin/modules/dashboard/sections/SlsMassNotifyAnnouncement.class.php') + '''"
printf '<?php /* reviewed menu after SLS removal */' >"''' + str(self.web / 'admin/views/menu_items.php') + '''"
false
''')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.inventory_shell('verify_uninstall_inventories\n').returncode, 0)
        (self.web / 'admin/modules/dashboard/safe.php').write_bytes(b'<?php /* unknown local change */')
        result = self.inventory_shell('verify_uninstall_inventories\n')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('approved installed nor approved uninstall', result.stdout)

    def test_absent_module_with_present_registry_still_refuses_teardown(self):
        self.prepare_web_inventories()
        shutil.rmtree(self.web / 'admin/modules/slsmassnotifyserver')
        result = self.inventory_shell('verify_uninstall_inventories\n')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('registry row remains', result.stdout)

    def test_stopped_pbx_does_not_start_or_require_reload_after_removal(self):
        result = self.shell('''PBX_RUNNING=0
run_fwconsole() { printf 'UNEXPECTED PBX COMMAND\\n'; return 9; }
reload_removed_pbx_integration
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('software removal checks passed', result.stdout)
        self.assertIn('run fwconsole reload', result.stdout)
        self.assertNotIn('UNEXPECTED PBX COMMAND', result.stdout)

    def test_running_pbx_reload_failure_reports_removal_and_retains_log(self):
        log = self.base / 'reload.log'
        result = self.shell('''PBX_RUNNING=1
MODULE_UNINSTALL_LOG="$SLS_TEST_LOG"
MODULE_UNINSTALL_LOG_PATH="$SLS_TEST_LOG"
run_fwconsole() { test "$1" = reload; printf 'unrelated PBX reload failure\\n'; return 9; }
reload_removed_pbx_integration
''', env={'SLS_TEST_LOG': str(log)})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('software removal checks passed', result.stdout)
        self.assertIn('PBX integration reload failed', result.stdout)
        self.assertEqual(log.read_text(), 'unrelated PBX reload failure\n')

    def test_read_only_pbx_precheck_and_verification_precede_reload(self):
        source = self.script.read_text(); main = source[source.index('main() {'):]
        self.assertLess(main.index('preflight_uninstall_integrations'), main.index('remove_phone_collector_service'))
        self.assertLess(main.index('preflight_uninstall_integrations'), main.index('remove_module_registration'))
        self.assertLess(main.index('capture_pbx_running_state'), main.index('remove_phone_collector_service'))
        self.assertLess(main.index('verify_freepbx_cleanup'), main.index('reload_removed_pbx_integration'))
        self.assertNotIn('systemctl start', source[source.index('capture_pbx_running_state()'):source.index('capture_configured_ami_username()')])

    def test_preflight_authentication_and_capture_precede_destructive_steps(self):
        source = self.script.read_text(); main = source[source.index('main() {'):]
        self.assertLess(main.index('admit_root_runtime'), main.index('acquire_maintenance_coordination'))
        self.assertLess(main.index('capture_configured_ami_username'), main.index('remove_module_registration'))
        self.assertNotIn('preserve_user_data\n', main)
        self.assertNotIn('curl ', main); self.assertNotIn('apt-get ', main)
        self.assertLess(main.index('verify_uninstall_inventories'), main.index('remove_phone_collector_service'))
        self.assertLess(main.index('verify_uninstall_cron_access'), main.index('remove_module_registration'))
        self.assertLess(main.index('acquire_uninstall_workers'), main.index('inspect_uninstall_idle'))
        self.assertLess(main.index('inspect_uninstall_idle'), main.index('remove_phone_collector_service'))
        self.assertLess(main.index('assert_uninstall_workers'), main.index('remove_phone_collector_service'))
        self.assertEqual((ROOT / 'tools/uninstall_release.sh').read_bytes(),
                         (ROOT / 'slsmassnotifyserver/bin/sls_mass_notify_uninstall.sh').read_bytes())

    def guarded_shell(self, body, *, running='1'):
        return self.shell('''admit_root_runtime
trap cleanup_recovery_signer EXIT
snapshot_local_signer
PBX_RUNNING=''' + running + '''
acquire_uninstall_workers
inspect_uninstall_idle
''' + body)

    def state(self, name, value, mode=0o640):
        path = self.data / name; path.write_text(json.dumps(value))
        os.chown(path, self.account.pw_uid, self.account.pw_gid); path.chmod(mode)
        return path

    def collector_unit_body(self):
        import re
        service = (ROOT / 'slsmassnotifyserver/PhoneEventService.php').read_bytes()
        statement = re.search(rb"return <<<'UNIT'\n.*?\nUNIT;", service, re.S)[0]
        # Interpret the actual fixed heredoc with PHP so this fixture does not
        # repeat the snapshot parser's assumptions about trailing newlines.
        return subprocess.run(['/usr/bin/php', '-r', statement.replace(b'return', b'echo', 1).decode()],
                              check=True, capture_output=True, timeout=3).stdout

    def test_signed_unit_snapshot_matches_actual_php_template_bytes(self):
        result = self.shell('''admit_root_runtime
trap cleanup_recovery_signer EXIT
snapshot_local_signer
cat "$RECOVERY_SIGNER_DIR/collector-unit.txt"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.encode(), self.collector_unit_body())

    def test_offline_guards_preserve_state_without_privileged_installer_or_collector(self):
        for path in self.installed.iterdir(): path.unlink()
        config = self.data / 'mass-notifications.config'
        CRYPTO._atomic_write(config, CRYPTO.encode_config({'enterprise_cluster': {'enabled': False}}), self.account.pw_uid, self.account.pw_gid)
        lock = self.data / 'mass-notifications.config.lock'; lock.touch(); os.chown(lock, self.account.pw_uid, self.account.pw_gid); lock.chmod(0o640)
        batch = {'status': 'closed', 'service': 'announcement', 'generation': 'b' * 32, 'boot_id': 'fixture-boot',
                 'targets': {'1000': {'dials': ['PJSIP/fixture']}}, 'channels': {},
                 **{key: 1 for key in ('created_at', 'updated_at', 'start_deadline', 'created_tick', 'updated_tick', 'start_deadline_tick')}}
        history = self.state('phone-admission.json', {'schema': 1, 'collector': None, 'batches': {'a' * 32: batch}})
        phone_lock = self.data / 'phone-admission.lock'; phone_lock.touch(); os.chown(phone_lock, self.account.pw_uid, self.account.pw_gid); phone_lock.chmod(0o640)
        originals = [(path, path.read_bytes(), path.stat().st_ino) for path in (config, lock, history, phone_lock)]
        result = self.guarded_shell('''assert_uninstall_workers
test ! -e "''' + str(self.installed / 'sls_privileged_install.py') + '''"
/usr/bin/python3 -I - "$DATA_DIR" <<'PY'
import fcntl, os, sys
from pathlib import Path
for name in ('enterprise-worker.lock', 'announcement-activity.lock', 'schedule-runner.lock', 'live-paging-slots/global-15.lock'):
    with (Path(sys.argv[1]) / name).open('r+b') as fd:
        try: fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError: continue
        raise SystemExit('A delivery lease was not held: ' + name)
# FreePBX bootstrap may still read/take its independent configuration mutex;
# the outer activity lease fences writes without nested bootstrap deadlock.
with (Path(sys.argv[1]) / 'mass-notifications.config.lock').open('r+b') as fd:
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
PY
release_uninstall_workers
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        for path, content, inode in originals:
            self.assertEqual(path.read_bytes(), content); self.assertEqual(path.stat().st_ino, inode)
        with (self.data / 'announcement-activity.lock').open('r+b') as fd:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_known_legacy_worker_mode_is_tightened_without_inode_replacement(self):
        lock = self.data / 'enterprise-worker.lock'; lock.touch(); lock.chmod(0o644)
        os.chown(lock, self.account.pw_uid, self.account.pw_gid); inode = lock.stat().st_ino
        result = self.guarded_shell('assert_uninstall_workers\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(lock.stat().st_mode & 0o777, 0o640); self.assertEqual(lock.stat().st_ino, inode)

    def replace_signed_fixture(self, name, source):
        previous = self.generation
        bodies = {key: (previous / 'module' / key).read_bytes() for key in self.names}
        bodies[name] = source
        inventory = json.loads((previous / 'inventory.json').read_bytes())
        inventory['files'][name] = {'sha256': TRUST.digest(source), 'target': 'admin/modules/slsmassnotifyserver/' + name}
        self.generation = self.store / TRUST.store_manifest(self.store, inventory, json.dumps(inventory).encode())
        for key, body in bodies.items():
            target = self.generation / 'module' / key
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            target.write_bytes(body); target.chmod(0o600)
        (self.installed / Path(name).name).write_bytes(source)

    def test_prior_signed_idle_helper_without_new_keyword_remains_usable(self):
        name = 'bin/sls_mass_notify/sls_install_idle.py'
        source = (self.generation / 'module' / name).read_text().replace(', *, allow_pending_voicemail=False', '')
        source = source.replace('if not allow_pending_voicemail and self.pending_voicemail(batch):', 'if False and self.pending_voicemail(batch):')
        self.assertNotIn('allow_pending_voicemail', source)
        self.replace_signed_fixture(name, source.encode())
        result = self.guarded_shell('assert_uninstall_workers\n')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_guard_drains_existing_worker_before_allowing_teardown(self):
        lock = self.data / 'enterprise-worker.lock'; lock.touch(); lock.chmod(0o640)
        os.chown(lock, self.account.pw_uid, self.account.pw_gid)
        fd = lock.open('r+b'); fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        process = subprocess.Popen(['bash', '-c', 'source "$1"\nDATA_DIR="$2"\nadmit_root_runtime\ntrap cleanup_recovery_signer EXIT\nsnapshot_local_signer\nacquire_uninstall_workers\nprintf "GUARD READY\\n"\n', 'fixture', str(self.script), str(self.data)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            time.sleep(.25); self.assertIsNone(process.poll())
            fd.close(); out, err = process.communicate(timeout=10)
            self.assertEqual(process.returncode, 0, err); self.assertIn('GUARD READY', out)
        finally:
            fd.close()
            if process.poll() is None: process.kill(); process.communicate()

    def test_live_unknown_and_pending_delivery_state_blocks_without_mutation(self):
        cases = [
            ('channel', 'Local/1000@sls-phone-origin!' + '!'.join(['active'] * 12)),
            ('phone-admission.json', {'schema': 1, 'batches': {'b' * 32: {'status': 'active'}}}),
            ('phone-admission.json', {'schema': 1, 'batches': {'b' * 32: {'status': 'reserved'}}}),
            ('phone-admission.json', {'schema': 1, 'batches': []}),
            ('audio-reservations.json', {'recipients': {'1000': time.time() + 600}, 'media': {}}),
        ]
        for name, value in cases:
            with self.subTest(name=name, value=value):
                if name == 'channel': self.channels.write_text(value); path = self.channels
                else: path = self.state(name, value)
                before = path.read_bytes(); inode = path.stat().st_ino
                result = self.guarded_shell('printf "UNSAFE TEARDOWN\\n"\n')
                self.assertNotEqual(result.returncode, 0); self.assertNotIn('UNSAFE TEARDOWN', result.stdout)
                self.assertEqual(path.read_bytes(), before); self.assertEqual(path.stat().st_ino, inode)
                if name == 'channel': self.channels.write_text('')
                else: path.unlink()
        jobs = self.data / 'announcement-jobs'; jobs.mkdir()
        pending = jobs / ('pending_job_' + 'c' * 32 + '.mark'); pending.touch()
        self.assertNotEqual(self.guarded_shell('printf "UNSAFE TEARDOWN\\n"\n').returncode, 0)
        self.assertTrue(pending.exists()); pending.unlink()
        call = self.outgoing / 'sls_fixture.call'; call.write_text('Retain this queued call')
        self.assertNotEqual(self.guarded_shell('printf "UNSAFE TEARDOWN\\n"\n').returncode, 0)
        self.assertEqual(call.read_text(), 'Retain this queued call')

    def test_unsafe_worker_links_and_changed_retained_guard_are_rejected(self):
        victim = self.base / 'victim'; victim.touch(); victim.chmod(0o640)
        os.chown(victim, self.account.pw_uid, self.account.pw_gid)
        lock = self.data / 'enterprise-worker.lock'
        for kind in ('symlink', 'hardlink', 'oversized', 'wrong-owner'):
            with self.subTest(kind=kind):
                if kind == 'symlink': lock.symlink_to(victim)
                elif kind == 'hardlink': os.link(victim, lock)
                else:
                    lock.write_bytes(b'x' * 5000 if kind == 'oversized' else b'')
                    lock.chmod(0o640)
                    os.chown(lock, self.account.pw_uid if kind == 'oversized' else 12345, self.account.pw_gid)
                self.assertNotEqual(self.guarded_shell('printf "UNSAFE TEARDOWN\\n"\n').returncode, 0)
                lock.unlink()
        signed = self.generation / 'module/bin/sls_mass_notify/sls_install_guard.py'; signed.write_text('raise SystemExit(0)')
        self.assertNotEqual(self.guarded_shell('printf "UNSAFE TEARDOWN\\n"\n').returncode, 0)

    def test_guard_death_is_reported_and_retry_reacquires_same_lock_inode(self):
        result = self.guarded_shell('''kill "$UNINSTALL_WORKER_PID"
wait "$UNINSTALL_WORKER_PID" || true
assert_uninstall_workers
printf 'UNSAFE TEARDOWN\\n'
''')
        self.assertNotEqual(result.returncode, 0); self.assertIn('worker lease could not be confirmed', result.stdout)
        self.assertNotIn('UNSAFE TEARDOWN', result.stdout)
        inode = (self.data / 'announcement-activity.lock').stat().st_ino
        result = self.guarded_shell('assert_uninstall_workers\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.data / 'announcement-activity.lock').stat().st_ino, inode)

    def test_stopped_pbx_is_inspected_without_channel_command(self):
        self.channels.write_text('This must not be read for a genuinely stopped PBX')
        result = self.guarded_shell('assert_uninstall_workers\n', running='0')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_running_pbx_with_unavailable_control_socket_never_bypasses_calls(self):
        process = self.proc / '123'; process.mkdir(); (process / 'exe').symlink_to('/usr/sbin/asterisk')
        result = self.guarded_shell('printf "UNSAFE TEARDOWN\\n"\n', running='0')
        self.assertNotEqual(result.returncode, 0); self.assertIn('channel inventory is unavailable', result.stderr)
        self.assertNotIn('UNSAFE TEARDOWN', result.stdout)

    def test_parent_death_releases_worker_leases_without_deleting_inodes(self):
        process = subprocess.Popen(['bash', '-c', 'source "$1"\nDATA_DIR="$2"\nadmit_root_runtime\ntrap cleanup_recovery_signer EXIT\nsnapshot_local_signer\nacquire_uninstall_workers\nprintf "GUARD READY\\n"\nread -r ignored\n',
                                    'fixture', str(self.script), str(self.data)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
        try:
            while True:
                line = process.stdout.readline()
                self.assertTrue(line, 'Guard exited before readiness')
                if line == 'GUARD READY\n': break
            lock = self.data / 'announcement-activity.lock'; inode = lock.stat().st_ino
            process.kill(); process.wait(timeout=5)
            deadline = time.monotonic() + 5
            with lock.open('r+b') as fd:
                while True:
                    try: fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB); break
                    except BlockingIOError:
                        self.assertLess(time.monotonic(), deadline, 'Guard lease survived parent death')
                        time.sleep(.02)
            self.assertEqual(lock.stat().st_ino, inode)
        finally:
            try: os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError: pass
            process.wait(timeout=5)
            for pipe in (process.stdin, process.stdout, process.stderr): pipe.close()

    def test_partial_uninstall_retires_only_stopped_collector_through_signed_account_helper(self):
        self.systemctl.write_text('#!/bin/bash\ncase "$2" in --property=ActiveState) echo inactive;; --property=LoadState) echo not-found;; --property=FragmentPath|--property=DropInPaths) echo;; *) exit 1;; esac\n')
        self.systemctl.chmod(0o755)
        anchor = {'generation': 'a' * 32, 'boot_id': 'old-boot', 'heartbeat_tick': 10}
        history = self.state('phone-admission.json', {'schema': 1, 'collector': anchor, 'batches': {}, 'retained_field': 'keep'})
        for name in ('phone-events.lock', 'phone-admission.lock'):
            lock = self.data / name
            lock.touch(mode=0o640)
            os.chown(lock, self.account.pw_uid, self.account.pw_gid)
        body = """admit_root_runtime
trap cleanup_recovery_signer EXIT
snapshot_local_signer
PBX_RUNNING=0
acquire_uninstall_workers
remove_phone_collector_service
"""
        with (self.data / 'phone-events.lock').open('rb') as handle:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            refused = self.shell(body)
        self.assertNotEqual(refused.returncode, 0, 'A live collector survived a missing unit')
        self.assertEqual(json.loads(history.read_bytes())['collector'], anchor)
        result = self.shell(body)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(history.read_bytes()), {'schema': 1, 'collector': None, 'batches': {}, 'retained_field': 'keep'})
        self.assertFalse((self.data / '.phone-admission-required').exists())
        self.assertFalse((self.data / 'phone-collector-display.json').exists())

    def test_prior_signed_collector_with_no_retirement_cli_preserves_pre_stop_evidence(self):
        name = 'bin/sls_mass_notify/sls_phone_admission.py'
        # Use a publisher-enrolled admission module with the prior CLI contract.
        self.replace_signed_fixture(name, b"import argparse\nargparse.ArgumentParser().parse_args()\n")
        self.unit.write_bytes(self.collector_unit_body()); self.unit.chmod(0o644)
        calls = self.base / 'collector-systemctl-calls'
        self.systemctl.write_text('#!/bin/bash\necho invoked >> ' + shlex.quote(str(calls)) + '\nexit 1\n')
        self.systemctl.chmod(0o755)
        anchor = {'generation': 'b' * 32, 'boot_id': 'previous-boot', 'heartbeat_tick': 11}
        history = self.state('phone-admission.json', {'schema': 1, 'collector': anchor, 'batches': {}})
        begin = 'admit_root_runtime\ntrap cleanup_recovery_signer EXIT\nsnapshot_local_signer\ntest -z "$RECOVERY_COLLECTOR_HELPER"\n'
        refused = self.shell(begin + 'remove_phone_collector_service\n')
        self.assertNotEqual(refused.returncode, 0)
        self.assertFalse(calls.exists(), 'Legacy source with stale evidence reached systemd stop')
        self.assertEqual(json.loads(history.read_bytes())['collector'], anchor)
        self.state('phone-admission.json', {'schema': 1, 'collector': None, 'batches': {}})
        result = self.shell(begin + 'verify_legacy_collector_offline stopped\n')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse((self.data / 'phone-events.lock').exists())
        history.unlink()
        result = self.shell(begin + 'verify_legacy_collector_offline stopped\n')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(history.exists())

    def test_post_stop_retirement_failure_restores_active_service_before_disable(self):
        self.unit.write_bytes(self.collector_unit_body()); self.unit.chmod(0o644)
        row = self.base / 'collector-state'; row.write_text('active')
        calls = self.base / 'collector-calls'
        self.systemctl.write_text("""#!/bin/bash
printf '%s\\n' "$*" >> "$SLS_TEST_CALLS"
case "$1:$2" in
  show:--property=ActiveState) cat "$SLS_TEST_STATE" ;;
  show:--property=FragmentPath) echo "$SLS_TEST_UNIT" ;;
  show:--property=DropInPaths) echo ;;
  show:--property=UnitFileState) echo enabled ;;
  stop:*) echo inactive > "$SLS_TEST_STATE" ;;
  start:*) echo active > "$SLS_TEST_STATE" ;;
  *) exit 1 ;;
esac
"""); self.systemctl.chmod(0o755)
        anchor = {'generation': 'e' * 32, 'boot_id': 'before-stop', 'heartbeat_tick': 12}
        history = self.state('phone-admission.json', {'schema': 1, 'collector': anchor, 'batches': {}})
        for name in ('phone-admission.lock', 'phone-events.lock'):
            path = self.data / name; path.touch(mode=0o640)
            os.chown(path, self.account.pw_uid, self.account.pw_gid)
        with (self.data / 'phone-events.lock').open('rb') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = self.shell("admit_root_runtime\ntrap cleanup_recovery_signer EXIT\nsnapshot_local_signer\nPBX_RUNNING=0\nacquire_uninstall_workers\nremove_phone_collector_service\n",
                                env={'SLS_TEST_CALLS': str(calls), 'SLS_TEST_STATE': str(row), 'SLS_TEST_UNIT': str(self.unit)})
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(self.unit.is_file())
        self.assertEqual(row.read_text().strip(), 'active')
        self.assertIn('stop ', calls.read_text()); self.assertIn('start ', calls.read_text())
        self.assertNotIn('disable ', calls.read_text())
        self.assertEqual(json.loads(history.read_bytes())['collector'], anchor)

    def test_missing_unit_after_failed_daemon_reload_retries_only_inactive_canonical_fragment(self):
        calls = self.base / 'collector-calls'
        load_state = self.base / 'cached-fragment-state'; load_state.write_text('loaded')
        self.systemctl.write_text("""#!/bin/bash
printf '%s\\n' "$*" >> "$SLS_TEST_CALLS"
case "$1:$2" in
  show:--property=LoadState) cat "$SLS_TEST_STATE" ;;
  show:--property=ActiveState) echo inactive ;;
  show:--property=FragmentPath) echo "$SLS_TEST_UNIT" ;;
  show:--property=DropInPaths) echo ;;
  daemon-reload:) echo not-found > "$SLS_TEST_STATE" ;;
  *) exit 1 ;;
esac
"""); self.systemctl.chmod(0o755)
        result = self.shell("admit_root_runtime\ntrap cleanup_recovery_signer EXIT\nsnapshot_local_signer\nPBX_RUNNING=0\nacquire_uninstall_workers\nremove_phone_collector_service\n",
                            env={'SLS_TEST_CALLS': str(calls), 'SLS_TEST_STATE': str(load_state), 'SLS_TEST_UNIT': str(self.unit)})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(calls.read_text().splitlines().count('daemon-reload'), 1)
        self.assertFalse((self.data / 'phone-admission.json').exists())

    def test_missing_unit_with_foreign_loaded_service_is_preserved(self):
        self.systemctl.write_text('#!/bin/bash\ncase "$1:$2" in show:--property=ActiveState) echo active;; show:--property=LoadState) echo loaded;; show:--property=FragmentPath) echo /etc/systemd/system/foreign.service;; show:--property=DropInPaths) echo;; *) exit 1;; esac\n')
        self.systemctl.chmod(0o755)
        result = self.shell("admit_root_runtime\ntrap cleanup_recovery_signer EXIT\nsnapshot_local_signer\nPBX_RUNNING=0\nacquire_uninstall_workers\nremove_phone_collector_service\n")
        self.assertNotEqual(result.returncode, 0, 'A loaded collector was accepted with its managed unit absent')
        self.assertFalse((self.data / 'phone-admission.json').exists())

    def test_collector_stop_rechecks_final_calls_before_deleting_service(self):
        self.unit.write_bytes(self.collector_unit_body()); self.unit.chmod(0o644)
        commands = self.base / 'commands'; commands.mkdir()
        systemctl = self.systemctl
        state = self.base / 'collector-state'; state.write_text('active')
        calls = self.base / 'systemctl-calls'
        systemctl.write_text('''#!/bin/bash
printf '%s\\n' "$*" >>"$SLS_TEST_CALLS"
case "$1:$2" in
  stop:*) printf 'inactive' >"$SLS_TEST_STATE"; printf '%s\\n' 'Local/1000@sls-phone-origin!a!b!c!d!e!f!g!h!i!j!k' >"$SLS_TEST_CHANNELS" ;;
  start:*) printf 'active' >"$SLS_TEST_STATE" ;;
  show:--property=ActiveState) cat "$SLS_TEST_STATE" ;;
  show:--property=FragmentPath) printf '%s\\n' "$SLS_TEST_UNIT" ;;
  show:--property=DropInPaths) : ;;
  show:--property=UnitFileState) printf 'enabled\\n' ;;
  *) exit 9 ;;
esac
''')
        systemctl.chmod(0o700)
        result = self.shell('''admit_root_runtime
trap cleanup_recovery_signer EXIT
snapshot_local_signer
PBX_RUNNING=1
acquire_uninstall_workers
inspect_uninstall_idle
remove_phone_collector_service
printf 'UNSAFE MODULE REMOVAL\\n'
''', env={'PATH': str(commands) + ':/usr/sbin:/usr/bin:/bin', 'SLS_TEST_CHANNELS': str(self.channels),
         'SLS_TEST_STATE': str(state), 'SLS_TEST_UNIT': str(self.unit), 'SLS_TEST_CALLS': str(calls)})
        self.assertNotEqual(result.returncode, 0); self.assertNotIn('UNSAFE MODULE REMOVAL', result.stdout)
        self.assertTrue(self.unit.exists()); self.assertIn('notification channel is active', result.stderr)
        self.assertEqual(state.read_text(), 'active'); self.assertIn('start ', calls.read_text())
        self.assertNotIn('disable ', calls.read_text()); self.assertNotIn('enable ', calls.read_text())

    def test_data_absent_purge_retry_requires_removed_entry_points(self):
        shutil.rmtree(self.data); shutil.rmtree(self.installed)
        result = self.shell('''admit_root_runtime
trap cleanup_recovery_signer EXIT
snapshot_local_signer
module_registry_exists() { return 1; }
PBX_RUNNING=0
acquire_uninstall_workers
inspect_uninstall_idle
assert_uninstall_workers
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.data.exists())
        self.installed.symlink_to(self.base / 'absent-runtime')
        result = self.shell('''admit_root_runtime
trap cleanup_recovery_signer EXIT
snapshot_local_signer
module_registry_exists() { return 1; }
acquire_uninstall_workers
''')
        self.assertNotEqual(result.returncode, 0)
        self.installed.unlink(); self.installed.mkdir()
        result = self.shell('''admit_root_runtime
trap cleanup_recovery_signer EXIT
snapshot_local_signer
module_registry_exists() { return 1; }
acquire_uninstall_workers
''')
        self.assertNotEqual(result.returncode, 0); self.assertIn('entry points remain', result.stdout)

    def test_collector_recovery_preserves_disabled_and_inactive_state(self):
        original = self.collector_unit_body()
        commands = self.base / 'commands'; commands.mkdir()
        systemctl = self.systemctl; calls = self.base / 'systemctl-calls'; state = self.base / 'collector-state'
        systemctl.write_text('''#!/bin/bash
printf '%s\\n' "$*" >>"$SLS_TEST_CALLS"
case "$1:$2" in
  stop:*) printf 'inactive' >"$SLS_TEST_STATE"; printf '%s\\n' 'Local/1000@sls-phone-origin!a!b!c!d!e!f!g!h!i!j!k' >"$SLS_TEST_CHANNELS" ;;
  start:*) printf 'active' >"$SLS_TEST_STATE" ;;
  show:--property=ActiveState) cat "$SLS_TEST_STATE" ;;
  show:--property=FragmentPath) printf '%s\\n' "$SLS_TEST_UNIT" ;;
  show:--property=DropInPaths) printf '%s' "$SLS_TEST_DROPINS" ;;
  show:--property=UnitFileState) printf '%s\\n' "$SLS_TEST_ENABLED" ;;
  *) exit 9 ;;
esac
'''); systemctl.chmod(0o700)
        for active, enabled, dropins, change in [('active', 'disabled', '', False), ('inactive', 'disabled', '', False),
                                                 ('failed', 'enabled', '', False), ('active', 'masked', '', False),
                                                 ('active', 'enabled', '/etc/systemd/system/local.conf', False),
                                                 ('active', 'enabled', '', True)]:
            with self.subTest(active=active, enabled=enabled, dropins=dropins, changed=change):
                self.unit.write_bytes(original + (b'# local override\n' if change else b'')); self.unit.chmod(0o644)
                state.write_text(active); calls.write_text(''); self.channels.write_text('')
                result = self.shell('''admit_root_runtime
trap cleanup_recovery_signer EXIT
snapshot_local_signer
PBX_RUNNING=1
acquire_uninstall_workers
inspect_uninstall_idle
remove_phone_collector_service
printf 'UNSAFE REMOVAL\\n'
''', env={'PATH': str(commands) + ':/usr/sbin:/usr/bin:/bin', 'SLS_TEST_CHANNELS': str(self.channels),
         'SLS_TEST_STATE': str(state), 'SLS_TEST_UNIT': str(self.unit), 'SLS_TEST_CALLS': str(calls),
         'SLS_TEST_ENABLED': enabled, 'SLS_TEST_DROPINS': dropins})
                self.assertNotEqual(result.returncode, 0); self.assertNotIn('UNSAFE REMOVAL', result.stdout)
                self.assertTrue(self.unit.exists()); commands_run = calls.read_text()
                self.assertNotIn('enable ', commands_run); self.assertNotIn('disable ', commands_run)
                unsupported = enabled == 'masked' or dropins or change
                if unsupported:
                    self.assertNotIn('stop ', commands_run); self.assertEqual(state.read_text(), active)
                elif active == 'active':
                    self.assertIn('start ', commands_run); self.assertEqual(state.read_text(), 'active')
                else:
                    self.assertNotIn('start ', commands_run); self.assertEqual(state.read_text(), 'inactive')


if __name__ == '__main__': unittest.main()
