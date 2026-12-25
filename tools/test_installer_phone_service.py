#!/usr/bin/env python3
"""Mock all service commands while checking cleanup and health validation."""
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'tools/install_release.sh').read_text()


class PhoneServiceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='sls-installer-phone-service-')
        self.root = Path(self.temporary.name)
        self.unit = self.root / 'collector.service'
        self.source = self.root / 'installer.sh'
        fixture_source = SOURCE.replace(
            '/etc/systemd/system/sls-mass-notify-phone-events.service', str(self.unit))
        # Production deliberately replaces a caller-controlled PATH before it
        # resolves utilities. Give this isolated fixture an equally explicit
        # PATH whose first entry contains the mock systemctl implementation.
        fixture_source = fixture_source.replace(
            'PATH=/usr/sbin:/usr/bin:/sbin:/bin',
            f'PATH={self.root}:/usr/sbin:/usr/bin:/sbin:/bin',
            1,
        )
        self.source.write_text(fixture_source)
        self.mock = self.root / 'systemctl'
        self.mock.write_text('''#!/bin/sh
printf '%s\\n' "$*" >> "$SLS_PHONE_TEST_ROOT/calls"
case "$1" in
  disable) [ ! -e "$SLS_PHONE_TEST_ROOT/fail-stop" ] ;;
  show) if [ -e "$SLS_PHONE_TEST_ROOT/still-active" ]; then printf 'active\\n'; else printf 'inactive\\n'; fi ;;
  daemon-reload) exit 0 ;;
  *) exit 99 ;;
esac
''')
        self.mock.chmod(0o755)
        self.env = {**os.environ, 'PATH': str(self.root) + ':' + os.environ['PATH'], 'SLS_PHONE_TEST_ROOT': str(self.root)}

    def tearDown(self):
        self.temporary.cleanup()

    def cleanup(self):
        return subprocess.run(['bash', '-c', 'source "$1"; log() { :; }; remove_phone_collector_service', '_', str(self.source)], env=self.env, capture_output=True, text=True, timeout=10)

    def managed(self):
        self.unit.write_text('# Managed by SLS Mass Notify Server\n[Unit]\nDescription=Fixture\n')
        self.unit.chmod(0o644)

    def test_managed_unit_stops_before_removal(self):
        self.managed()
        self.assertEqual(self.cleanup().returncode, 0)
        self.assertFalse(self.unit.exists())
        self.assertEqual((self.root / 'calls').read_text().splitlines(), [
            'disable --now sls-mass-notify-phone-events.service',
            'show --property=ActiveState --value sls-mass-notify-phone-events.service', 'daemon-reload'])

    def test_failed_stop_preserves_recovery_unit(self):
        self.managed()
        (self.root / 'fail-stop').touch()
        self.assertNotEqual(self.cleanup().returncode, 0)
        self.assertTrue(self.unit.exists())

    def test_still_active_unit_is_not_deleted(self):
        self.managed()
        (self.root / 'still-active').touch()
        self.assertNotEqual(self.cleanup().returncode, 0)
        self.assertTrue(self.unit.exists())

    def test_unrelated_or_linked_unit_never_calls_systemd(self):
        self.unit.write_text('[Unit]\nDescription=Other\n')
        self.assertNotEqual(self.cleanup().returncode, 0)
        self.unit.unlink()
        target = self.root / 'unrelated'
        target.write_text('preserve')
        self.unit.symlink_to(target)
        self.assertNotEqual(self.cleanup().returncode, 0)
        self.unit.unlink()
        self.unit.hardlink_to(target)
        self.assertNotEqual(self.cleanup().returncode, 0)
        self.assertEqual(target.read_text(), 'preserve')
        self.assertFalse((self.root / 'calls').exists())

    def test_absent_unit_needs_no_systemd(self):
        self.assertEqual(self.cleanup().returncode, 0)
        self.assertFalse((self.root / 'calls').exists())

    def test_installer_health_schema_rejects_stale_or_missing_evidence(self):
        path = self.root / 'health.json'
        healthy = {'ok': True, 'connected': True, 'heartbeat_age_seconds': 2, 'active_batches': 1, 'reserved_contacts': 25}
        cases = [('health', healthy, True), ('ami', {'ok': True, 'ping': True, 'show_dialplan': True}, True),
                 ('ami', {'ok': True, 'ping': True}, False), ('health', {**healthy, 'heartbeat_age_seconds': 16}, False),
                 ('health', {**healthy, 'heartbeat_age_seconds': True}, False), ('health', {**healthy, 'heartbeat_age_seconds': float('nan')}, False),
                 ('health', {**healthy, 'reserved_contacts': '25'}, False), ('health', {**healthy, 'connected': False}, False)]
        for kind, result, expected in cases:
            with self.subTest(kind=kind, result=result):
                path.write_text(json.dumps(result))
                completed = subprocess.run(['bash', '-c', 'source "$1"; validate_phone_collector_probe_file "$2" "$3"', '_', str(self.source), kind, str(path)], env=self.env, capture_output=True, text=True, timeout=10)
                self.assertEqual(completed.returncode == 0, expected, completed.stderr)

    def startup_probe(self, active_after=1, disabled=False, healthy=True, ami_report=None, ami_status=0):
        health={'ok':healthy,'connected':healthy,'heartbeat_age_seconds':1,'active_batches':0,'reserved_contacts':0}
        if ami_report is None:
            ami_report = json.dumps({'ok': True, 'ping': True, 'show_dialplan': True})
        probe=self.root/'startup-probe'
        # The actual privilege boundary deliberately clears caller variables.
        # Keep the inert child's private inputs in its protected fixture source.
        probe.write_text('#!/bin/bash\nfixture_root='+shlex.quote(str(self.root))+
            '\nfixture_ami='+shlex.quote(ami_report)+'\nfixture_status='+str(ami_status)+
            '\nfixture_health='+shlex.quote(json.dumps(health))+r'''
[[ -z "${SLS_PHONE_TEST_ROOT+x}" && -z "${FIXTURE_HEALTH+x}" ]] || exit 95
printf '%s\n' "${@: -1}" >>"$fixture_root/probe-calls"
if [ "${@: -1}" = --probe-ami ]; then
 printf '%s\n' "$fixture_ami"
 exit "$fixture_status"
else
 printf '%s\n' "$fixture_health"
fi
''');probe.chmod(0o755)
        source=self.root/'startup-installer.sh'
        source.write_text(self.source.read_text().replace('/usr/sbin/runuser',str(probe)))
        harness=r'''
source "$1"
INSTALL_TEMP_ROOT="$SLS_PHONE_TEST_ROOT";LOG_FILE="$SLS_PHONE_TEST_ROOT/log"
log(){ printf '%s\n' "$*"; }
sleep(){ :; }
systemctl(){
 printf '%s\n' "$*" >>"$SLS_PHONE_TEST_ROOT/startup-calls"
 if [ "$1" = is-enabled ]; then [ "$FIXTURE_DISABLED" != 1 ]; return; fi
 if [ "$1" = is-active ]; then
  local count=0
  [ ! -e "$SLS_PHONE_TEST_ROOT/active-count" ] || read -r count <"$SLS_PHONE_TEST_ROOT/active-count"
  count=$((count+1));printf '%s\n' "$count" >"$SLS_PHONE_TEST_ROOT/active-count"
  [ "$count" -ge "$FIXTURE_ACTIVE_AFTER" ];return
 fi
 return 99
}
verify_phone_collector
'''
        return subprocess.run(['bash','-c',harness,'_',str(source)],env={**self.env,
            'FIXTURE_DISABLED':'1' if disabled else '0','FIXTURE_ACTIVE_AFTER':str(active_after),
            'FIXTURE_HEALTH':'caller-value-must-be-cleared'},capture_output=True,text=True,timeout=10)

    def test_ami_failures_are_distinct_bounded_and_never_echo_probe_details(self):
        success = '{"ok":true,"ping":true,"show_dialplan":true}'
        secret = 'private-fixture-do-not-log'
        denied = json.dumps({'ok': False, 'failure_code': 'phone_ami_action_rejected', 'detail': secret})
        for code, body, reason in (
            (124, success, 'phone_probe_timeout'),
            (137, '', 'phone_probe_interrupted'),
            (1, denied, 'phone_ami_action_rejected'),
            (1, success, 'phone_probe_failed'),
            (1, denied.replace('phone_ami_action_rejected', secret), 'phone_probe_failed'),
            (0, success.replace('"ok":true', '"ok":false,"ok":true'), 'phone_probe_invalid'),
            (0, success + ' ' * 8192, 'phone_probe_invalid'),
            (0, secret, 'phone_probe_invalid'),
        ):
            with self.subTest(code=code, reason=reason):
                for name in ('log', 'probe-calls'):
                    (self.root / name).unlink(missing_ok=True)
                result = self.startup_probe(ami_report=body, ami_status=code)
                self.assertNotEqual(result.returncode, 0)
                messages = result.stdout + result.stderr + (self.root / 'log').read_text()
                self.assertIn(reason, messages)
                self.assertNotIn(secret, messages)
                self.assertLess(len(messages), 2048)
                self.assertEqual((self.root / 'probe-calls').read_text().splitlines(), ['--probe-ami'])

    def test_collector_startup_waits_through_systemd_restart_before_authentication(self):
        result=self.startup_probe(active_after=3)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        self.assertEqual((self.root/'active-count').read_text().strip(),'3')
        self.assertEqual((self.root/'probe-calls').read_text().splitlines(),['--probe-ami','--health'])
        self.assertTrue(all(row.startswith(('is-enabled ','is-active '))
            for row in (self.root/'startup-calls').read_text().splitlines()))

    def test_collector_startup_remains_bounded_and_rejects_disabled_services(self):
        result=self.startup_probe(active_after=50)
        self.assertNotEqual(result.returncode,0)
        self.assertLessEqual(int((self.root/'active-count').read_text()),10)
        self.assertFalse((self.root/'probe-calls').exists())
        (self.root/'active-count').unlink()
        result=self.startup_probe(disabled=True)
        self.assertNotEqual(result.returncode,0)
        self.assertFalse((self.root/'active-count').exists())
        self.assertFalse((self.root/'probe-calls').exists())

    def test_active_collector_without_authenticated_heartbeat_is_rejected(self):
        result=self.startup_probe(healthy=False)
        self.assertNotEqual(result.returncode,0)
        self.assertIn('fresh authenticated heartbeat',result.stdout)
        self.assertEqual((self.root/'probe-calls').read_text().splitlines(),
                         ['--probe-ami','--health','--health','--health'])

    def test_main_checks_collector_readiness_after_freepbx_reload_before_static_verification(self):
        main=SOURCE.split('main() {',1)[1]
        # fwconsole now supervises its native child while root holders retain
        # the leases. Collector admission must still follow that full boundary.
        reload=main.index('SLS_MASS_NOTIFY_PRESERVE_PENDING=1 fwconsole reload')
        verify=main.index('protected_install_phase verify',reload)
        self.assertIn('verify_phone_collector',main[reload:verify])

    def test_uninstaller_twins_preserve_authenticated_worker_and_service_ordering(self):
        # Offline teardown has stronger lifecycle requirements than installer
        # rollback. Its actual guard, failure recovery and idle behavior are
        # exercised by test_uninstaller_transaction.py.
        source = (ROOT / 'tools/uninstall_release.sh').read_text()
        self.assertEqual(source, (ROOT / 'slsmassnotifyserver/bin/sls_mass_notify_uninstall.sh').read_text())
        main = source.split('main() {', 1)[1]
        ordered = ['admit_root_runtime', 'snapshot_local_signer', 'verify_uninstall_inventories',
                   'acquire_uninstall_workers', 'inspect_uninstall_idle', 'assert_uninstall_workers',
                   'remove_phone_collector_service', 'remove_freepbx_manager_users',
                   'remove_sls_chown_exclusion', 'remove_runtime_files', 'cleanup_recovery_signer']
        positions = [main.index(step) for step in ordered]
        self.assertEqual(positions, sorted(positions))
        service = source.split('remove_phone_collector_service() {', 1)[1].split('\n}\n', 1)[0]
        absent, managed = service.split('verify_uninstall_collector_unit "$unit" || return 1', 1)
        self.assertLess(absent.index('absent_uninstall_collector_is_stopped'), absent.index('inspect_uninstall_idle'))
        self.assertLess(absent.index('inspect_uninstall_idle'), absent.index('retire_stopped_uninstall_collector'))
        stop = managed.index('systemctl stop')
        final_idle = managed.index('inspect_uninstall_idle', stop)
        retirement = managed.index('retire_stopped_uninstall_collector', final_idle)
        self.assertLess(retirement, managed.index('systemctl disable'))
        self.assertLess(service.index('systemctl disable'), service.index('rm -- "$unit"'))
        self.assertIn('/usr/bin/timeout --kill-after=2 20 /usr/bin/systemctl stop', service)
        self.assertIn('/usr/bin/timeout --kill-after=2 20 /usr/bin/systemctl disable', service)

    def previous_collector(self, mode='modern', enabled='enabled', active='active', overrides=False, healthy=True):
        approval={'source':'fresh-install','files':{}} if mode=='fresh' else {
            'source':'publisher-verified-previous-release','files':{
                '/usr/local/bin/sls_mass_notify/sls_phone_events.py':'a'*64,
                '/usr/local/bin/sls_mass_notify/sls_phone_admission.py':'b'*64} if mode=='modern' else {'/usr/local/bin/sls_mass_notify/old.py':'c'*64}}
        (self.root/'previous-root-approval.json').write_text(json.dumps(approval))
        recovery=self.root/'recovery.py'
        recovery.write_text('import json\nprint('+repr(json.dumps({'ok':True,'service_state':{'enabled':enabled,'active':active}}))+')\n')
        harness=r'''
source "$1"
UPGRADE_TRUST_DIR="$SLS_PHONE_TEST_ROOT"; RECOVERY_TOOL="$SLS_PHONE_TEST_ROOT/recovery.py"
AUTHENTICATED_INSTALLER_APPROVED=1
systemctl() {
 printf '%s\n' "$*" >>"$SLS_PHONE_TEST_ROOT/previous-calls"
 if [ "$1" = show ]; then
  printf 'User=asterisk\nGroup=asterisk\nFragmentPath=%s/collector.service\nDropInPaths=%s\n' "$SLS_PHONE_TEST_ROOT" "$FIXTURE_OVERRIDES"
 fi
}
verify_phone_collector() { printf 'probe\n' >>"$SLS_PHONE_TEST_ROOT/previous-calls"; [ "$FIXTURE_HEALTHY" = 1 ]; }
restore_previous_phone_collector
'''
        result=subprocess.run(['bash','-c',harness,'_',str(self.source)],env={**self.env,
            'FIXTURE_OVERRIDES':'/custom/override.conf' if overrides else '',
            'FIXTURE_HEALTHY':'1' if healthy else '0'},capture_output=True,text=True,timeout=10)
        calls=self.root/'previous-calls'
        output=calls.read_text().splitlines() if calls.exists() else []
        calls.unlink(missing_ok=True)
        return result, output

    def test_previous_collector_is_required_only_for_approved_collector_releases(self):
        for mode in ('fresh','old'):
            result,calls=self.previous_collector(mode)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(calls,[])

    def test_healthy_previous_collector_is_verified_without_restart(self):
        result,calls=self.previous_collector()
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(calls,['show sls-mass-notify-phone-events.service --property=User,Group,FragmentPath,DropInPaths','probe'])

    def test_only_enabled_inactive_approved_collector_is_started(self):
        for active in ('inactive','failed'):
            result,calls=self.previous_collector(active=active)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(calls[-2:],['start sls-mass-notify-phone-events.service','probe'])
        for enabled in ('disabled','not-found','masked'):
            result,calls=self.previous_collector(enabled=enabled,active='inactive')
            self.assertEqual(result.returncode,1,result.stderr)
            self.assertEqual(calls,[])

    def test_overridden_or_unhealthy_previous_collector_blocks_upgrade(self):
        result,calls=self.previous_collector(active='failed',overrides=True)
        self.assertEqual(result.returncode,1,result.stderr)
        self.assertFalse(any(line.startswith('start ') for line in calls))
        result,calls=self.previous_collector(healthy=False)
        self.assertEqual(result.returncode,1,result.stderr)
        self.assertEqual(calls[-1],'probe')
        self.assertIn('No candidate runtime or maintenance schedule was activated',result.stdout)

    @unittest.skipUnless(os.geteuid()==0,'requires root for protected chown snapshot fixtures')
    def test_failed_pretransaction_restores_runtime_exclusion_and_keeps_private_backup_protection(self):
        helper=ROOT/'slsmassnotifyserver/bin/sls_mass_notify/sls_legacy_permissions.py'
        approval=self.root/'previous-root-approval.json'
        approval.write_text(json.dumps({'schema':1,'source':'fresh-install','files':{},'root_jobs':[]}));approval.chmod(0o600)
        for existed in (False,True):
            with self.subTest(existed=existed):
                config=self.root/'freepbx_chown.conf'
                original=b'; preserved local comment\n[blacklist]\ndirectory = /other/private\n'
                if existed: config.write_bytes(original); config.chmod(0o640)
                snapshot=self.root/'freepbx-chown.snapshot';snapshot.unlink(missing_ok=True)
                recovery_snapshot=self.root/'freepbx-module-recovery-chown.snapshot';recovery_snapshot.unlink(missing_ok=True)
                harness=r'''
source "$1"
UPGRADE_TRUST_DIR="$SLS_PHONE_TEST_ROOT"; LEGACY_PERMISSION_TOOL="$HELPER"
FREEPBX_CHOWN_CONFIG="$SLS_PHONE_TEST_ROOT/freepbx_chown.conf"
AUTHENTICATED_INSTALLER_APPROVED=1; INSTALL_NOTIFICATION_SIDE_EFFECTS=0
record_install_failure() { :; }
protect_freepbx_chown_permissions
trap guard_config_on_exit EXIT
exit 37
'''
                result=subprocess.run(['bash','-c',harness,'_',str(self.source)],env={**self.env,'HELPER':str(helper)},capture_output=True,text=True,timeout=10)
                self.assertEqual(result.returncode,37,result.stdout+result.stderr)
                permanent=(b'\n; BEGIN SLS MASS NOTIFY MODULE RECOVERY PERMISSIONS\n[blacklist]\n'
                    b'directory = /var/www/html/admin/modules/.sls-mass-notify-recovery\n'
                    b'; END SLS MASS NOTIFY MODULE RECOVERY PERMISSIONS\n')
                expected=(original if existed else b'')+permanent
                self.assertEqual(config.read_bytes(),expected)
                self.assertEqual(config.stat().st_mode & 0o777,0o640 if existed else 0o644)
                import base64
                infrastructure=json.loads(recovery_snapshot.read_bytes())
                self.assertEqual(infrastructure['scope'],'recovery')
                self.assertEqual(infrastructure['existed'],existed)
                self.assertEqual(base64.b64decode(infrastructure['original_base64']),original if existed else b'')
                self.assertEqual(base64.b64decode(json.loads(snapshot.read_bytes())['original_base64']),expected)
                self.assertEqual(json.loads(snapshot.read_bytes())['scope'],'runtime')
                self.assertNotIn(b'BEGIN SLS MASS NOTIFY DATA PERMISSIONS',config.read_bytes())
                self.assertNotIn(b'BEGIN SLS MASS NOTIFY GENERATED MEDIA PERMISSIONS',config.read_bytes())
                config.unlink()

    @unittest.skipUnless(os.geteuid()==0,'requires root for protected chown snapshot fixtures')
    def test_failed_install_preserves_snapshot_when_admin_changes_chown_file(self):
        helper=ROOT/'slsmassnotifyserver/bin/sls_mass_notify/sls_legacy_permissions.py'
        approval=self.root/'previous-root-approval.json'
        approval.write_text(json.dumps({'schema':1,'source':'fresh-install','files':{},'root_jobs':[]}));approval.chmod(0o600)
        config=self.root/'freepbx_chown.conf';config.write_bytes(b'; original\n')
        harness=r'''
source "$1"
UPGRADE_TRUST_DIR="$SLS_PHONE_TEST_ROOT"; LEGACY_PERMISSION_TOOL="$HELPER"
FREEPBX_CHOWN_CONFIG="$SLS_PHONE_TEST_ROOT/freepbx_chown.conf"
AUTHENTICATED_INSTALLER_APPROVED=1; INSTALL_NOTIFICATION_SIDE_EFFECTS=0
record_install_failure() { :; }
protect_freepbx_chown_permissions
printf '; administrator edit\n' >>"$FREEPBX_CHOWN_CONFIG"
trap guard_config_on_exit EXIT
exit 38
'''
        result=subprocess.run(['bash','-c',harness,'_',str(self.source)],env={**self.env,'HELPER':str(helper)},capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,38,result.stdout+result.stderr)
        self.assertTrue(config.read_bytes().endswith(b'; administrator edit\n'))
        self.assertTrue((self.root/'freepbx-chown.snapshot').exists())
        self.assertIn('original FreePBX chown configuration could not be restored',result.stdout)


if __name__ == '__main__':
    unittest.main()
