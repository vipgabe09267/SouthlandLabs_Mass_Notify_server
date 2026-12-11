#!/usr/bin/python3
"""Actual shell signals and durable evidence in private installer fixtures."""
import importlib.util
import fcntl
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import stat
import subprocess
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET
import tarfile
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
BIN=ROOT/'slsmassnotifyserver/bin/sls_mass_notify'
SOURCE=ROOT/'tools/install_release.sh'
CURRENT_VERSION=ET.parse(ROOT/'slsmassnotifyserver/module.xml').findtext('version').strip()
HARNESS=r'''
source "$1"
fixture="$2"; scenario="$3"
LOG_FILE="$fixture/log"; INSTALL_NOTIFICATION_SIDE_EFFECTS=0
INSTALL_TRANSACTION_ROOT="$fixture/journal"
RECOVERY_DIR="$fixture/recovery"; MODULE_BACKUP_DIR="$fixture/old-module"; STAGING_DIR="$fixture/stage"
mkdir -m700 "$RECOVERY_DIR" "$MODULE_BACKUP_DIR" "$STAGING_DIR"
STATIC_MUTATION_STARTED=1
log() { printf '%s\n' "$*" >>"$fixture/log"; }
rollback_module_install() {
 ROLLBACK_ATTEMPTED=1
 printf 'rollback\n' >>"$fixture/trace"
 if [ "$scenario" = rollback-failed ]; then ROLLBACK_FAILED=1; else ROLLBACK_VERIFIED=1; fi
}
record_install_failure() { printf 'failure:%s\n' "$INSTALL_EXIT_CODE" >>"$fixture/trace"; }
trap guard_config_on_exit EXIT
trap 'handle_install_signal TERM 143' TERM
trap 'handle_install_signal INT 130' INT
trap 'handle_install_signal HUP 129' HUP
printf 'ready\n'
if [ "$scenario" = premature-zero ]; then exit 0; fi
if [ "$scenario" = committed ]; then INSTALL_COMMITTED=1; exit 0; fi
sleep .35
printf 'child-finished\n' >>"$fixture/trace"
exit 0
'''


class Interruptions(unittest.TestCase):
    def run_signal(self,received,expected,failed=False):
        with tempfile.TemporaryDirectory() as name:
            fixture=Path(name)
            process=subprocess.Popen(['bash','-c',HARNESS,'fixture',str(SOURCE),str(fixture),'rollback-failed' if failed else 'signal'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            self.assertEqual(process.stdout.readline(),'ready\n')
            os.kill(process.pid,received)
            output,error=process.communicate(timeout=8)
            self.assertEqual(process.returncode,expected,error+output)
            trace=(fixture/'trace').read_text()
            self.assertIn('rollback',trace)
            self.assertIn('failure:'+str(expected),trace)
            for item in ('recovery','old-module','stage'):
                self.assertEqual((fixture/item).exists(),failed)
    def test_term_after_successful_child_never_skips_rollback(self): self.run_signal(signal.SIGTERM,143)
    def test_int_after_successful_child_never_skips_rollback(self): self.run_signal(signal.SIGINT,130)
    def test_hup_after_successful_child_never_skips_rollback(self): self.run_signal(signal.SIGHUP,129)
    def test_failed_recovery_preserves_all_evidence(self): self.run_signal(signal.SIGTERM,143,True)
    def test_successful_exit_without_commit_is_an_abort(self):
        with tempfile.TemporaryDirectory() as name:
            result=subprocess.run(['bash','-c',HARNESS,'fixture',str(SOURCE),name,'premature-zero'],capture_output=True,text=True,timeout=8)
            self.assertEqual(result.returncode,1,result.stderr)
            self.assertIn('rollback',(Path(name)/'trace').read_text())
    def test_explicit_commit_allows_cleanup(self):
        with tempfile.TemporaryDirectory() as name:
            result=subprocess.run(['bash','-c',HARNESS,'fixture',str(SOURCE),name,'committed'],capture_output=True,text=True,timeout=8)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertFalse((Path(name)/'trace').exists())
            self.assertFalse((Path(name)/'recovery').exists())


class DebianPackageLocks(unittest.TestCase):
    """Exercise the native apt binary against separate metadata, archives and status."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix='sls-native-apt-')
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        for name in ('etc/parts','etc/sources','lists/partial','cache/archives/partial','state/updates','log'):
            (self.root/name).mkdir(parents=True)
        (self.root/'etc/sources.list').touch()
        (self.root/'state/status').write_text(
            'Package: sll-qa-installed\nStatus: install ok installed\nArchitecture: all\n'
            'Version: 1\nDescription: isolated no-action package\n\n')
        self.config = self.root/'apt.conf'
        paths = {'Dir::Etc::Parts':'etc/parts','Dir::Etc::main':'etc/absent',
            'Dir::Etc::sourcelist':'etc/sources.list','Dir::Etc::sourceparts':'etc/sources',
            'Dir::State':'state','Dir::State::status':'state/status','Dir::State::Lists':'lists',
            'Dir::Cache':'cache','Dir::Cache::archives':'cache/archives','Dir::Log':'log'}
        self.config.write_text(''.join(f'{key} "{self.root / name}";\n' for key,name in paths.items())
            + 'Dir::Bin::dpkg "/bin/false";\nAPT::Architecture "amd64";\nAPT::Get::Assume-No "true";\n')

    def locked_command(self, resource, action, release, package='sll-qa-installed'):
        command = '''source "$1"
if [ "$2" = installer ]; then
    if apt-get "${@:3}"; then exit 0; else code=$?; fi
else
    if sls_installer_apt "$2" 2 "${@:3}"; then exit 0; else code=$?; fi
fi
printf 'category=%s\nsolution=%s\n' "$INSTALL_ERROR_CATEGORY" "$INSTALL_SOLUTION"
exit "$code"
'''
        mode='bootstrap' if action=='update' else 'installer' if release else 'supervised'
        args=['bash','-c',command,'fixture',str(SOURCE),mode,action]
        if action=='install':
            args.append(package)
        with (self.root/resource).open('a+b') as lock:
            fcntl.lockf(lock,fcntl.LOCK_EX)
            with subprocess.Popen(args,env={**os.environ,'APT_CONFIG':str(self.config)},
                    stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True) as child:
                if release:
                    time.sleep(.55)
                    self.assertIsNone(child.poll(),'A short-lived native lock ended the attempt')
                    fcntl.lockf(lock,fcntl.LOCK_UN)
                stdout=child.communicate(timeout=12)[0]
        return child.returncode,stdout

    def test_short_frontend_lock_releases_into_the_same_install(self):
        code,output=self.locked_command('state/lock-frontend','install',True)
        self.assertEqual(code,0,output)
        self.assertIn('sll-qa-installed is already the newest version',output)

    def test_short_lists_lock_releases_into_the_same_refresh(self):
        code,output=self.locked_command('lists/lock','update',True)
        self.assertEqual(code,0,output)

    def test_persistent_dpkg_and_lists_locks_have_a_specific_remediation(self):
        for path,action in [('state/lock-frontend','install'),('state/lock','install'),('lists/lock','update')]:
            with self.subTest(resource=path):
                code,output=self.locked_command(path,action,False)
                self.assertEqual(code,100,output)
                self.assertIn('category=debian_package_manager_busy',output)
                self.assertIn('package operation to finish',output)

    def test_unavailable_package_preserves_native_error_and_does_not_report_lock(self):
        result=subprocess.run(['bash','-c','source "$1"; sls_installer_apt bootstrap 2 install sll-qa-absent',
            'fixture',str(SOURCE)],env={**os.environ,'APT_CONFIG':str(self.config)},capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,100,result.stdout+result.stderr)
        self.assertIn('Unable to locate package',result.stdout+result.stderr)
        self.assertNotIn('package operation to finish',result.stdout+result.stderr)

    def test_native_dpkg_timeout_without_holder_keeps_other_errors_distinct(self):
        refusal = 'E: Unable to lock the administration directory (/var/lib/dpkg/), is another process using it?\n'
        for action, text, expected in [
            ('install', refusal, 75),
            ('update', refusal, 0),
            ('install', 'E: Could not open lock file /var/lib/dpkg/lock - open (13: Permission denied)\n' + refusal, 0),
            ('install', refusal + 'E: Unable to locate package missing\n', 0),
        ]:
            with self.subTest(action=action, text=text):
                r = subprocess.run(['bash', '-c', 'source "$1"; sls_forward_apt_output "$2"',
                    'fixture', str(SOURCE), action], text=True, input=text, capture_output=True, timeout=5)
                self.assertEqual(r.returncode, expected)
                self.assertEqual(r.stdout, text)

    def test_lock_released_before_unrelated_package_failure(self):
        code,output=self.locked_command('state/lock-frontend','install',True,'sll-qa-absent')
        self.assertEqual(code,100,output)
        self.assertIn('Unable to locate package',output)
        self.assertNotIn('category=debian_package_manager_busy',output)


class Journal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec=importlib.util.spec_from_file_location('transaction_fixture',BIN/'sls_install_transaction.py')
        cls.module=importlib.util.module_from_spec(spec);spec.loader.exec_module(cls.module)

    def test_first_record_remains_recoverable_during_a_backward_clock_step(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name) / 'journal'
            with patch.object(self.module.time, 'time', side_effect=[1700000010, 1700000000, 1699999990]):
                transaction = self.module.begin(root)
                self.assertEqual(self.module.pending(root)[0]['directory'], str(transaction))
                self.module.update(transaction, 'abandoned', {})
            state = self.module.state(transaction)
            self.assertEqual(state['phase'], 'abandoned')
            self.assertGreaterEqual(state['updated_at'], state['created_at'])
            self.assertEqual(self.module.pending(root), [])

    def test_failed_operation_is_bounded_and_survives_completion(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name)/'journal'
            transaction=self.module.begin(root)
            self.module.record_incident(transaction,'served_php_verification_failed',17)
            self.module.record_incident(transaction,'install_command_failed',1)
            self.module.update(transaction,'abandoned',{})
            self.module.clean_completed_evidence(self.module.state(transaction))
            incident=self.module.state(transaction)['incident']
            self.assertEqual(incident['category'],'served_php_verification_failed')
            self.assertEqual(incident['exit_code'],17)
            self.assertEqual(incident['stage'],'initialization')
            self.assertEqual(set(incident),{'category','exit_code','stage'})
            for category in ('Sensitive response body', 'token_'+('a'*20)):
                with self.assertRaises(self.module.TransactionError):
                    self.module.record_incident(transaction,category,1)

    def test_interrupted_incident_rename_leaves_recognized_unpromoted_evidence(self):
        with tempfile.TemporaryDirectory() as name:
            transaction=self.module.begin(Path(name)/'journal')
            child=os.fork()
            if child==0:
                with patch.object(self.module.os,'replace',side_effect=lambda *args,**kwargs:os._exit(37)):
                    self.module.record_incident(transaction,'module_registry_failed',7)
                os._exit(99)
            self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(child,0)[1]),37)
            afterimages=self.module.journal_temporaries(transaction)
            self.assertEqual(len(afterimages),1)
            self.assertEqual(next(iter(afterimages.values()))['incident']['category'],'module_registry_failed')
            self.assertNotIn('incident',self.module.state(transaction))

    def test_incident_reader_requires_the_complete_bounded_record(self):
        with tempfile.TemporaryDirectory() as name:
            transaction=self.module.begin(Path(name)/'journal')
            clean=self.module.state(transaction)
            good={'category':'install_command_failed','exit_code':8,'stage':'initialization'}
            for invalid in (dict(good,detail='private'),dict(good,category='unexpected'),
                            dict(good,stage='raw output'),dict(good,exit_code=True),
                            dict(good,category=[]),dict(good,stage={}),None):
                with self.subTest(invalid=invalid):
                    with self.assertRaises(self.module.TransactionError):
                        self.module.validate_state(dict(clean,incident=invalid),transaction)

    def test_process_loss_at_commit_publication_boundaries(self):
        # These are process exits around real filesystem calls. The kernel and
        # filesystem stay up, so this cannot establish persistence after power loss.
        for boundary,committed in (('before_file_sync',False),('before_rename',False),
                                   ('before_directory_sync',True),('after_directory_sync',True)):
            with self.subTest(boundary=boundary),tempfile.TemporaryDirectory() as name:
                tx=self.module.begin(Path(name)/'journal')
                prior=self.module.state(tx)
                child=os.fork()
                if child==0:
                    sync=os.fsync
                    replace=os.replace
                    def interrupted_sync(fd):
                        directory=stat.S_ISDIR(os.fstat(fd).st_mode)
                        if (boundary=='before_file_sync' and not directory
                                or boundary=='before_directory_sync' and directory):
                            os.kill(os.getpid(),signal.SIGKILL)
                        sync(fd)
                        if boundary=='after_directory_sync' and directory:
                            os.kill(os.getpid(),signal.SIGKILL)
                    def interrupted_replace(*args,**kwargs):
                        if boundary=='before_rename':
                            os.kill(os.getpid(),signal.SIGKILL)
                        return replace(*args,**kwargs)
                    try:
                        with patch.object(os,'fsync',side_effect=interrupted_sync),patch.object(os,'replace',side_effect=interrupted_replace):
                            self.module.update(tx,'committed',{})
                    finally:
                        os._exit(99)
                self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(child,0)[1]),-signal.SIGKILL)
                if committed:
                    self.assertEqual(self.module.state(tx)['phase'],'committed')
                    self.module.acknowledge_commit(tx)
                    with self.assertRaises(self.module.TransactionError):
                        self.module.update(tx,'recovering',{})
                else:
                    self.assertEqual(self.module.state(tx),prior)
                    with self.assertRaises(self.module.TransactionError):
                        self.module.acknowledge_commit(tx)

    def test_durable_commit_is_terminal_even_when_evidence_cleanup_fails(self):
        with tempfile.TemporaryDirectory() as name:
            transaction=self.module.begin(Path(name)/'journal')
            with self.assertRaises(self.module.TransactionError):
                self.module.acknowledge_commit(transaction)
            self.module.update(transaction,'committed',{})
            with patch.object(self.module.os,'fsync',side_effect=OSError('disk unavailable')):
                with self.assertRaises(OSError):
                    self.module.acknowledge_commit(transaction)
            self.module.acknowledge_commit(transaction)
            with self.assertRaises(self.module.TransactionError):
                self.module.update(transaction,'recovery_failed',{})
            harness=r'''source "$1"
INSTALL_COMMITTED=1; INSTALL_TRANSACTION_DIR="$2"; TRANSACTION_TOOL="$2/unavailable-helper"
INSTALL_NOTIFICATION_SIDE_EFFECTS=0; RECOVERY_DIR="$2/evidence"
mkdir "$RECOVERY_DIR"
persist_install_transaction(){ printf 'journal %s\n' "$1"; }
record_install_failure(){ printf 'reported-failure\n'; }
clear_install_failure(){ :; }
trap guard_config_on_exit EXIT
exit 0
'''
            result=subprocess.run(['bash','-c',harness,'fixture',str(SOURCE),name],capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr+result.stdout)
            self.assertIn('journal committed',result.stdout)
            self.assertNotIn('journal recovery_failed',result.stdout)
            self.assertTrue((Path(name)/'evidence').is_dir())

    def test_package_failure_survives_bash_conditional_invocation(self):
        for function in ('install_bootstrap_dependencies','install_dependencies'):
            with self.subTest(function=function), tempfile.TemporaryDirectory() as name:
                source=SOURCE.read_text()
                start=source.index('\n'+function+'() {')
                end=re.search(r'\n\w+\(\) \{',source[start+1:]).start()+start+1
                body=source[start:end].replace('[ -x /usr/bin/php ]','[ -x /not-a-fixture-binary ]')
                script=body+r'''
log(){ :; }
refresh_apt_metadata(){ return 0; }
apt-get(){ echo intercepted; return 42; }
if "$1"; then echo false-success; exit 0; else exit "$?"; fi
'''
                result=subprocess.run(['bash','-c',script,'fixture',function],cwd=name,capture_output=True,text=True,timeout=10)
                self.assertEqual(result.returncode,42,result.stdout+result.stderr)
                self.assertIn('intercepted',result.stdout)
                self.assertNotIn('false-success',result.stdout)

    def test_long_native_package_and_service_calls_have_explicit_deadlines(self):
        source=SOURCE.read_text()
        helper=re.search(r'^sls_installer_apt\(\) \{.*?^\}',source,re.M|re.S).group()
        self.assertIn('operation_end=$((SECONDS + 1200))',helper)
        self.assertIn('/usr/bin/timeout --signal=TERM --kill-after=5 "$limit"',helper)
        self.assertIn('sls_bounded_native_command "$limit" 5',helper)
        self.assertIn('apt-get() { sls_installer_apt supervised 90 "$@"; }',source)
        for action in ('update','install'):
            self.assertIn('sls_installer_apt bootstrap 90 '+action,source)
        for call in ('/usr/bin/timedatectl set-timezone', '/usr/sbin/apache2ctl configtest'):
            line=next(line for line in source.splitlines() if call in line)
            self.assertIn('/usr/bin/timeout --signal=TERM --kill-after=',line)
        for line in source.splitlines():
            if 'apt-get install -y --no-install-recommends --no-remove "${missing_packages[@]}"' in line:
                self.assertIn('|| return',line)
        self.assertIn('apt-get() {',source)
        self.assertIn('systemctl() {',source)

    def test_activated_settings_drift_never_records_clean_commit(self):
        harness=r'''source "$1"
CONFIG_FILE="$2/config"; CONFIG_SNAPSHOT="$2/snapshot"
printf saved >"$CONFIG_SNAPSHOT"; printf new-admin-settings >"$CONFIG_FILE"
CONFIG_HASH_BEFORE="previous"; CONFIG_HASH_EXPECTED="previous"
INSTALL_COMMITTED=1; STATIC_MUTATION_STARTED=1
INSTALL_TRANSACTION_DIR="$2"; INSTALL_NOTIFICATION_SIDE_EFFECTS=0
safe_config_hash() { printf changed; }
persist_install_transaction() { printf 'journal %s\n' "$1"; }
record_install_failure() { :; }
record_transaction_incident() { :; }
trap guard_config_on_exit EXIT
exit 0
'''
        with tempfile.TemporaryDirectory() as name:
            proc=subprocess.run(['bash','-c',harness,'fixture',str(SOURCE),name],capture_output=True,text=True)
            self.assertNotEqual(proc.returncode,0)
            self.assertNotIn('journal committed',proc.stdout)
            self.assertIn('journal recovery_failed',proc.stdout)
            self.assertEqual((Path(name)/'config').read_text(),'new-admin-settings')
            self.assertTrue((Path(name)/'snapshot').exists())

    def test_final_verification_observes_native_enrollment_and_capabilities(self):
        source=SOURCE.read_text()
        body=source.split('\nverify_install() {',1)[1].split('\nrun_retained_release_review()',1)[0]
        for forbidden in ('ensureFreePbxBackupEnrollment()', 'sign_and_verify_touched_modules',
                          '  secure_central_config\n','if ! verify_ami_with_repair;',
                          '  ensure_required_asterisk_capabilities ||'):
            self.assertNotIn(forbidden,body)
        self.assertIn('getFreePbxBackupHealth()',body)
        self.assertIn('verify_touched_module_signatures',body)
        self.assertIn('verify_installed_payload_parity',body)

    def test_valid_large_phone_history_baseline_is_durable_before_mutation(self):
        with tempfile.TemporaryDirectory(dir='/run') as name:
            root=Path(name)/'journal';transaction=self.module.begin(root)
            recovery=transaction/'sls-mass-notify-recovery.ABC123';recovery.mkdir(mode=0o700)
            history={'%064x'%number:'a'*64 for number in range(9000)}
            baseline={'schema':1,'ok':True,'closed_phone_batches':9000,'phone_history':history,
                      'phone_history_retention':{'schema':1,'seconds':604800,
                                                'closed_at':{key:1 for key in history}}}
            path=recovery/'idle-before.json';path.write_text(json.dumps(baseline));path.chmod(0o600)
            registration=recovery/'module-registration.json';registration.write_text('{"schema":3}');registration.chmod(0o600)
            self.assertGreater(path.stat().st_size,1048576)
            self.assertLess(path.stat().st_size,4*1024*1024)
            original=path.read_bytes();synced=[];actual_sync=self.module.os.fsync
            def sync(fd):
                synced.append(os.readlink('/proc/self/fd/'+str(fd)))
                return actual_sync(fd)
            with patch.object(self.module.os,'fsync',side_effect=sync):
                self.module.sync_recovery_inputs(transaction,recovery)
            self.assertIn(str(path),synced)
            self.assertIn(str(registration),synced)
            self.assertIn(str(recovery),synced)
            self.assertIn(str(transaction),synced)
            self.assertEqual(path.read_bytes(),original)
            self.assertEqual(self.module.state(transaction)['phase'],'preparing')

    def test_oversized_history_snapshot_refuses_without_advancing_the_transaction(self):
        with tempfile.TemporaryDirectory(dir='/run') as name:
            root=Path(name)/'journal';transaction=self.module.begin(root)
            recovery=transaction/'sls-mass-notify-recovery.ABC123';recovery.mkdir(mode=0o700)
            path=recovery/'idle-before.json';path.write_bytes(b'{"schema":1,"padding":"'+b'x'*(4*1024*1024)+b'"}');path.chmod(0o600)
            registration=recovery/'module-registration.json';registration.write_text('{"schema":3}');registration.chmod(0o600)
            before=(transaction/'transaction.json').read_bytes()
            with self.assertRaises(self.module.TransactionError):
                self.module.sync_recovery_inputs(transaction,recovery)
            self.assertEqual((transaction/'transaction.json').read_bytes(),before)
            self.assertTrue(path.exists())

    def test_busy_installer_does_not_abandon_another_preparation(self):
        with tempfile.TemporaryDirectory(dir='/root') as name:
            root=Path(name)/'journal';transaction=self.module.begin(root)
            before=(transaction/'transaction.json').read_bytes()
            harness=r'''
source "$1"
INSTALL_TRANSACTION_ROOT="$2"
ensure_installer_log_prerequisites() { :; }
preflight_profile_identity() { :; }
acquire_update_coordination() { return 1; }
acquire_maintenance_coordination() { :; }
main
'''
            result=subprocess.run(['bash','-c',harness,'fixture',str(SOURCE),str(root)],capture_output=True,text=True,timeout=4)
            self.assertEqual(result.returncode,1,result.stderr)
            self.assertEqual((transaction/'transaction.json').read_bytes(),before)

    def test_busy_recovery_takes_coordination_before_evidence_work(self):
        with tempfile.TemporaryDirectory(dir='/root') as name:
            harness=r'''
source "$1"
acquire_update_coordination() { printf 'busy\n'; return 1; }
acquire_maintenance_coordination() { :; }
recover_interrupted_installation "$2"
'''
            result=subprocess.run(['bash','-c',harness,'fixture',str(SOURCE),name+'/absent'],capture_output=True,text=True,timeout=4)
            self.assertEqual(result.returncode,1)
            self.assertEqual(result.stdout,'busy\n')
            self.assertEqual(result.stderr,'')

    def test_empty_transaction_creation_gap_can_be_retried(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name)/'journal';root.mkdir(mode=0o700)
            orphan=root/('transaction-'+'a'*24);orphan.mkdir(mode=0o700)
            self.assertEqual(self.module.pending(root),[])
            self.assertEqual(list(orphan.iterdir()),[],'Inspection changed the empty evidence directory')
            retry=self.module.begin(root)
            self.assertNotEqual(retry,orphan)
            self.assertEqual(self.module.state(orphan)['phase'],'abandoned')
            self.assertEqual(self.module.state(retry)['phase'],'preparing')

    def test_standalone_discovery_handles_only_empty_creation_gap(self):
        with tempfile.TemporaryDirectory(dir='/root') as name:
            root=Path(name)/'journal';root.mkdir(mode=0o700)
            orphan=root/('transaction-'+'c'*24);orphan.mkdir(mode=0o700)
            harness='source "$1"; INSTALL_TRANSACTION_ROOT="$2"; check_interrupted_installation'
            result=subprocess.run(['bash','-c',harness,'fixture',str(SOURCE),str(root)],capture_output=True,text=True,timeout=4)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(self.module.state(orphan)['phase'],'abandoned')
            second=root/('transaction-'+'d'*24);second.mkdir(mode=0o700)
            (second/'unknown').write_bytes(b'preserve')
            result=subprocess.run(['bash','-c',harness,'fixture',str(SOURCE),str(root)],capture_output=True,text=True,timeout=4)
            self.assertNotEqual(result.returncode,0)
            self.assertEqual((second/'unknown').read_bytes(),b'preserve')
            self.assertFalse((second/'transaction.json').exists())

    def test_malformed_sequence_name_is_never_offered_as_recovery_authority(self):
        with tempfile.TemporaryDirectory(dir='/root') as name:
            root=Path(name)/'journal';root.mkdir(mode=0o700)
            sequence=root/'transaction-sequence';sequence.write_bytes(b'17\ninvalid\n');sequence.chmod(0o600)
            harness='source "$1"; INSTALL_TRANSACTION_ROOT="$2"; check_interrupted_installation'
            result=subprocess.run(['bash','-c',harness,'fixture',str(SOURCE),str(root)],
                capture_output=True,text=True,timeout=4)
            self.assertNotEqual(result.returncode,0)
            self.assertNotIn('--recover '+str(sequence),result.stderr)
            self.assertEqual(sequence.read_bytes(),b'17\ninvalid\n')

    def test_valid_legacy_sequence_is_metadata_not_an_interrupted_transaction(self):
        with tempfile.TemporaryDirectory(dir='/root') as name:
            root=Path(name)/'journal';root.mkdir(mode=0o700)
            sequence=root/'transaction-sequence';sequence.write_bytes(b'17\n');sequence.chmod(0o600)
            before=sequence.stat()
            harness='source "$1"; INSTALL_TRANSACTION_ROOT="$2"; check_interrupted_installation'
            result=subprocess.run(['bash','-c',harness,'fixture',str(SOURCE),str(root)],
                capture_output=True,text=True,timeout=4)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(self.module.pending(root),[])
            self.assertEqual(sequence.read_bytes(),b'17\n')
            self.assertEqual((sequence.stat().st_ino,sequence.stat().st_mtime_ns),
                             (before.st_ino,before.st_mtime_ns))

    def test_legacy_sequence_validation_preserves_read_only_metadata_and_rejects_unsafe_files(self):
        harness='source "$1"; INSTALL_TRANSACTION_ROOT="$2"; check_interrupted_installation'
        for content,mode in [(b'0\n',0o600),(b'17\n',0o640),(b'9223372036854775807\n',0o644)]:
            with self.subTest(content=content,mode=mode),tempfile.TemporaryDirectory(dir='/root') as name:
                root=Path(name)/'journal';root.mkdir(mode=0o700)
                path=root/'transaction-sequence';path.write_bytes(content);path.chmod(mode);before=path.stat()
                result=subprocess.run(['bash','-c',harness,'fixture',str(SOURCE),str(root)],capture_output=True,text=True,timeout=4)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertEqual(self.module.pending(root),[])
                self.assertEqual(path.read_bytes(),content)
                self.assertEqual((path.stat().st_ino,path.stat().st_mtime_ns,path.stat().st_mode),
                                 (before.st_ino,before.st_mtime_ns,before.st_mode))
        for case in ('empty','negative','overflow','leading-zero','extra-line','world-writable','executable','link','hardlink','directory','runtime-owner'):
            with self.subTest(case=case),tempfile.TemporaryDirectory(dir='/root') as name:
                root=Path(name)/'journal';root.mkdir(mode=0o700);path=root/'transaction-sequence'
                values={'empty':b'','negative':b'-1\n','overflow':b'9223372036854775808\n','leading-zero':b'01\n','extra-line':b'17\n18\n'}
                if case=='directory':path.mkdir(mode=0o700)
                else:
                    path.write_bytes(values.get(case,b'17\n'));path.chmod(0o600)
                    if case=='link':
                        target=root.parent/'target';path.rename(target);path.symlink_to(target)
                    elif case=='hardlink':os.link(path,root.parent/'alias')
                    elif case=='world-writable':path.chmod(0o666)
                    elif case=='executable':path.chmod(0o700)
                    elif case=='runtime-owner':
                        import pwd
                        os.chown(path,pwd.getpwnam('asterisk').pw_uid,-1)
                result=subprocess.run(['bash','-c',harness,'fixture',str(SOURCE),str(root)],capture_output=True,text=True,timeout=4)
                self.assertNotEqual(result.returncode,0)
                self.assertNotIn('--recover '+str(path),result.stderr)
                with self.assertRaises((self.module.TransactionError,OSError,ValueError)):
                    self.module.pending(root)
                self.assertTrue(path.exists() or path.is_symlink())

    def test_legacy_sequence_allows_admission_and_completed_generation_cleanup(self):
        with tempfile.TemporaryDirectory(dir='/root') as name:
            root=Path(name)/'journal';root.mkdir(mode=0o700)
            sequence=root/'transaction-sequence';sequence.write_bytes(b'17\n');sequence.chmod(0o600)
            before=sequence.stat()
            first=self.module.begin(root)
            self.assertEqual(self.module.state(first)['phase'],'preparing')
            self.module.update(first,'abandoned',{})
            second=self.module.begin(root)
            self.assertNotEqual(first,second)
            self.assertEqual(sequence.read_bytes(),b'17\n')
            self.assertEqual((sequence.stat().st_ino,sequence.stat().st_mtime_ns),(before.st_ino,before.st_mtime_ns))

    @unittest.skipUnless(os.geteuid()==0,'requires root for private installer journals')
    def test_standalone_discovery_rejects_ambiguous_or_mistyped_metadata(self):
        harness='source "$1"; INSTALL_TRANSACTION_ROOT="$2"; check_interrupted_installation'
        directory='/placeholder'
        cases=(
            ('boolean-schema', lambda path: json.dumps({
                'schema':True,'directory':str(path),'phase':'prepared','settings':{},
                'created_at':1,'updated_at':1,
            })),
            ('boolean-time', lambda path: json.dumps({
                'schema':1,'directory':str(path),'phase':'prepared','settings':{},
                'created_at':True,'updated_at':1,
            })),
            ('float-time', lambda path: json.dumps({
                'schema':1,'directory':str(path),'phase':'prepared','settings':{},
                'created_at':1,'updated_at':1.5,
            })),
            ('duplicate-phase', lambda path: (
                '{"schema":1,"directory":'+json.dumps(str(path))+',"phase":"prepared",'
                '"phase":"committed","settings":{},"created_at":1,"updated_at":1}'
            )),
        )
        for label, body in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory(dir='/root') as name:
                root=Path(name)/'journal';root.mkdir(mode=0o700)
                transaction=root/('transaction-'+'e'*24);transaction.mkdir(mode=0o700)
                journal=transaction/'transaction.json';journal.write_text(body(transaction)+'\n');journal.chmod(0o600)
                before=journal.read_bytes()
                result=subprocess.run(['bash','-c',harness,'fixture',str(SOURCE),str(root)],capture_output=True,text=True,timeout=4)
                self.assertNotEqual(result.returncode,0,(label,result.stdout,result.stderr))
                self.assertEqual(journal.read_bytes(),before)

    def test_transaction_reader_rejects_duplicate_and_nonfinite_metadata(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name)/'journal';transaction=self.module.begin(root)
            journal=transaction/'transaction.json'
            original=json.loads(journal.read_text())
            cases=(
                ('duplicate', journal.read_text().rstrip()[:-1]+',"phase":"prepared"}\n'),
                ('nan', json.dumps({**original,'unknown':None}).replace('null','NaN')+'\n'),
                ('overflow', json.dumps({**original,'unknown':None}).replace('null','1e309')+'\n'),
            )
            for label, body in cases:
                with self.subTest(label=label):
                    journal.write_text(body);journal.chmod(0o600)
                    with self.assertRaises((ValueError,self.module.TransactionError)):
                        self.module.state(transaction)
            journal.write_text(json.dumps(original)+'\n');journal.chmod(0o600)

    @unittest.skipUnless(os.geteuid()==0,'requires root for private installer journals')
    def test_transaction_updates_require_bounded_unambiguous_string_settings(self):
        tool=BIN/'sls_install_transaction.py'
        with tempfile.TemporaryDirectory(dir='/root') as name:
            root=Path(name)/'journal';transaction=self.module.begin(root)
            command=['python3','-I',str(tool),'--root',str(root),'--transaction',str(transaction),
                     '--phase','preparing','update']
            for label, body in (
                ('duplicate','{"RECOVERY_DIR":"first","RECOVERY_DIR":"second"}'),
                ('boolean',json.dumps({'RECOVERY_DIR':False})),
                ('oversized',' ' * (self.module.LIMIT + 1)),
            ):
                with self.subTest(label=label):
                    before=(transaction/'transaction.json').read_bytes()
                    result=subprocess.run(command,input=body,capture_output=True,text=True,timeout=5)
                    self.assertNotEqual(result.returncode,0,(label,result.stdout,result.stderr))
                    self.assertEqual((transaction/'transaction.json').read_bytes(),before)

    def test_missing_transaction_metadata_never_adopts_unknown_contents(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name)/'journal';root.mkdir(mode=0o700)
            orphan=root/('transaction-'+'b'*24);orphan.mkdir(mode=0o700)
            item=orphan/'unknown';item.write_bytes(b'preserve')
            with self.assertRaises((OSError,self.module.TransactionError)): self.module.pending(root)
            self.assertEqual(item.read_bytes(),b'preserve')
            self.assertFalse((orphan/'transaction.json').exists())
            item.unlink();orphan.chmod(0o750)
            with self.assertRaises((OSError,self.module.TransactionError)): self.module.pending(root)
    def test_every_emitted_stage_matches_the_transaction_allowlist(self):
        stages={'initialization'}
        for line in SOURCE.read_text().splitlines():
            if re.match(r'^\s*set_install_stage\s',line):
                arguments=shlex.split(line)
                self.assertEqual(len(arguments),3,'Stage calls must use literal names and recovery instructions')
                self.assertNotRegex(arguments[1],r'[$`]')
                stages.add(arguments[1])
        self.assertEqual(stages,self.module.STAGES)

    @unittest.skipUnless(os.geteuid()==0,'requires root for private installer journals')
    def test_cli_records_every_stage_and_installation_rollback_phase(self):
        tool=BIN/'sls_install_transaction.py'
        with tempfile.TemporaryDirectory() as name:
            root=Path(name)/'journal'
            for stage in sorted(self.module.STAGES):
                with self.subTest(stage=stage):
                    transaction=self.module.begin(root)
                    command=['python3','-I',str(tool),'--root',str(root),'--transaction',str(transaction),'--stage',stage]
                    result=subprocess.run([*command,'stage'],capture_output=True,text=True,timeout=5)
                    self.assertEqual(result.returncode,0,result.stderr)
                    for phase in ('preparing','mutating','recovering','recovery_failed','recovering','rolled_back'):
                        settings={'STATIC_MUTATION_STARTED':'0' if phase=='preparing' else '1'}
                        result=subprocess.run([*command,'--phase',phase,'update'],input=json.dumps(settings),capture_output=True,text=True,timeout=5)
                        self.assertEqual(result.returncode,0,result.stderr)
                        value=self.module.state(transaction)
                        self.assertEqual((value['stage'],value['phase']),(stage,phase))
                        self.assertEqual(value['settings'],settings)
            self.assertEqual(self.module.pending(root),[])
    def test_killed_transaction_survives_and_blocks_new_mutation(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name)/'journal'; transaction=self.module.begin(root)
            self.module.update(transaction,'mutating',{'STATIC_MUTATION_STARTED':'1'})
            self.assertEqual(self.module.pending(root)[0]['phase'],'mutating')
            with self.assertRaises(self.module.TransactionError): self.module.begin(root)
            # Only verified finalization changes this record; no live hashes are
            # inferred or accepted during next-start discovery.
            self.module.update(transaction,'rolled_back',{'STATIC_MUTATION_STARTED':'1'})
            self.assertEqual(self.module.pending(root),[])
            with self.assertRaises(self.module.TransactionError): self.module.update(transaction,'mutating',{})
    def test_durable_commit_prunes_only_known_generation_evidence_on_retry(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name)/'journal'; transaction=self.module.begin(root)
            package=transaction/'package.tgz';package.write_bytes(b'previous authenticated archive')
            backup=transaction/'sls-mass-notify-recovery.ABC123';backup.mkdir(mode=0o700)
            (backup/'snapshot').write_bytes(b'protected snapshot')
            outside=Path(name)/'outside';outside.write_bytes(b'preserved')
            (transaction/'config.snapshot').symlink_to(outside)
            self.module.update(transaction,'committed',{})
            self.module.begin(root)
            self.assertEqual(list(transaction.iterdir()),[transaction/'transaction.json'])
            self.assertEqual(outside.read_bytes(),b'preserved')
            # A nonterminal generation remains untouched and blocks admission.
            pending=self.module.pending(root)[0]
            staging=Path(pending['directory'])/'package.tgz';staging.write_bytes(b'needed for recovery')
            with self.assertRaises(self.module.TransactionError): self.module.begin(root)
            self.assertEqual(staging.read_bytes(),b'needed for recovery')

    def test_completed_generation_with_unknown_files_requires_review(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name)/'journal'; transaction=self.module.begin(root)
            known=transaction/'package.tgz';known.write_bytes(b'preserve')
            unknown=transaction/'administrator-notes';unknown.write_bytes(b'preserve')
            self.module.update(transaction,'rolled_back',{})
            with self.assertRaisesRegex(self.module.TransactionError,'unknown'):self.module.begin(root)
            self.assertTrue(known.exists());self.assertTrue(unknown.exists())

    def test_unknown_or_unprotected_evidence_is_never_adopted(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name)/'journal';transaction=self.module.begin(root)
            (transaction/'transaction.json').chmod(0o666)
            with self.assertRaises(self.module.TransactionError): self.module.pending(root)
            (transaction/'transaction.json').chmod(0o600)
            (root/'unknown').mkdir()
            with self.assertRaises(self.module.TransactionError): self.module.pending(root)
    def test_symlink_or_parent_write_permission_rejects_journal(self):
        with tempfile.TemporaryDirectory() as name:
            base=Path(name);(base/'real').mkdir();(base/'journal').symlink_to(base/'real',target_is_directory=True)
            with self.assertRaises(OSError): self.module.begin(base/'journal')
            (base/'journal').unlink();base.chmod(0o777)
            with self.assertRaises(self.module.TransactionError): self.module.begin(base/'journal')
    def test_control_characters_and_unrecognized_shell_fields_are_rejected(self):
        with tempfile.TemporaryDirectory() as name:
            transaction=self.module.begin(Path(name)/'journal')
            with self.assertRaises(self.module.TransactionError): self.module.update(transaction,'mutating',{'BASH_ENV':'evil'})
            with self.assertRaises(self.module.TransactionError): self.module.update(transaction,'mutating',{'CONFIG_SNAPSHOT':'foo\nbar'})

    def test_boolean_schema_and_timestamps_are_not_accepted_as_integers(self):
        with tempfile.TemporaryDirectory() as name:
            transaction=self.module.begin(Path(name)/'journal')
            original=self.module.state(transaction)
            for field in ('schema','created_at','updated_at'):
                with self.subTest(field=field):
                    malformed={**original,field:True}
                    self.module.atomic(transaction/'transaction.json',malformed)
                    with self.assertRaises(self.module.TransactionError):self.module.state(transaction)
                    self.module.atomic(transaction/'transaction.json',original)

    def test_durable_stage_changes_preserve_recovery_authority_and_legacy_metadata(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name)/'journal';transaction=self.module.begin(root)
            self.assertNotIn('stage',self.module.state(transaction))
            self.module.update(transaction,'mutating',{'STATIC_MUTATION_STARTED':'1'},'module activation')
            value=self.module.state(transaction)
            self.assertEqual(value['stage'],'module activation');self.assertEqual(value['stage_at'],value['updated_at'])
            self.assertEqual(value['settings'],{'STATIC_MUTATION_STARTED':'1'})
            before=(transaction/'transaction.json').read_bytes()
            with self.assertRaises(self.module.TransactionError):self.module.update(transaction,'mutating',{},'secret=never')
            self.assertEqual((transaction/'transaction.json').read_bytes(),before)
            value['stage_at']=value['updated_at']+1
            self.module.atomic(transaction/'transaction.json',value)
            with self.assertRaises(self.module.TransactionError):self.module.state(transaction)

    def test_recovery_helpers_and_installer_require_the_saved_publisher_signature(self):
        with tempfile.TemporaryDirectory(dir='/run') as name:
            root=Path(name);transaction=self.module.begin(root/'journal')
            bootstrap=transaction/'bootstrap';bootstrap.mkdir(mode=0o700)
            key=root/'key'
            subprocess.run(['openssl','genpkey','-algorithm','Ed25519','-out',str(key)],check=True,capture_output=True)
            public=subprocess.run(['openssl','pkey','-in',str(key),'-pubout'],check=True,capture_output=True).stdout
            source=(BIN/'sls_release_trust.py').read_text()
            prefix="ANCHOR_PEM = ";begin=source.index(prefix);end=source.index('\n',begin)
            source=source[:begin]+prefix+repr(public)+source[end:]
            source=source.replace("DIRECTORY = Path('/var/lib/sls-mass-notify-trust')","DIRECTORY = Path("+repr(str(root/'unused-policy'))+")")
            helper_names = set(self.module.BOOTSTRAP_FILES)
            contents = {
                filename: (source.encode() if filename == 'sls_release_trust.py'
                           else (BIN / filename).read_bytes())
                for filename in helper_names
            }
            for filename,body in contents.items():
                (bootstrap/filename).write_bytes(body)
                (bootstrap/filename).chmod(0o600 if filename == 'freepbx-mirror-signing.pub' else 0o700)
            package=transaction/'package.tgz'
            with tarfile.open(package,'w:gz') as archive:
                for filename,body in contents.items():
                    member=tarfile.TarInfo('slsmassnotifyserver/bin/sls_mass_notify/'+filename);member.size=len(body);archive.addfile(member,io.BytesIO(body))
            installer=transaction/'installer.sh';installer.write_bytes(b'authenticated fixture installer')
            import hashlib
            manifest=transaction/'release-manifest.json'
            manifest.write_text(json.dumps({'schema':1,'version':'0.1.6-beta','package':'slsmassnotifyserver-0.1.6-beta.tgz','installer_sha256':hashlib.sha256(installer.read_bytes()).hexdigest(),'package_sha256':hashlib.sha256(package.read_bytes()).hexdigest()}))
            subprocess.run(['openssl','pkeyutl','-sign','-rawin','-inkey',str(key),'-in',str(manifest),'-out',str(transaction/'release-manifest.sig')],check=True,capture_output=True)
            for filename in ('package.tgz','installer.sh','release-manifest.json','release-manifest.sig'):(transaction/filename).chmod(0o600)
            self.module.update(transaction,'mutating',{'INSTALL_BOOTSTRAP_DIR':str(bootstrap),'STATIC_MUTATION_STARTED':'1'})
            with patch.object(self.module,'__file__',str(bootstrap/'sls_install_transaction.py')):
                self.assertEqual(self.module.authenticate(transaction)['phase'],'mutating')
                missing = bootstrap/'sls_install_guard.py'
                saved_missing = missing.read_bytes()
                missing.unlink()
                with self.assertRaisesRegex(self.module.TransactionError,'inventory'):
                    self.module.authenticate(transaction)
                missing.write_bytes(saved_missing);missing.chmod(0o700)
                original=self.module.state(transaction)
                for phase in ('committed','rolled_back','abandoned'):
                    with self.subTest(phase=phase):
                        value={**original,'phase':phase};self.module.atomic(transaction/'transaction.json',value)
                        result=subprocess.run(['python3','-I',str(bootstrap/'sls_install_transaction.py'),
                            '--root',str(root/'journal'),'--transaction',str(transaction),'values'],
                            capture_output=True,text=True,timeout=4)
                        self.assertNotEqual(result.returncode,0,'Completed recovery exported operational settings')
                        self.assertIn('unfinished',result.stderr)
                        caller=root/'caller.sh'
                        caller.write_text(SOURCE.read_text().replace('/usr/local/bin/sls_mass_notify/sls_release_trust.py',
                            str(bootstrap/'sls_release_trust.py')))
                        harness=r'''
source "$1"
INSTALL_TRANSACTION_ROOT="$2"
INSTALLER_SOURCE_PATH="$1"
acquire_update_coordination() { :; }
acquire_maintenance_coordination() { :; }
recover_interrupted_installation "$3"
'''
                        result=subprocess.run(['bash','-c',harness,'fixture',str(caller),str(root/'journal'),str(transaction)],
                            capture_output=True,text=True,timeout=4)
                        self.assertNotEqual(result.returncode,0)
                        self.assertIn('unfinished',result.stderr,'Completed transaction reached the previous installer')
                self.module.atomic(transaction/'transaction.json',original)
                (bootstrap/'sls_install_transaction.py').write_bytes(b'unknown recovery program')
                with self.assertRaisesRegex(self.module.TransactionError,'differs'):self.module.authenticate(transaction)
                (bootstrap/'sls_install_transaction.py').write_bytes(contents['sls_install_transaction.py'])
                installer.write_bytes(b'unknown installer program')
                with self.assertRaisesRegex(self.module.TransactionError,'publisher'):self.module.authenticate(transaction)

    @unittest.skipUnless(os.geteuid()==0,'requires root for authenticated durable permission snapshots')
    def test_sigkill_after_native_permission_protection_has_durable_recovery(self):
        self.preparation_recovery(False)

    @unittest.skipUnless(os.geteuid()==0,'requires root for publisher-authenticated previous installer recovery')
    def test_previous_signed_prepared_stage_failure_recovers_before_retry(self):
        self.preparation_recovery(True)

    def preparation_recovery(self,legacy_stage_failure):
        with tempfile.TemporaryDirectory(dir='/run') as name:
            root=Path(name);bootstrap=root/'bootstrap';bootstrap.mkdir(mode=0o700)
            approval=root/'approval';approval.mkdir(mode=0o700)
            (approval/'previous-root-approval.json').write_text(json.dumps({'schema':1,'source':'fresh-install','files':{},'root_jobs':[]}))
            (approval/'previous-root-approval.json').chmod(0o600)
            config=root/'freepbx_chown.conf';original=b'; keep native settings\n'
            config.write_bytes(original);config.chmod(0o640)
            key=root/'key'
            subprocess.run(['openssl','genpkey','-algorithm','Ed25519','-out',str(key)],check=True,capture_output=True)
            public=subprocess.run(['openssl','pkey','-in',str(key),'-pubout'],check=True,capture_output=True).stdout
            names=('sls_module_trust.py','sls_release_trust.py','sls_privileged_install.py','sls_installer_recovery.py',
                'sls_install_transaction.py','sls_install_idle.py','sls_install_guard.py','sls_audio_state.py',
                'sls_config_crypto.py','sls_upgrade_trust.py','sls_legacy_permissions.py','freepbx-mirror-signing.pub')
            contents={name:(BIN/name).read_bytes() for name in names}
            verifier=contents['sls_release_trust.py'].decode()
            prefix='ANCHOR_PEM = ';begin=verifier.index(prefix);end=verifier.index('\n',begin)
            verifier=verifier[:begin]+prefix+repr(public)+verifier[end:]
            verifier=verifier.replace("DIRECTORY = Path('/var/lib/sls-mass-notify-trust')","DIRECTORY = Path("+repr(str(root/'unused-policy'))+")")
            contents['sls_release_trust.py']=verifier.encode()
            if legacy_stage_failure:
                missing={'FreePBX ownership protection','legacy configuration and runtime permissions',
                         'authenticated prerequisite validation','previous phone collector recovery',
                         'notification worker coordination','configuration coordination'}
                text=contents['sls_install_transaction.py'].decode()
                text=text.replace("'phase': 'preparing'","'phase': 'prepared'")
                text=re.sub(r'^STAGES = .*?(?=^NAME =)',
                    lambda unused:'STAGES = '+repr(self.module.STAGES-missing)+'\n',text,flags=re.M|re.S)
                contents['sls_install_transaction.py']=text.encode()
            for filename,body in contents.items():
                (bootstrap/filename).write_bytes(body)
                (bootstrap/filename).chmod(0o600 if filename == 'freepbx-mirror-signing.pub' else 0o700)
            # Recovery authenticates the exact saved programs against this
            # fixture's signed package, including the permission helper.
            installer=root/'installer.sh'
            installer_text=SOURCE.read_text().replace('/usr/local/bin/sls_mass_notify/sls_release_trust.py',
                str(root/'recovery-verifier.py'))
            if legacy_stage_failure:
                legacy_setter='''set_install_stage() {
  INSTALL_STAGE="$1"
  INSTALL_SOLUTION="$2"
  if [ -n "$INSTALL_TRANSACTION_DIR" ] && [ -n "$TRANSACTION_TOOL" ]; then
    /usr/bin/python3 -I "$TRANSACTION_TOOL" --root "$INSTALL_TRANSACTION_ROOT" --transaction "$INSTALL_TRANSACTION_DIR" --stage "$INSTALL_STAGE" stage || return $?
  fi
}
'''
                installer_text=re.sub(r'^set_install_stage\(\) \{.*?^\}\n',lambda unused:legacy_setter,
                    installer_text,count=1,flags=re.M|re.S)
                # A retained, signed old installer remains valid evidence but
                # must never take execution back from the repaired carrier.
                overrides='''
INSTALL_TRANSACTION_ROOT="FIXTURE/journal"
DATA_DIR="FIXTURE/absent-data"; FREEPBX_CHOWN_CONFIG="FIXTURE/freepbx_chown.conf"
LOG_FILE="FIXTURE/recovery.log"; INSTALL_NOTIFICATION_SIDE_EFFECTS=0
acquire_update_coordination() { :; }
acquire_maintenance_coordination() { :; }
acquire_worker_coordination() { printf worker >>"FIXTURE/trace"; }
acquire_settings_coordination() { :; }
clear_install_failure() { :; }
record_install_failure() { :; }
main() { printf 'old-installer-executed\n' >>"FIXTURE/trace"; return 91; }
'''.replace('FIXTURE',str(root))
                installer_text=installer_text.replace('if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then',
                    overrides+'\nif [[ "${BASH_SOURCE[0]}" == "$0" ]]; then')
            installer.write_text(installer_text)
            (root/'recovery-verifier.py').write_bytes(contents['sls_release_trust.py'])
            installer.chmod(0o600)
            package=root/'package.tgz'
            with tarfile.open(package,'w:gz') as archive:
                for filename,body in contents.items():
                    member=tarfile.TarInfo('slsmassnotifyserver/bin/sls_mass_notify/'+filename)
                    member.size=len(body);archive.addfile(member,io.BytesIO(body))
            download=root/'download';download.mkdir(mode=0o700)
            import hashlib
            manifest=download/'release-manifest.json'
            manifest.write_text(json.dumps({'schema':1,'version':'0.1.6-beta','package':'slsmassnotifyserver-0.1.6-beta.tgz',
                'installer_sha256':hashlib.sha256(installer.read_bytes()).hexdigest(),'package_sha256':hashlib.sha256(package.read_bytes()).hexdigest()}))
            subprocess.run(['openssl','pkeyutl','-sign','-rawin','-inkey',str(key),'-in',str(manifest),
                '-out',str(download/'release-manifest.sig')],check=True,capture_output=True)
            harness=r'''
source "$1"
fixture="$2"; INSTALL_TRANSACTION_ROOT="$fixture/journal"
INSTALL_BOOTSTRAP_DIR="$fixture/bootstrap"; UPGRADE_TRUST_DIR="$fixture/approval"
TGZ="$fixture/package.tgz"; DOWNLOAD_DIR="$fixture/download"
DATA_DIR="$fixture/absent-data"; FREEPBX_CHOWN_CONFIG="$fixture/freepbx_chown.conf"
AUTHENTICATED_INSTALLER_APPROVED=1
begin_install_transaction
protect_freepbx_chown_permissions
printf 'READY:%s\n' "$INSTALL_TRANSACTION_DIR"
kill -KILL "$$"
'''
            if legacy_stage_failure:
                harness=harness.replace('protect_freepbx_chown_permissions',
                    '''INSTALL_STAGE="publisher and stock approval"
persist_install_transaction prepared
trap guard_config_on_exit EXIT
set_install_stage "FreePBX ownership protection" "fixture recovery instruction"''').replace('kill -KILL "$$"','exit 99')
            killed=subprocess.run(['bash','-c',harness,'fixture',str(installer),str(root)],capture_output=True,text=True,timeout=10)
            self.assertEqual(killed.returncode,2 if legacy_stage_failure else -signal.SIGKILL,killed.stdout+killed.stderr)
            pending=self.module.pending(root/'journal');self.assertEqual(len(pending),1)
            transaction=Path(pending[0]['directory'])
            state=self.module.state(transaction)
            self.assertEqual(state['phase'],'prepared')
            self.assertEqual(state['settings']['CONFIG_SNAPSHOT'],'')
            self.assertEqual(state['settings']['PENDING_CONFIG_STATE'],'')
            if legacy_stage_failure:
                self.assertEqual(state['stage'],'publisher and stock approval')
                self.assertEqual(config.read_bytes(),original)
                self.assertFalse((transaction/'approval/freepbx-chown.snapshot').exists())
                evidence={str(p.relative_to(transaction)):p.read_bytes() for p in transaction.rglob('*') if p.is_file()}
                discover='source "$1"; INSTALL_TRANSACTION_ROOT="$2"; check_interrupted_installation'
                blocked=subprocess.run(['bash','-c',discover,'fixture',str(SOURCE),str(root/'journal')],capture_output=True,text=True,timeout=5)
                self.assertEqual(blocked.returncode,3,blocked.stderr)
                self.assertEqual(evidence,{str(p.relative_to(transaction)):p.read_bytes() for p in transaction.rglob('*') if p.is_file()})
                self.assertIn('--recover '+str(transaction),blocked.stderr)
            else:
                self.assertTrue((transaction/'approval/freepbx-chown.snapshot').is_file())
                self.assertNotEqual(config.read_bytes(),original)
                # Runtime rollback removes the data and generated-media exclusions together.
                # The separate installer backup area must remain private on a
                # later native FreePBX boot, even after this transaction ends.
                import base64
                permanent=(b'\n; BEGIN SLS MASS NOTIFY MODULE RECOVERY PERMISSIONS\n[blacklist]\n'
                    b'directory = /var/www/html/admin/modules/.sls-mass-notify-recovery\n'
                    b'; END SLS MASS NOTIFY MODULE RECOVERY PERMISSIONS\n')
                permanent_snapshot=transaction/'approval/freepbx-module-recovery-chown.snapshot'
                protection=json.loads(permanent_snapshot.read_bytes())
                self.assertEqual(protection['scope'],'recovery')
                self.assertEqual(base64.b64decode(protection['original_base64']),original)
                self.assertEqual(protection['installed_sha256'],hashlib.sha256(original+permanent).hexdigest())
                self.assertEqual((permanent_snapshot.stat().st_uid,permanent_snapshot.stat().st_mode & 0o777),(0,0o600))
                runtime_snapshot=json.loads((transaction/'approval/freepbx-chown.snapshot').read_bytes())
                self.assertEqual(runtime_snapshot['scope'],'runtime')
                self.assertIn(b'directory = /var/www/html/sls_mass_notify\n',config.read_bytes())
                self.assertEqual(base64.b64decode(runtime_snapshot['original_base64']),original+permanent)
            recovery=r'''
source "$1"
fixture="$2"; INSTALL_TRANSACTION_ROOT="$fixture/journal"
INSTALLER_SOURCE_PATH="$3/installer.sh"
URL=""
DATA_DIR="$fixture/absent-data"; FREEPBX_CHOWN_CONFIG="$fixture/freepbx_chown.conf"
LOG_FILE="$fixture/recovery.log"; INSTALL_NOTIFICATION_SIDE_EFFECTS=0
acquire_update_coordination() { :; }
acquire_maintenance_coordination() { :; }
acquire_worker_coordination() {
  printf worker >>"$fixture/trace"
  [[ "${FIXTURE_REFUSE_GUARD:-0}" != 1 ]]
}
acquire_settings_coordination() { :; }
clear_install_failure() { :; }
record_install_failure() { :; }
recover_interrupted_installation "$3"
'''
            if legacy_stage_failure:
                recovery=recovery.replace('INSTALLER_SOURCE_PATH="$3/installer.sh"','INSTALLER_SOURCE_PATH="$1"')
                patched=root/'patched-installer.sh'
                text=SOURCE.read_text().replace('/usr/local/bin/sls_mass_notify/sls_release_trust.py',
                    str(root/'recovery-verifier.py'))
                text=text.replace('MCowBQYDK2VwAyEAFMDOgOaBGcaI8d+v0w/NX4RbwGlBsoktNc2V2F8UkUQ=',
                    public.decode().splitlines()[1])
                patched.write_text(text)
                patched.chmod(0o600)
                carrier=root/'carrier';carrier.mkdir(mode=0o700)
                carrier_package=carrier/('slsmassnotifyserver-'+CURRENT_VERSION+'.tgz')
                current={name:(BIN/name).read_bytes() for name in names}
                current['sls_release_trust.py']=verifier.encode()
                with tarfile.open(carrier_package,'w:gz') as archive:
                    for filename,body in current.items():
                        member=tarfile.TarInfo('slsmassnotifyserver/bin/sls_mass_notify/'+filename)
                        member.size=len(body);archive.addfile(member,io.BytesIO(body))
                    body=('<module><rawname>slsmassnotifyserver</rawname><version>'+CURRENT_VERSION+'</version></module>').encode()
                    member=tarfile.TarInfo('slsmassnotifyserver/module.xml');member.size=len(body)
                    archive.addfile(member,io.BytesIO(body))
                carrier_manifest=carrier/'release-manifest.json'
                carrier_manifest.write_text(json.dumps({'schema':1,'version':CURRENT_VERSION,
                    'tag':'v'+CURRENT_VERSION,'package':carrier_package.name,
                    'installer_sha256':hashlib.sha256(patched.read_bytes()).hexdigest(),
                    'package_sha256':hashlib.sha256(carrier_package.read_bytes()).hexdigest()}))
                subprocess.run(['openssl','pkeyutl','-sign','-rawin','-inkey',str(key),'-in',str(carrier_manifest),
                    '-out',str(carrier/'release-manifest.sig')],check=True,capture_output=True)
                for item in carrier.iterdir():item.chmod(0o600)
                carrier_env={**os.environ,'SLS_MASS_NOTIFY_TGZ':str(carrier_package),
                    'SLS_MASS_NOTIFY_SHA256':hashlib.sha256(carrier_package.read_bytes()).hexdigest(),
                    'SLS_MASS_NOTIFY_MANIFEST':str(carrier_manifest),
                    'SLS_MASS_NOTIFY_MANIFEST_SIGNATURE':str(carrier/'release-manifest.sig')}
                prior_evidence={p:p.read_bytes() for p in transaction.rglob('*') if p.is_file()}
                refused=subprocess.run(['bash','-c',recovery,'fixture',str(patched),str(root),str(transaction)],
                    env={**carrier_env,'FIXTURE_REFUSE_GUARD':'1'},capture_output=True,text=True,timeout=10)
                self.assertNotEqual(refused.returncode,0)
                self.assertTrue((root / 'trace').exists(), refused.stdout + refused.stderr)
                self.assertNotIn('old-installer-executed',(root/'trace').read_text())
                for item,body in prior_evidence.items():self.assertEqual(item.read_bytes(),body)
                self.assertTrue(list(transaction.glob('recovery-carrier.*/release-manifest.sig')))
            restored=subprocess.run(['bash','-c',recovery,'fixture',str(patched) if legacy_stage_failure else str(transaction/'installer.sh'),str(root),str(transaction)],
                env=carrier_env if legacy_stage_failure else None,capture_output=True,text=True,timeout=10)
            self.assertEqual(restored.returncode,0,restored.stdout+restored.stderr)
            self.assertEqual(config.read_bytes(),original if legacy_stage_failure else original+permanent)
            self.assertEqual(config.stat().st_mode & 0o777,0o640)
            self.assertFalse((root/'absent-data').exists())
            self.assertEqual(self.module.pending(root/'journal'),[])
            self.assertEqual(self.module.state(transaction)['phase'],'rolled_back')
            if legacy_stage_failure:
                self.assertEqual(self.module.state(transaction)['stage'],'interrupted installation recovery')
                retry=self.module.begin(root/'journal')
                self.assertNotEqual(retry,transaction)
                self.assertEqual(self.module.state(retry)['phase'],'preparing')


if __name__=='__main__': unittest.main()
