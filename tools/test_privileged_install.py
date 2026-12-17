#!/usr/bin/env python3
"""Authenticated root operations against a disposable filesystem and fake services."""
import importlib.util
import fcntl
import threading
import io
import json
import hashlib
import re
import os
import socketserver
import ssl
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / 'slsmassnotifyserver/bin/sls_mass_notify'
def module(name):
    spec = importlib.util.spec_from_file_location(name, BIN / (name + '.py'))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result
TRUST = module('sls_module_trust')
INSTALL = module('sls_privileged_install')

class Services:
    def __init__(self):
        self.cron = b'# independent administrator job\n2 * * * * /root/independent-backup\n'
        self.calls = []
        self.fail = None
    def __call__(self, args, **kwargs):
        self.calls.append((args, kwargs))
        if self.fail and self.fail in args:
            raise INSTALL.InstallError('fixture system operation failed')
        if args == ['/usr/bin/crontab', '-u', 'root', '-l']:
            return subprocess.CompletedProcess(args, 0, self.cron, b'')
        if args == ['/usr/bin/crontab', '-u', 'root', '-']:
            self.cron = kwargs['input']
        return subprocess.CompletedProcess(args, 0, b'', b'')

class PrivilegedInstall(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='sls-root-install-')
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.fs = INSTALL.Files(self.base / 'filesystem')
        self.services = Services()
        self.store = self.base / 'trust'
        self.package = {
            'bin/sls_mass_notify/sls_config_crypto.py': (ROOT / 'slsmassnotifyserver/bin/sls_mass_notify/sls_config_crypto.py').read_bytes(),
            'bin/sls_mass_notify/sls_cron_runner.py': (BIN / 'sls_cron_runner.py').read_bytes(),
            'bin/sls_mass_notify/sls_installer_recovery.py': (BIN / 'sls_installer_recovery.py').read_bytes(),
            'module.xml': b'<module><rawname>slsmassnotifyserver</rawname><version>0.1.5-beta</version></module>',
            'bin/sls_mass_notify_maintenance.sh': b'#!/bin/bash\n# authenticated maintenance\n',
            'bin/sls_mass_notify_update.sh': b'#!/bin/bash\n# authenticated updater\n',
            'bin/sls_mass_notify_install_piper_voices.sh': (BIN.parent/'sls_mass_notify_install_piper_voices.sh').read_bytes(),
            'bin/sign_sls_mass_notify_local_sig.sh': b'#!/bin/bash\n# authenticated signer\n',
            'bin/sls_mass_notify/sls_phone_events.py': b'# authenticated collector\n',
            'bin/sls_mass_notify/sls_voicemail.py': b'# authenticated native voicemail fallback\n',
            'bin/slsconsole': b'#!/usr/bin/python3 -I\n# authenticated console\n',
            'bin/sls_mass_notify/sls_console.py': b'# authenticated runtime controller\n',
            'bin/sls_mass_notify/sls_runtime_state.php': b'<?php /* authenticated admission */',
            'bin/sls_mass_notify/sls_privileged_install.py': b'# authenticated helper\n',
            'bin/sls_mass_notify/sls_module_trust.py': b'# authenticated trust\n',
            'api/sipnotify/index.php': b'<?php /* authenticated API */',
            'api/sls-mass-notify/index.php': b'<?php /* authenticated API */',
            'api/sls-mass-notify/.htaccess': b'Options -Indexes\n',
            'api/sls-mass-notify/sms/Service.php': b'<?php require __DIR__."/vendor/provider/Validator.php";',
            'api/sls-mass-notify/sms/vendor/provider/Validator.php': b'<?php echo "nested API readable";',
            'bin/sls_mass_notify/package/helpers/reader.py': b'# approved nested runtime\n',
            'assets/css/sls.css': b'/* approved CSS */',
            'sounds/tones/default.wav': b'RIFF approved fixture bytes',
        }
        private = self.base / 'key.pem'
        subprocess.run(['/usr/bin/openssl', 'genpkey', '-algorithm', 'ED25519', '-out', str(private)], check=True, capture_output=True)
        public = subprocess.run(['/usr/bin/openssl', 'pkey', '-in', str(private), '-pubout'], check=True, capture_output=True).stdout
        patch = mock.patch.object(TRUST, 'PUBLIC_KEY', public)
        patch.start(); self.addCleanup(patch.stop)
        archive = self.base / 'slsmassnotifyserver-0.1.5-beta.tgz'
        with tarfile.open(archive, 'w:gz') as output:
            for name, body in self.package.items():
                info = tarfile.TarInfo('slsmassnotifyserver/' + name)
                info.size = len(body)
                output.addfile(info, io.BytesIO(body))
        manifest = self.base / 'manifest.json'
        manifest.write_text(json.dumps({'schema':1, 'version':'0.1.5-beta', 'tag':'slsmassnotifyserver-0.1.5-beta', 'package': archive.name, 'package_sha256':TRUST.digest(archive.read_bytes())}))
        signature = self.base / 'manifest.sig'
        subprocess.run(['/usr/bin/openssl','pkeyutl','-sign','-rawin','-inkey',str(private),'-in',str(manifest),'-out',str(signature)],check=True,capture_output=True)
        TRUST.enroll_sls(self.store, archive, manifest, signature)
        self.fs.mkdir(INSTALL.DATA, 0o750, user=True)
        self.configuration = b'{"log_retention_days":30,"paging_pin":"5432","schedule":"preserved"}\n'
        self.fs.write(INSTALL.CONFIG, self.configuration, 0o640, user=True)
        self.action = self.new_action()
    def new_action(self):
        return INSTALL.PrivilegedInstall(TRUST, self.store, files=self.fs, run=self.services,
            cron_lock=lambda accounts:__import__('contextlib').nullcontext())
    def bind_mount(self, source, target):
        subprocess.run(['/usr/bin/mount','--bind',str(source),str(target)],check=True,capture_output=True,text=True)
        self.addCleanup(subprocess.run,['/usr/bin/umount',str(target)],check=False,capture_output=True,text=True)
    def test_timezone_applies_only_a_verified_configured_iana_name(self):
        self.action.prepare(); self.services.calls.clear()
        config=json.loads(self.configuration);config['pbx_timezone']='America/Chicago'
        self.fs.write(INSTALL.CONFIG,json.dumps(config).encode(),0o640,user=True)
        self.action.timezone()
        self.assertEqual([call[0] for call in self.services.calls],[['/usr/bin/timedatectl','set-timezone','America/Chicago']])
        for value in ('../etc/passwd','America/Chicago; touch /tmp/unsafe','',None,True):
            config['pbx_timezone']=value;self.fs.write(INSTALL.CONFIG,json.dumps(config).encode(),0o640,user=True)
            self.services.calls.clear()
            with self.assertRaises(INSTALL.InstallError):self.action.timezone()
            self.assertEqual(self.services.calls,[])
    def test_timezone_rejects_untrusted_runtime_and_unsafe_config(self):
        self.action.prepare();self.services.calls.clear()
        config=json.loads(self.configuration);config['pbx_timezone']='America/Chicago'
        self.fs.write(INSTALL.CONFIG,json.dumps(config).encode(),0o666,user=True)
        with self.assertRaises(INSTALL.InstallError):self.action.timezone()
        self.assertEqual(self.services.calls,[])
    def test_missing_english_sound_directory_is_usable_by_module_activation(self):
        # A newly provisioned PBX can have custom recordings but no English pack.
        sounds = '/var/lib/asterisk/sounds'
        self.fs.mkdir(sounds, 0o775, user=True)
        self.fs.mkdir(sounds + '/custom', 0o775, user=True)
        self.assertFalse(self.fs.path(sounds + '/en').exists())
        self.action.prepare()
        for name in ('/en', '/en/custom'):
            info = self.fs.path(sounds + name).stat()
            self.assertEqual((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)),
                             (self.fs.account.pw_uid, self.fs.account.pw_gid, 0o755))
        # The PHP activation step runs under the Asterisk account and must be
        # able to set the directory mode without a privileged module hook.
        self.assertTrue(self.fs.path(sounds + '/en/SLS_Mass_Notifications_Plugin').is_symlink())

    def test_language_creation_changes_only_a_new_leaf(self):
        for name in ('/usr/local/bin/helper', '/etc/example'):
            with self.assertRaises(INSTALL.InstallError):
                self.fs.directory(name, create=True, own_new_leaf=True)
            self.assertFalse(self.fs.path(name).exists())
        sounds = '/var/lib/asterisk/sounds'
        self.fs.mkdir(sounds, 0o755)
        lang = self.fs.path(sounds + '/en')
        lang.mkdir(mode=0o755)
        before = lang.stat()
        self.action.prepare()
        after = lang.stat()
        self.assertEqual((before.st_uid, before.st_gid, before.st_mode, before.st_ino),
                         (after.st_uid, after.st_gid, after.st_mode, after.st_ino))
        self.assertEqual(self.fs.path(sounds).stat().st_uid, 0)

    def test_prepare_preserves_existing_language_directory_and_other_recordings(self):
        sounds = '/var/lib/asterisk/sounds'
        self.fs.mkdir(sounds, 0o775, user=True)
        self.fs.mkdir(sounds + '/en', 0o750, user=True)
        self.fs.write(sounds + '/en/site.wav', b'local recording', 0o640, user=True)
        paths = [self.fs.path(sounds + tail) for tail in ('', '/en', '/en/site.wav')]
        def identities():
            return [(s.st_ino, s.st_mode, s.st_uid, s.st_gid) for s in (p.stat() for p in paths)]
        before = identities()
        self.action.prepare()
        self.action.prepare()
        self.assertEqual(identities(), before)
        self.assertEqual(paths[-1].read_bytes(), b'local recording')

    def test_prepare_preserves_state_and_uses_only_authenticated_source(self):
        media = INSTALL.WEB + '/sls_mass_notify'
        self.fs.mkdir(media, 0o775, user=True)
        self.fs.write(media + '/retained-image.png', b'prior generated image', 0o664, user=True)
        prior_image = self.fs.path(media + '/retained-image.png').stat()
        self.fs.write(INSTALL.DATA + '/history.json', b'prior delivery receipts', 0o600)
        self.fs.write(INSTALL.WEB + '/admin/modules/slsmassnotifyserver/bin/evil.sh', b'never execute web code', 0o755, user=True)
        self.fs.write(INSTALL.DATA + '/sounds/tones/default.wav', b'administrator custom audio', 0o644, user=True)
        self.fs.mkdir(INSTALL.RUNTIME + '/piper', 0o755)
        self.fs.write(INSTALL.RUNTIME + '/piper/installed', b'preserved dependency', 0o644)
        self.action.prepare()
        self.assertEqual(stat.S_IMODE(self.fs.path(media).stat().st_mode), 0o755)
        image = self.fs.path(media + '/retained-image.png')
        self.assertEqual((image.stat().st_ino, stat.S_IMODE(image.stat().st_mode), image.read_bytes()),
                         (prior_image.st_ino, 0o644, b'prior generated image'))
        self.assertEqual(self.fs.read(INSTALL.CONFIG), self.configuration)
        self.assertEqual(self.fs.read(INSTALL.DATA + '/history.json'), b'prior delivery receipts')
        self.assertEqual(self.fs.metadata(INSTALL.DATA + '/history.json').st_uid, self.fs.account.pw_uid)
        self.assertEqual(self.fs.read(INSTALL.DATA + '/sounds/tones/default.wav'), b'administrator custom audio')
        self.assertEqual(self.fs.read(INSTALL.RUNTIME + '/piper/installed'), b'preserved dependency')
        self.assertEqual(self.fs.read(INSTALL.RUNTIME + '/sls_mass_notify_update.sh'), self.package['bin/sls_mass_notify_update.sh'])
        self.assertIn(b'/root/independent-backup', self.services.cron)
        before = self.services.cron
        self.action.prepare()
        self.assertEqual(self.services.cron, before)
        self.assertTrue(all(call[0][0] == '/usr/bin/crontab' for call in self.services.calls))
    def test_secure_tree_allows_a_committed_collector_temporary_to_disappear(self):
        atomic = module('sls_atomic_json')
        data = self.fs.path(INSTALL.DATA)
        cache = data / 'phone-collector-display.json'
        with atomic.locked_json(cache, maximum=1024, runtime_owner=True) as state:
            state['counter'] = 0
        ready, finish = threading.Event(), threading.Event()
        errors = []
        actual_replace, actual_listdir = os.replace, os.listdir
        def paused_replace(*args, **kwargs):
            ready.set()
            if not finish.wait(3): raise RuntimeError('Fixture commit was not released')
            return actual_replace(*args, **kwargs)
        def writer():
            try:
                with atomic.locked_json(cache, maximum=1024, runtime_owner=True) as state:
                    state['counter'] = 1
            except BaseException as error: errors.append(error)
        def captured_names(fd):
            names = actual_listdir(fd)
            if os.fstat(fd).st_ino == data.stat().st_ino and any(name.startswith('.phone-collector-display.json.') for name in names):
                finish.set(); thread.join(3)
                self.assertFalse(thread.is_alive())
            return names
        with mock.patch.object(atomic.os, 'replace', side_effect=paused_replace):
            thread = threading.Thread(target=writer); thread.start()
            try:
                self.assertTrue(ready.wait(3))
                with mock.patch.object(INSTALL.os, 'listdir', side_effect=captured_names):
                    self.fs.secure_tree(INSTALL.DATA)
            finally:
                finish.set(); thread.join(3)
        self.assertEqual(errors, [])
        self.assertEqual(json.loads(cache.read_bytes()), {'counter': 1})

    def test_secure_tree_coordinates_with_a_live_collector_writer(self):
        atomic = module('sls_atomic_json')
        cache = self.fs.path(INSTALL.DATA) / 'phone-collector-heartbeat.json'
        with atomic.locked_json(cache, maximum=1024, runtime_owner=True) as state:
            state['counter'] = 0
        ready, finish = threading.Event(), threading.Event(); errors = []
        actual_flock = fcntl.flock
        def writer():
            try:
                with atomic.locked_json(cache, maximum=1024, runtime_owner=True) as state:
                    state['counter'] = 1; ready.set()
                    if not finish.wait(4): raise RuntimeError('Fixture writer was not released')
            except BaseException as error: errors.append(error)
        def observed_flock(fd, operation):
            if threading.current_thread() is threading.main_thread() and operation & fcntl.LOCK_EX:
                finish.set()
            return actual_flock(fd, operation)
        thread = threading.Thread(target=writer); thread.start()
        try:
            self.assertTrue(ready.wait(3))
            with mock.patch.object(fcntl, 'flock', side_effect=observed_flock):
                self.fs.secure_tree(INSTALL.DATA)
        finally:
            finish.set(); thread.join(3)
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [], 'Permission repair invalidated the collector transaction')
        self.assertEqual(json.loads(cache.read_bytes()), {'counter': 1})

    def test_correct_state_permissions_leave_metadata_unchanged(self):
        self.fs.write(INSTALL.DATA + '/history.json', b'unchanged closed history', 0o640, user=True)
        path = self.fs.path(INSTALL.DATA + '/history.json'); before = path.stat()
        self.fs.secure_tree(INSTALL.DATA)
        after = path.stat()
        self.assertEqual((before.st_ino,before.st_mtime_ns,before.st_ctime_ns),
                         (after.st_ino,after.st_mtime_ns,after.st_ctime_ns))
        self.assertEqual(path.read_bytes(), b'unchanged closed history')

    def test_collector_temporary_names_never_adopt_existing_unsafe_files(self):
        for kind in ('symlink', 'hardlink', 'fifo'):
            with self.subTest(kind=kind):
                data = self.fs.path(INSTALL.DATA)
                lock = data / 'phone-collector-display.json.lock'
                self.fs.write(INSTALL.DATA + '/' + lock.name, b'SLS_JSON_V1\n', 0o640, user=True)
                victim = self.base / ('victim-' + kind); victim.write_bytes(b'untouched'); victim.chmod(0o600)
                temporary = data / ('.phone-collector-display.json.' + 'a'*32 + '.tmp')
                if kind == 'symlink': temporary.symlink_to(victim)
                elif kind == 'hardlink': os.link(victim, temporary)
                else: os.mkfifo(temporary)
                try:
                    with self.assertRaises((INSTALL.InstallError,OSError)):
                        self.fs.secure_tree(INSTALL.DATA)
                    self.assertEqual(victim.read_bytes(), b'untouched')
                    self.assertEqual(victim.stat().st_mode & 0o777, 0o600)
                finally: temporary.unlink()

    def test_collector_files_require_their_original_valid_mutex(self):
        data = self.fs.path(INSTALL.DATA)
        cache = data / 'phone-collector-display.json'
        self.fs.write(INSTALL.DATA + '/' + cache.name, b'{"schema":1}', 0o640, user=True)
        original = cache.stat()
        with self.assertRaisesRegex(INSTALL.InstallError, 'permanent mutex'):
            self.fs.secure_tree(INSTALL.DATA)
        lock = cache.with_name(cache.name + '.lock')
        for marker in (b'INVALID', b'SLS_JSON_V1\nextra'):
            self.fs.write(INSTALL.DATA + '/' + lock.name, marker, 0o640, user=True)
            with self.assertRaises(INSTALL.InstallError):
                self.fs.secure_tree(INSTALL.DATA)
            self.assertEqual(cache.stat().st_ctime_ns, original.st_ctime_ns)
        lock.unlink(); lock.symlink_to(cache)
        with self.assertRaises(OSError):
            self.fs.secure_tree(INSTALL.DATA)
        self.assertEqual(cache.stat().st_ctime_ns, original.st_ctime_ns)

    def test_phone_history_marker_uses_the_ledger_writer_mutex(self):
        marker = INSTALL.DATA + '/.phone-admission-required'
        lock = INSTALL.DATA + '/phone-admission.lock'
        self.fs.write(marker, b'SLS_PHONE_ADMISSION_V1\n', 0o600, user=True)
        self.fs.write(lock, b'', 0o640, user=True)
        with self.fs.path(lock).open('rb') as writer:
            fcntl.flock(writer, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with mock.patch.object(INSTALL.os, 'listdir', return_value=['.phone-admission-required']), \
                    mock.patch.object(INSTALL.time, 'monotonic', side_effect=[0, 6]):
                with self.assertRaisesRegex(INSTALL.InstallError, 'remained busy'):
                    self.fs.secure_tree(INSTALL.DATA)
            self.assertEqual(stat.S_IMODE(self.fs.path(marker).stat().st_mode), 0o600)

    def test_busy_collector_mutex_fails_without_touching_its_writer(self):
        path = INSTALL.DATA + '/phone-collector-display.json.lock'
        self.fs.write(path, b'SLS_JSON_V1\n', 0o640, user=True)
        mutex = self.fs.path(path)
        with mutex.open('rb') as writer:
            fcntl.flock(writer, fcntl.LOCK_EX | fcntl.LOCK_NB)
            before = mutex.stat()
            with mock.patch.object(INSTALL.time, 'monotonic', side_effect=[0, 6]):
                with self.assertRaisesRegex(INSTALL.InstallError, 'remained busy'):
                    self.fs.secure_tree(INSTALL.DATA)
            self.assertEqual(mutex.stat().st_ctime_ns, before.st_ctime_ns)

    def test_public_tree_does_not_accept_collector_temporary_disappearance(self):
        target = INSTALL.WEB + '/sls_mass_notify'
        self.fs.mkdir(target, 0o755, user=True)
        temporary = self.fs.path(target) / ('.phone-collector-display.json.' + 'f'*32 + '.tmp')
        temporary.write_bytes(b'private fixture')
        actual_listdir = os.listdir
        def disappeared(fd):
            names = actual_listdir(fd)
            if temporary.name in names: temporary.unlink()
            return names
        with mock.patch.object(INSTALL.os, 'listdir', side_effect=disappeared):
            with self.assertRaises(FileNotFoundError): self.fs.secure_tree(target, public=True)

    def test_native_restore_staging_inherits_service_group_after_root_fwconsole_drops_uid(self):
        self.action.prepare()
        data = self.fs.path(INSTALL.DATA)
        stage = data / '.sll-native-restore'
        account = self.fs.account
        self.assertTrue(stage.is_dir(), 'missing protected staging for the native FreePBX restore principal')
        def check_mode_and_owner():
            metadata = stage.lstat()
            self.assertEqual((stat.S_IMODE(metadata.st_mode), metadata.st_uid, metadata.st_gid),
                             (0o2700, account.pw_uid, account.pw_gid))
            self.assertEqual(stat.S_IMODE(data.stat().st_mode), 0o750)
        check_mode_and_owner()
        # Use a directory fd so the fixture's private ancestors need not be exposed.
        stage_fd = os.open(stage, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            alternate_group = 0 if account.pw_gid != 0 else 65534
            command = [sys.executable, '-I', '-c',
                       'import os,sys; fd=int(sys.argv[1]); os.mkdir("transaction",0o700,dir_fd=fd); '
                       'tx=os.open("transaction",os.O_RDONLY|os.O_DIRECTORY,dir_fd=fd); '
                       'f=os.open("marker",os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600,dir_fd=tx); '
                       'os.write(f,b"private restore evidence"); os.close(f)', str(stage_fd)]
            subprocess.run(command, user=account.pw_uid, group=alternate_group, extra_groups=[],
                           pass_fds=[stage_fd], check=True)
        finally:
            os.close(stage_fd)
        marker = stage / 'transaction' / 'marker'
        self.assertEqual((marker.stat().st_uid, marker.stat().st_gid), (account.pw_uid, account.pw_gid))
        before = (marker.stat().st_ino, marker.stat().st_ctime_ns, marker.read_bytes())
        self.action.prepare()
        check_mode_and_owner()
        self.assertEqual((marker.stat().st_ino, marker.stat().st_ctime_ns, marker.read_bytes()), before)

    def test_native_restore_staging_rejects_unrelated_mount_before_changing_permissions(self):
        stage = self.fs.path(INSTALL.DATA) / '.sll-native-restore'
        stage.mkdir(mode=0o700)
        outside = self.base / 'independent'
        outside.mkdir(mode=0o755)
        before = outside.stat()
        self.bind_mount(outside, stage)
        with self.assertRaises(INSTALL.InstallError):
            self.action.prepare()
        after = outside.stat()
        self.assertEqual((before.st_uid, before.st_gid, before.st_mode),
                         (after.st_uid, after.st_gid, after.st_mode))

    def test_event_recovery_evidence_stays_private_during_state_repair(self):
        self.fs.mkdir(INSTALL.DATA + '/event-log-recovery', 0o700, user=True)
        self.fs.write(INSTALL.DATA + '/event-log-recovery/original.backup', b'preserved evidence', 0o600, user=True)
        self.fs.secure_tree(INSTALL.DATA)
        directory = self.fs.path(INSTALL.DATA + '/event-log-recovery')
        self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
        self.assertEqual((directory / 'original.backup').stat().st_mode & 0o777, 0o600)
        self.assertEqual((directory / 'original.backup').read_bytes(), b'preserved evidence')
        self.fs.mkdir(INSTALL.DATA + '/sms', 0o700, user=True)
        self.fs.write(INSTALL.DATA + '/sms/deliveries.sqlite', b'fixture opaque state', 0o600, user=True)
        self.fs.secure_tree(INSTALL.DATA)
        self.assertEqual(stat.S_IMODE(self.fs.path(INSTALL.DATA + '/sms').stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.fs.path(INSTALL.DATA + '/sms/deliveries.sqlite').stat().st_mode), 0o600)
        for folder in ('recovery-archives', '.freepbx-restore-stage-fixture'):
            self.fs.mkdir(INSTALL.DATA + '/' + folder, 0o700, user=True)
            self.fs.write(INSTALL.DATA + '/' + folder + '/evidence', b'recovery material', 0o600, user=True)
            self.fs.secure_tree(INSTALL.DATA)
            self.assertEqual(stat.S_IMODE(self.fs.path(INSTALL.DATA + '/' + folder).stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(self.fs.path(INSTALL.DATA + '/' + folder + '/evidence').stat().st_mode), 0o600)

    def test_recorded_voicemail_remains_private_and_unchanged_after_repair(self):
        directory = INSTALL.DATA + '/sounds/voicemail'
        self.fs.mkdir(directory, 0o700, user=True)
        for name in ('b' * 32 + '.wav', 'b' * 32 + '.json', 'recording-reserve.lock'):
            self.fs.write(directory + '/' + name, b'private recording evidence', 0o600, user=True)
        self.fs.secure_tree(INSTALL.DATA)
        self.assertEqual(stat.S_IMODE(self.fs.path(directory).stat().st_mode), 0o700)
        for name in ('b' * 32 + '.wav', 'b' * 32 + '.json', 'recording-reserve.lock'):
            path = self.fs.path(directory + '/' + name)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(path.read_bytes(), b'private recording evidence')

    def test_enterprise_private_ledgers_survive_upgrade_permission_repair(self):
        for folder in ('enterprise-state', 'control-idempotency', 'enterprise-operations',
                       'enterprise-integrations', 'enterprise-cluster', 'enterprise-floorplans'):
            self.fs.mkdir(INSTALL.DATA+'/'+folder,0o700,user=True)
            self.fs.mkdir(INSTALL.DATA+'/'+folder+'/archive',0o700,user=True)
            self.fs.write(INSTALL.DATA+'/'+folder+'/archive/history.json',b'preserved ledger',0o600,user=True)
            self.fs.write(INSTALL.DATA+'/'+folder+'/archive/.archive-required',b'preserved fence',0o600,user=True)
        markers=('.enterprise-state-required','.control-idempotency-required','.enterprise-operations-required',
                 '.enterprise-integrations-required','.enterprise-cluster-required.json','.incident-replay-required','.audit-separation-required')
        for name in markers:self.fs.write(INSTALL.DATA+'/'+name,b'preserved parent fence',0o600,user=True)
        self.fs.secure_tree(INSTALL.DATA)
        for folder in ('enterprise-state', 'control-idempotency', 'enterprise-operations',
                       'enterprise-integrations', 'enterprise-cluster', 'enterprise-floorplans'):
            path=self.fs.path(INSTALL.DATA+'/'+folder)
            for directory in (path,path/'archive'):self.assertEqual(stat.S_IMODE(directory.stat().st_mode),0o700)
            for name in ('history.json','.archive-required'):
                child=path/'archive'/name
                self.assertEqual(stat.S_IMODE(child.stat().st_mode),0o600)
                self.assertEqual(child.stat().st_uid,self.fs.account.pw_uid)
            self.assertEqual((path/'archive/history.json').read_bytes(),b'preserved ledger')
        for name in markers:
            path=self.fs.path(INSTALL.DATA+'/'+name)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o600)
            self.assertEqual(path.read_bytes(),b'preserved parent fence')

    def test_incident_archive_and_admission_fences_remain_private_after_upgrade(self):
        self.fs.mkdir(INSTALL.DATA+'/incidents',0o750,user=True)
        self.fs.mkdir(INSTALL.DATA+'/incidents/archive',0o700,user=True)
        files={'incidents/archive/reports.sqlite':b'SQLite format 3\x00preserved report',
               'incidents/archive/reports.sqlite-journal':b'preserved SQLite recovery',
               'incidents/archive/initialized':b'SLS_INCIDENT_ARCHIVE_V1\n',
               'incidents/archive/storage.lock':b'',
               'incidents/admission.lock':b'',
               'incidents/.archive-required':b'SLS_INCIDENT_ARCHIVE_V1\n'}
        for name,body in files.items():self.fs.write(INSTALL.DATA+'/'+name,body,0o600,user=True)
        self.fs.write(INSTALL.DATA+'/incidents/ordinary.json',b'operational history',0o640,user=True)
        self.fs.secure_tree(INSTALL.DATA)
        self.assertEqual(stat.S_IMODE(self.fs.path(INSTALL.DATA+'/incidents/archive').stat().st_mode),0o700)
        self.assertEqual(stat.S_IMODE(self.fs.path(INSTALL.DATA+'/incidents').stat().st_mode),0o755)
        for name,body in files.items():
            path=self.fs.path(INSTALL.DATA+'/'+name)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o600,name)
            self.assertEqual(path.stat().st_uid,self.fs.account.pw_uid,name)
            self.assertEqual(path.read_bytes(),body,name)
        self.assertEqual(stat.S_IMODE(self.fs.path(INSTALL.DATA+'/incidents/ordinary.json').stat().st_mode),0o640)

    def test_nested_api_directories_are_traversable_under_restrictive_umask(self):
        # Apache's existing document-root ancestors belong to the platform.
        for path in ('/', '/var', '/var/www', '/var/www/html'):
            self.fs.mkdir(path, 0o755)
        self.fs.mkdir(INSTALL.WEB+'/independent-private-app',0o750)
        previous = os.umask(0o077)
        try:
            self.action.prepare()
            self.assertEqual(stat.S_IMODE(self.fs.path(INSTALL.WEB+'/api').stat().st_mode),0o755)
            self.assertEqual(stat.S_IMODE(self.fs.path(INSTALL.WEB+'/independent-private-app').stat().st_mode),0o750)
            for path, user in self.action.copy_directories():
                metadata = self.fs.path(path).stat()
                self.assertEqual(stat.S_IMODE(metadata.st_mode), 0o755, path)
                self.assertEqual(metadata.st_uid, self.fs.account.pw_uid if user else 0, path)
            # Reproduce the old installer state and prove repair handles it.
            directory = self.fs.path(INSTALL.WEB + '/api/sls-mass-notify/sms/vendor')
            os.chown(directory, 0, 0); os.chmod(directory, 0o750)
            self.action.prepare()
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o755)
            self.assertEqual(directory.stat().st_uid, self.fs.account.pw_uid)
            self.assertEqual(stat.S_IMODE(self.fs.path(INSTALL.DATA).stat().st_mode), 0o750)
            self.assertEqual(stat.S_IMODE(self.fs.path(INSTALL.CONFIG).stat().st_mode), 0o640)
            if os.geteuid() == 0:
                # Only disposable fixture parents become traversable. Execute
                # the installed nested PHP include as the real service account.
                for parent in [self.base, self.fs.prefix]: os.chmod(parent, 0o755)
                result = subprocess.run(['/usr/sbin/runuser', '-u', self.fs.account.pw_name, '--',
                    '/usr/bin/php', str(self.fs.path(INSTALL.WEB + '/api/sls-mass-notify/sms/Service.php'))],
                    capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, 'nested API readable')
        finally:
            os.umask(previous)

    def test_changed_or_extra_generation_code_fails_before_destinations(self):
        _, generation = TRUST.load(self.store, 'slsmassnotifyserver')
        path = generation / 'module/bin/extra.sh'
        path.write_bytes(b'unapproved')
        with self.assertRaisesRegex(INSTALL.InstallError, 'additional code'): self.new_action()
        self.assertFalse(self.fs.path(INSTALL.RUNTIME).exists())
        path.unlink()
        path = generation / 'module/bin/sls_mass_notify_update.sh'
        path.write_bytes(b'altered')
        with self.assertRaisesRegex(INSTALL.InstallError, 'changed'): self.new_action()
        self.assertEqual(self.services.calls, [])
    def test_known_legacy_aliases_removed_without_following_targets(self):
        self.fs.mkdir(INSTALL.DATA + '/links', 0o750, user=True)
        links = self.fs.path(INSTALL.DATA + '/links')
        victim = self.base / 'unrelated-target'
        victim.write_bytes(b'preserve unrelated bytes'); victim.chmod(0o600)
        (links / 'mass-notify-api').symlink_to(victim)
        (links / 'administrator-note').write_bytes(b'preserved note')
        self.action.prepare()
        self.assertFalse((links / 'mass-notify-api').is_symlink())
        self.assertEqual(victim.read_bytes(), b'preserve unrelated bytes')
        self.assertEqual(stat.S_IMODE(victim.stat().st_mode), 0o600)
        self.assertEqual((links / 'administrator-note').read_bytes(), b'preserved note')
        (links / 'unknown-link').symlink_to(victim)
        with self.assertRaisesRegex(INSTALL.InstallError, 'unsafe SLL state entry'):
            self.action.prepare()
        self.assertTrue((links / 'unknown-link').is_symlink())
    def test_unsafe_existing_file_types_do_not_touch_link_victim(self):
        for kind in ('symlink','hardlink','fifo'):
            with self.subTest(kind=kind):
                victim = self.base / ('victim-' + kind)
                victim.write_bytes(b'preserve victim'); victim.chmod(0o600)
                target = self.fs.path(INSTALL.RUNTIME + '/sls_mass_notify_update.sh')
                target.parent.mkdir(parents=True, exist_ok=True)
                if kind == 'symlink': target.symlink_to(victim)
                elif kind == 'hardlink': os.link(victim,target)
                else: os.mkfifo(target)
                with self.assertRaises((INSTALL.InstallError,OSError)): self.action.prepare()
                self.assertEqual(victim.read_bytes(),b'preserve victim')
                self.assertEqual(stat.S_IMODE(victim.stat().st_mode),0o600)
                target.unlink()
    def test_parent_symlink_cannot_redirect_root_install(self):
        target = self.fs.path('/usr/local/bin')
        target.parent.mkdir(parents=True)
        elsewhere = self.base / 'elsewhere'; elsewhere.mkdir()
        target.symlink_to(elsewhere)
        with self.assertRaises(OSError): self.action.prepare()
        self.assertEqual(list(elsewhere.iterdir()),[])
    def test_state_hardlink_never_changes_outside_owner_or_permissions(self):
        victim = self.base / 'victim'; victim.write_bytes(b'private'); victim.chmod(0o600)
        path = self.fs.path(INSTALL.DATA + '/receipt.json'); os.link(victim,path)
        with self.assertRaisesRegex(INSTALL.InstallError,'unsafe SLL state'): self.action.prepare()
        self.assertEqual(victim.stat().st_uid,0)
        self.assertEqual(stat.S_IMODE(victim.stat().st_mode),0o600)
    def test_state_permission_repair_rejects_nested_bind_mount_before_mutation(self):
        outside=self.base/'outside-state';outside.mkdir(mode=0o700)
        sentinel=outside/'private';sentinel.write_bytes(b'preserved external state');sentinel.chmod(0o600)
        target=self.fs.path(INSTALL.DATA+'/mounted-state');target.mkdir(mode=0o750)
        before=(outside.stat().st_uid,outside.stat().st_gid,stat.S_IMODE(outside.stat().st_mode),
                sentinel.stat().st_uid,sentinel.stat().st_gid,stat.S_IMODE(sentinel.stat().st_mode),sentinel.read_bytes())
        self.bind_mount(outside,target)
        with self.assertRaisesRegex(INSTALL.InstallError,'mount boundary'):
            self.fs.secure_tree(INSTALL.DATA)
        after=(outside.stat().st_uid,outside.stat().st_gid,stat.S_IMODE(outside.stat().st_mode),
               sentinel.stat().st_uid,sentinel.stat().st_gid,stat.S_IMODE(sentinel.stat().st_mode),sentinel.read_bytes())
        self.assertEqual(after,before)
    def test_runtime_prune_rejects_nested_bind_mount_before_deletion(self):
        self.fs.mkdir(INSTALL.RUNTIME,0o755)
        outside=self.base/'outside-runtime';outside.mkdir(mode=0o700)
        sentinel=outside/'preserved';sentinel.write_bytes(b'preserved external runtime');sentinel.chmod(0o600)
        target=self.fs.path(INSTALL.RUNTIME+'/mounted-runtime');target.mkdir(mode=0o755)
        before=(sentinel.stat().st_uid,stat.S_IMODE(sentinel.stat().st_mode),sentinel.read_bytes())
        self.bind_mount(outside,target)
        with self.assertRaisesRegex(INSTALL.InstallError,'mount boundary'):
            self.fs.prune(INSTALL.RUNTIME,set())
        self.assertTrue(sentinel.exists())
        self.assertEqual((sentinel.stat().st_uid,stat.S_IMODE(sentinel.stat().st_mode),sentinel.read_bytes()),before)
    def test_unrelated_service_configuration_is_not_overwritten(self):
        for path in (INSTALL.SERVICE_PATH,INSTALL.APACHE_PATH,INSTALL.LOGROTATE_PATH):
            self.fs.write(path,b'administrator unrelated content',0o644)
            with self.assertRaisesRegex(INSTALL.InstallError,'unrelated'): self.action.prepare()
            self.assertEqual(self.fs.read(path),b'administrator unrelated content')
            self.fs.path(path).unlink()
    def test_selected_admin_ui_persists_through_repair_and_mode_switches(self):
        asset = ROOT / 'tools/sll-admin.html'
        optional = self.fs.path('/etc/sls-mass-notify/admin-ui.html')
        for mode, expected in (('dedicated', INSTALL.DEDICATED_APACHE), ('both', INSTALL.BOTH_APACHE),
                               ('freepbx', INSTALL.APACHE.encode())):
            self.action.admin_ui = mode
            self.action.prepare(admin_ui_asset=asset if mode != 'freepbx' else None)
            self.assertEqual(self.fs.read(INSTALL.APACHE_PATH), expected)
            self.assertEqual(self.new_action().apache_body(), expected)
            self.assertTrue(INSTALL.reviewed_apache_configuration(expected))
            self.assertFalse(INSTALL.reviewed_apache_configuration(expected + b'# local edit\n'))
            self.new_action().prepare()
            self.assertEqual(optional.exists(), mode != 'freepbx')
            if optional.exists():
                self.assertEqual(optional.read_bytes(), asset.read_bytes())
                self.assertEqual((optional.stat().st_uid, optional.stat().st_gid, stat.S_IMODE(optional.stat().st_mode)), (0,0,0o644))

    def test_signed_update_can_replace_or_remove_a_reviewed_prior_page_but_never_activate_it(self):
        fresh = ROOT / 'tools/sll-admin.html'
        old = b'previous approved view'
        prior = (hashlib.sha256(old).hexdigest(),)
        self.action.admin_ui = 'both'
        self.action.prepare(admin_ui_asset=fresh)
        page = self.fs.path(INSTALL.ADMIN_UI_PATH)
        with mock.patch.object(self.action.recovery, 'PREVIOUS_ADMIN_UI_SHA256', prior, create=True):
            page.write_bytes(old)
            with self.assertRaises(INSTALL.InstallError):
                self.action.verify_admin_page()
            with self.assertRaises(INSTALL.InstallError):
                self.action.prepare()
            with self.assertRaises(INSTALL.InstallError):
                self.action.prepare(admin_ui_asset=page)
            self.assertEqual(page.read_bytes(), old)
            self.action.prepare(admin_ui_asset=fresh)
            self.action.verify_admin_page()
            self.assertEqual(page.read_bytes(), fresh.read_bytes())
            page.write_bytes(old)
            self.action.admin_ui = 'freepbx'
            self.action.prepare()
            self.assertFalse(page.exists())

    def test_wrong_or_missing_optional_page_stops_before_interface_or_service_changes(self):
        self.action.admin_ui = 'both'
        modified = self.base / 'changed.html'
        modified.write_bytes(b'unrelated')
        for asset in (None, modified):
            with self.assertRaises(INSTALL.InstallError):
                self.action.prepare(admin_ui_asset=asset)
            self.assertFalse(self.fs.path(INSTALL.APACHE_PATH).exists())
        self.action.prepare(admin_ui_asset=ROOT / 'tools/sll-admin.html')
        optional = self.fs.path('/etc/sls-mass-notify/admin-ui.html')
        optional.write_bytes(b'admin change')
        with self.assertRaises(INSTALL.InstallError):
            self.action.activate()
        self.action.admin_ui = 'freepbx'
        with self.assertRaises(INSTALL.InstallError):
            self.action.prepare()
        self.assertEqual(optional.read_bytes(), b'admin change')
        self.assertEqual(self.fs.read(INSTALL.APACHE_PATH), INSTALL.BOTH_APACHE)

    def test_preparation_preserves_independent_edit_to_generated_apache_file(self):
        edited=INSTALL.APACHE.encode()+b'\n# local administrator note\n'
        self.fs.write(INSTALL.APACHE_PATH,edited,0o644)
        with self.assertRaisesRegex(INSTALL.InstallError,'configuration'):
            self.action.prepare()
        self.assertEqual(self.fs.read(INSTALL.APACHE_PATH),edited)

    def test_prefix_preserving_unit_and_rotation_edits_stop_before_prepare(self):
        for path,body in ((INSTALL.SERVICE_PATH,INSTALL.UNIT.encode()),
                          (INSTALL.LOGROTATE_PATH,self.action.rotation())):
            with self.subTest(path=path):
                edited=body+b'# administrator-owned change\n'
                self.fs.write(path,edited,0o644)
                with self.assertRaisesRegex(INSTALL.InstallError,'independently edited'):
                    self.action.prepare()
                self.assertEqual(self.fs.read(path),edited)
                self.fs.path(path).unlink()

    def test_known_unit_appearing_after_transaction_preparation_is_preserved(self):
        private=self.base/'configuration-race'
        private.mkdir(mode=0o700)
        command=lambda args,check=True:'LoadState=not-found\nUnitFileState=not-found\nActiveState=inactive'
        helper=self.action.recovery.Recovery(private/'static',self.fs.prefix,cron=lambda body=None:b'',
                                             user_cron=lambda body=None:b'',command=command,
                                             cron_lock=lambda accounts:__import__('contextlib').nullcontext())
        helper.snapshot_create()
        write=self.fs.write
        def intervening_write(path,body,mode,**kwargs):
            if path==INSTALL.SERVICE_PATH:
                write(path,self.action.recovery.LEGACY_SAFE_UNIT,0o644)
            return write(path,body,mode,**kwargs)
        with mock.patch.object(self.fs,'write',side_effect=intervening_write), self.assertRaisesRegex(INSTALL.InstallError,'changed'):
            self.action.prepare(configuration_snapshot=private/'static')
        self.assertEqual(self.fs.read(INSTALL.SERVICE_PATH),self.action.recovery.LEGACY_SAFE_UNIT)

    def test_supported_historical_service_and_rotation_forms(self):
        recovery=self.action.recovery
        self.assertEqual(INSTALL.UNIT.encode(),recovery.SAFE_UNIT)
        self.assertEqual(hashlib.sha256(INSTALL.APACHE.encode()).hexdigest(),recovery.PUBLISHED_APACHE_CONFIGURATION_SHA256)
        for unit in recovery.SUPPORTED_UNITS:
            self.fs.write(INSTALL.SERVICE_PATH,unit,0o644)
            self.action.preflight()
        for days in (1,7,90,365):
            self.fs.write(INSTALL.LOGROTATE_PATH,recovery.rotation_body(days),0o644)
            self.action.preflight()
        for body in (recovery.rotation_body(7).replace(b'maxage 7',b'maxage 8'),
                     recovery.rotation_body(7).replace(b'rotate 7',b'rotate 007'),
                     recovery.rotation_body(365).replace(b'365',b'366')):
            self.fs.write(INSTALL.LOGROTATE_PATH,body,0o644)
            with self.assertRaisesRegex(INSTALL.InstallError,'independently edited'):
                self.action.preflight()

    def test_rebrand_upgrades_legacy_managed_web_config_and_collector_without_losing_state(self):
        legacy_apache = INSTALL.APACHE.replace('# SLL Mass Notify Server\n', '# Southland Servers Mass Notifications Server\n')
        self.fs.write(INSTALL.APACHE_PATH, legacy_apache.encode(), 0o644)
        self.fs.write(INSTALL.SERVICE_PATH, INSTALL.UNIT.encode(), 0o644)
        self.action.prepare()
        self.assertTrue(self.fs.read(INSTALL.APACHE_PATH).startswith(b'# SLL Mass Notify Server\n'))
        self.assertEqual(self.fs.read(INSTALL.CONFIG), self.configuration)
    def test_dependencies_reject_changed_runtime_before_execution(self):
        self.action.prepare(); self.services.calls.clear()
        self.fs.path(INSTALL.RUNTIME + '/sls_mass_notify_install_piper_voices.sh').write_bytes(b'untrusted')
        with self.assertRaisesRegex(INSTALL.InstallError,'differs'): self.action.dependencies()
        self.assertEqual(self.services.calls,[])
    def test_dependency_failure_is_propagated_without_service_activation(self):
        self.action.prepare(); self.services.calls.clear()
        self.services.fail = '--runtime-only'
        with self.assertRaisesRegex(INSTALL.InstallError,'fixture'): self.action.dependencies()
        self.assertEqual(len(self.services.calls),1)
        self.assertEqual(self.services.calls[0][0],['/bin/bash',INSTALL.RUNTIME + '/sls_mass_notify_install_piper_voices.sh','--runtime-only','--workers-paused'])

    def test_explicit_profile_reaches_both_dependency_builds(self):
        self.action.prepare()
        self.services.calls.clear()
        self.action.dependencies(resource_profile='lite')
        for arguments, options in self.services.calls[:2]:
            self.assertEqual(arguments[arguments.index('--resource-profile') + 1], 'lite')
        self.assertEqual(len(self.services.calls), 2)
    def test_activation_and_root_verification_never_bootstrap_pbx(self):
        self.action.prepare(); self.action.dependencies(); self.action.activate(); self.assertTrue(self.action.verify())
        self.assertTrue(any(args == ['/usr/bin/systemctl','restart',INSTALL.SERVICE] for args,_ in self.services.calls))
        self.assertFalse(any(any('php' in item or 'fwconsole' in item for item in args) for args,_ in self.services.calls))
        self.assertEqual(self.fs.read(INSTALL.CONFIG),self.configuration)
    def test_cron_migrates_only_owned_jobs_and_keeps_private_diagnostics(self):
        self.services.cron += b'* * * * * /usr/bin/timeout 900 /usr/local/bin/sls_mass_notify/sls_mass_notify_maintenance.sh\n'
        self.services.cron += b'17 */6 * * * /usr/bin/timeout 1800 /usr/local/bin/sls_mass_notify/sls_mass_notify_update.sh\n'
        self.action.prepare(); self.action.root_cron(apply=True)
        before = self.services.cron; self.action.root_cron(apply=True)
        self.assertEqual(self.services.cron, before)
        self.assertIn(b'/root/independent-backup', before)
        self.assertNotIn(b'/usr/bin/timeout', before)
        self.assertTrue(all(line.endswith(' >/dev/null 2>&1') for line in INSTALL.CRON_LINES))
        self.assertTrue(all(before.count(line.encode()) == 1 for line in INSTALL.CRON_LINES))
        metadata = self.fs.path(INSTALL.DATA + '/cron-diagnostics').stat()
        self.assertEqual((metadata.st_uid,metadata.st_gid,stat.S_IMODE(metadata.st_mode)),
                         (self.fs.account.pw_uid,self.fs.account.pw_gid,0o750))

    def test_root_cron_preserves_unrelated_backup_operands_and_comments(self):
        vectors=json.loads((ROOT/'tools/fixtures/installer_cron_ownership.json').read_text())
        unrelated=[row['line'].encode() for row in vectors if row['account']=='root' and row['classification']=='unrelated']
        self.services.cron=b'\n'.join(unrelated)+b'\n'
        self.action.root_cron(apply=True)
        self.assertEqual(self.services.cron,b'\n'.join(unrelated+[line.encode() for line in INSTALL.CRON_LINES])+b'\n')

    def test_root_cron_keeps_a_direct_edit_made_after_the_initial_read(self):
        original = self.services.cron
        edit = b'15 4 * * * /usr/bin/true # site job\n'
        def edit_after_read(args, **options):
            result = self.services(args, **options)
            if len(self.services.calls) == 1 and args[-1] == '-l':
                self.services.cron += edit
            return result
        self.action.run = edit_after_read
        with self.assertRaisesRegex(INSTALL.InstallError, 'changed'):
            self.action.root_cron(apply=True)
        self.assertEqual(self.services.cron, original + edit)
        self.assertFalse(any(args[-1] == '-' for args, _ in self.services.calls))
        self.action.root_cron(apply=True)
        self.assertIn(edit, self.services.cron)

    def test_distinct_raw_cron_tables_with_the_same_listing_block_a_stale_write(self):
        before = b'# site comment\r\n'
        after = b'# site comment\\r\n'
        self.services.cron = before
        editor = ['/usr/bin/env', 'LC_ALL=C', 'VISUAL=/usr/bin/cat', 'EDITOR=/usr/bin/cat',
                  '/usr/bin/crontab', '-u', 'root', '-e']
        def native(args, **options):
            if args == editor:
                copy = self.services.cron
                if copy == before:
                    self.services.cron = after
                return subprocess.CompletedProcess(args, 0, copy, b'No modification made\n')
            result = self.services(args, **options)
            if args[-1] == '-l':
                result.stdout = result.stdout.replace(b'\r', b'\\r')
            return result
        self.action.run = native
        with self.assertRaisesRegex(INSTALL.InstallError, 'changed'):
            self.action.root_cron(apply=True)
        self.assertFalse(any(args[-1] == '-' for args, _ in self.services.calls))
        self.assertEqual(self.services.cron, after)
        self.action.root_cron(apply=True)
        self.assertEqual(self.services.cron, after + b''.join(job.encode() + b'\n' for job in INSTALL.CRON_LINES))

    def test_root_cron_refuses_unknown_execution_and_failed_readback(self):
        original=self.services.cron
        self.services.cron+=b'* * * * * /usr/local/bin/sls_mass_notify/unreviewed.sh\n'
        with self.assertRaises(INSTALL.InstallError):self.action.root_cron(apply=True)
        self.assertFalse(any(args[-1]=='-' for args,_ in self.services.calls))
        self.services.cron=original;self.services.calls.clear()
        actual=self.services
        def false_success(args,**keywords):
            if args==['/usr/bin/crontab','-u','root','-']:
                return subprocess.CompletedProcess(args,0,b'',b'')
            return actual(args,**keywords)
        self.action.run=false_success
        with self.assertRaisesRegex(INSTALL.InstallError,'readback'):self.action.root_cron(apply=True)

    def test_prepare_refuses_unknown_root_cron_before_static_runtime_changes(self):
        before=self.services.cron+b'* * * * * /usr/local/bin/sls_mass_notify/unreviewed.sh\n'
        self.services.cron=before
        with self.assertRaises(INSTALL.InstallError):self.action.prepare()
        self.assertEqual(self.services.cron,before)
        self.assertEqual(self.fs.read(INSTALL.CONFIG),self.configuration)
        self.assertFalse(self.fs.path(INSTALL.RUNTIME).exists())

    def test_root_cron_holds_native_coordination_across_read_merge_and_write(self):
        from contextlib import contextmanager
        active=[];seen=[]
        @contextmanager
        def guard(accounts):
            self.assertEqual(accounts,('root',));active.append(True)
            try:yield
            finally:active.pop()
        actual=self.services
        def checked(args,**keywords):
            if args[0]=='/usr/bin/crontab':
                self.assertTrue(active,'Privileged root cron access escaped native FreePBX coordination')
                seen.append(args[-1])
            return actual(args,**keywords)
        self.action.cron_lock=guard;self.action.run=checked
        self.action.root_cron(apply=True)
        # Initial inventory, compare-before-write, replacement, then readback.
        self.assertEqual(seen,['-l','-l','-','-l']);self.assertFalse(active)

    def test_protected_verification_refuses_an_extra_legacy_root_job(self):
        self.action.prepare();self.action.activate()
        self.services.cron+=b'* * * * * /usr/local/bin/sls_mass_notify/sls_mass_notify_maintenance.sh\n'
        with self.assertRaisesRegex(INSTALL.InstallError,'schedule'):self.action.verify()
    def test_offline_assets_are_protected_and_passed_to_fixed_piper_operations(self):
        self.action.prepare()
        assets=self.base/'offline-assets';assets.mkdir(mode=0o700)
        for name in ('wheels','voices'):(assets/name).mkdir(mode=0o700)
        self.action.dependencies(assets)
        self.assertTrue(all(not options.get('network') for args, options in self.services.calls
                            if args[0] == '/bin/bash'))
        operations=[args for args,_ in self.services.calls if args and args[0]=='/bin/bash' and '--repair-permissions-only' not in args]
        self.assertEqual(len(operations),2)
        self.assertFalse(any('--repair-permissions-only' in args for args,_ in self.services.calls))
        for args in operations:
            self.assertEqual(args[-4:],['--wheelhouse',str(assets/'wheels'),'--voice-cache',str(assets/'voices')])
        (assets/'wheels').rmdir();(assets/'wheels').symlink_to(assets/'voices',target_is_directory=True)
        with self.assertRaises((OSError,self.action.trust.TrustError)):self.action.dependencies(assets)
    def test_root_runtime_rejects_service_owned_or_writable_parent(self):
        parent = self.fs.path('/usr/local/bin')
        parent.mkdir(parents=True)
        os.chown(parent,self.fs.account.pw_uid,self.fs.account.pw_gid)
        parent.chmod(0o775)
        with self.assertRaisesRegex(INSTALL.InstallError,'ancestor'): self.action.prepare()
        self.assertEqual(parent.stat().st_uid,self.fs.account.pw_uid)
        self.assertFalse((parent/'sls_mass_notify').exists())
    def test_scheduling_waits_until_activation_succeeds(self):
        before = self.services.cron
        self.action.prepare()
        self.assertEqual(self.services.cron,before)
        self.services.fail = 'restart'
        with self.assertRaises(INSTALL.InstallError): self.action.activate()
        self.assertEqual(self.services.cron,before)
        self.services.fail = None
        self.action.activate()
        self.assertTrue(all(line.encode() in self.services.cron for line in INSTALL.CRON_LINES))
    def test_actual_isolated_cli_does_not_write_generation_bytecode(self):
        entry = self.base/'entrypoint'
        entry.mkdir(mode=0o700)
        for name in ('sls_privileged_install.py','sls_module_trust.py','sls_config_crypto.py'):
            (entry/name).write_bytes((BIN/name).read_bytes())
            (entry/name).chmod(0o600)
        env = dict(os.environ); env.pop('PYTHONDONTWRITEBYTECODE',None)
        result = subprocess.run(['/usr/bin/python3','-I',str(entry/'sls_privileged_install.py'),'--trust-root',str(self.store),'plan'],env=env,capture_output=True,text=True,timeout=5)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertFalse(any(self.base.rglob('__pycache__')))
        self.assertFalse(json.loads(result.stdout)['php_bootstrap'])
    def test_large_existing_log_keeps_bytes_and_requires_only_safe_metadata(self):
        path = self.fs.path('/var/log/sls_mass_notify.log'); path.parent.mkdir(parents=True)
        with path.open('wb') as output:
            output.write(b'preserved log beginning')
            output.truncate(80*1024*1024)
        self.action.prepare()
        self.assertEqual(path.stat().st_size,80*1024*1024)
        with path.open('rb') as input: self.assertEqual(input.read(23),b'preserved log beginning')
    def test_system_runner_uses_only_qualified_private_install_workspace(self):
        private='/var/spool/sls-mass-notify-installer-tmp'
        with mock.patch.dict(os.environ,{'TMPDIR':private,'GITHUB_TOKEN':'never-forward'}), mock.patch.object(INSTALL,'private_install_temporary_state',return_value={'exists':True},create=True) as checked:
            result=INSTALL.runner(['/usr/bin/python3','-I','-c','import os,json;print(json.dumps({"tmp":os.environ.get("TMPDIR"),"token":os.environ.get("GITHUB_TOKEN")}))'])
        checked.assert_called_once_with()
        self.assertEqual(json.loads(result.stdout),{'tmp':private,'token':None})
        with mock.patch.dict(os.environ,{'TMPDIR':private}), mock.patch.object(INSTALL,'private_install_temporary_state',side_effect=ValueError('unsafe'),create=True), mock.patch.object(INSTALL.subprocess,'Popen') as started:
            with self.assertRaises(INSTALL.InstallError):INSTALL.runner(['/bin/true'])
            started.assert_not_called()

    def test_authenticated_build_phases_receive_operator_network_settings_only(self):
        self.action.prepare()
        certificate = self.base / 'operator-ca.pem'
        certificate.write_text('public fixture certificate\n'); certificate.chmod(0o644)
        network = {'HTTPS_PROXY': 'http://fixture-user:fixture-secret@proxy.invalid:3128',
                   'NO_PROXY': 'localhost,127.0.0.1,.internal', 'PIP_CERT': str(certificate),
                   'PYTHONPATH': '/untrusted/python', 'BASH_ENV': '/untrusted/shell',
                   'PIP_INDEX_URL': 'https://untrusted-index.invalid', 'GITHUB_TOKEN': 'fixture-token'}
        observations = []
        def builder(arguments, **kwargs):
            command = ['/usr/bin/python3', '-I', '-c',
                       'import os,json;print(json.dumps({k:os.environ.get(k) for k in '
                       '["HTTPS_PROXY","NO_PROXY","PIP_CERT","PYTHONPATH","BASH_ENV","PIP_INDEX_URL","GITHUB_TOKEN"]}))']
            result = INSTALL.runner(command, **kwargs)
            observations.append(json.loads(result.stdout))
            return result
        self.action.run = builder
        with mock.patch.dict(os.environ, network, clear=True):
            self.action.dependencies()
        self.assertEqual(len(observations), 2)
        for actual in observations:
            self.assertEqual(actual['HTTPS_PROXY'], network['HTTPS_PROXY'])
            self.assertEqual(actual['NO_PROXY'], network['NO_PROXY'])
            self.assertEqual(actual['PIP_CERT'], str(certificate))
            for name in ('PYTHONPATH', 'BASH_ENV', 'PIP_INDEX_URL', 'GITHUB_TOKEN'):
                self.assertIsNone(actual[name])

    def test_download_environment_canonicalizes_root_certificate_symlinks_without_changing_files(self):
        certificate = self.base / 'root-ca.pem'
        certificate.write_text('public fixture CA\n'); certificate.chmod(0o644)
        link = self.base / 'certificate-alias.pem'; link.symlink_to(certificate)
        # Reading a symlink may update its access time on relatime mounts.
        def identity(path):
            info = path.lstat()
            return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
                    info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        before = (identity(certificate), identity(link))
        keys = ('https_proxy', 'ALL_PROXY', 'no_proxy', 'SSL_CERT_FILE', 'PIP_CERT',
                'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE')
        values = dict.fromkeys(keys[3:], str(link))
        values.update(https_proxy='http://proxy.invalid:3128', ALL_PROXY='https://proxy.invalid:8443',
                      no_proxy='localhost,10.0.0.0/8,[::1]')
        with mock.patch.dict(os.environ, values, clear=True):
            result = INSTALL.runner(['/usr/bin/python3', '-I', '-c',
                'import os,json;print(json.dumps({k:os.environ.get(k) for k in '+repr(list(keys))+'}))'], network=True)
        actual = json.loads(result.stdout)
        self.assertEqual({k: actual[k] for k in keys[:3]}, {k: values[k] for k in keys[:3]})
        self.assertTrue(all(actual[k] == str(certificate) for k in keys[3:]))
        self.assertEqual((identity(certificate), identity(link)), before)

    def test_dependency_error_cannot_echo_operator_network_secrets(self):
        with mock.patch.dict(os.environ, {'https_proxy': 'http://user:private-pass@proxy.invalid'}, clear=True):
            with self.assertRaisesRegex(INSTALL.InstallError, 'exit 23') as error:
                INSTALL.runner(['/bin/sh', '-c', 'echo "$https_proxy" >&2; exit 23'], network=True)
        self.assertNotIn('private-pass', str(error.exception))
        self.assertNotIn('proxy.invalid', str(error.exception))

    def test_pinned_download_via_loopback_proxy_with_private_ca(self):
        # Terminate CONNECT/TLS inside the fixture. The origin never resolves externally.
        certificate = self.base / 'ca.pem'
        key = self.base / 'test.key'
        subprocess.run(['/usr/bin/openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                        '-subj', '/CN=speech.fixture.invalid', '-addext', 'subjectAltName=DNS:speech.fixture.invalid',
                        '-days', '1', '-keyout', str(key), '-out', str(certificate)], capture_output=True, check=True)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(certificate, key)
        wheel = self.base / 'sll_fixture-1-py3-none-any.whl'
        metadata = 'sll_fixture-1.dist-info/'
        with zipfile.ZipFile(wheel, 'w') as archive:
            archive.writestr(metadata + 'METADATA', 'Metadata-Version: 2.1\nName: sll-fixture\nVersion: 1\n')
            archive.writestr(metadata + 'WHEEL', 'Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n')
            archive.writestr(metadata + 'RECORD', '')
        body = wheel.read_bytes()
        observed = []
        def headers(stream):
            data = b''
            while b'\r\n\r\n' not in data and len(data) < 8192:
                part = stream.recv(1024)
                if not part:
                    break
                data += part
            return data
        class LoopbackProxy(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.settimeout(5)
                connect = headers(self.request)
                if not connect.startswith(b'CONNECT speech.fixture.invalid:443 '):
                    return
                self.request.sendall(b'HTTP/1.1 200 Connection established\r\n\r\n')
                with tls.wrap_socket(self.request, server_side=True) as secure:
                    request = headers(secure)
                    observed.append(request.split(b'\r\n', 1)[0])
                    secure.sendall(b'HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: ' +
                                   str(len(body)).encode() + b'\r\n\r\n' + body)
        url = 'https://speech.fixture.invalid/' + wheel.name
        lock = self.base / 'requirements.txt'
        lock.write_text(url + ' --hash=sha256:' + hashlib.sha256(body).hexdigest() + '\n')
        with socketserver.TCPServer(('127.0.0.1', 0), LoopbackProxy) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                env = {'HTTPS_PROXY': 'http://127.0.0.1:' + str(server.server_address[1]),
                       'PIP_CERT': str(certificate), 'CURL_CA_BUNDLE': str(certificate)}
                with mock.patch.dict(os.environ, env, clear=True):
                    result = INSTALL.runner(['/usr/bin/curl', '--disable', '--fail', '--silent', url], network=True)
                    self.assertEqual(result.stdout, body)
                    dest = self.base / 'downloads'
                    INSTALL.runner(['/usr/bin/python3', '-I', '-m', 'pip', '--isolated', '--cert', str(certificate),
                                    '--disable-pip-version-check', 'download', '--no-index', '--no-cache-dir', '--no-deps',
                                    '--retries', '0', '--require-hashes', '-r', str(lock), '--dest', str(dest)], network=True)
                    self.assertEqual((dest / wheel.name).read_bytes(), body)
            finally:
                server.shutdown()
                worker.join(timeout=5)
        self.assertEqual(observed, [('GET /' + wheel.name + ' HTTP/1.1').encode()] * 2)

    def test_invalid_network_values_fail_before_start_without_disclosing_values(self):
        cases = {'HTTPS_PROXY': ['file:///etc/shadow', 'http://proxy.invalid:bad',
                                 'http://fixture-secret@proxy.invalid\nInjected: yes', 'x' * 8193],
                 'NO_PROXY': ['localhost\nfixture-secret'],
                 'PIP_CERT': ['relative-fixture-secret.pem', '/no/such/fixture-secret.pem']}
        for key, values in cases.items():
            for value in values:
                with self.subTest(setting=key), mock.patch.dict(os.environ, {key: value}, clear=True), \
                     mock.patch.object(INSTALL.subprocess, 'Popen') as started:
                    with self.assertRaises(INSTALL.InstallError) as error:
                        INSTALL.runner(['/bin/true'], network=True)
                    self.assertIn(key, str(error.exception))
                    self.assertNotIn('fixture-secret', str(error.exception))
                    started.assert_not_called()

    def test_download_certificate_cannot_be_replaced_through_unprotected_owner_or_parent(self):
        folder = self.base / 'operator-certificates'; folder.mkdir(mode=0o755)
        certificate = folder / 'ca.pem'; certificate.write_text('public CA\n'); certificate.chmod(0o644)
        for change in ('writable_file', 'writable_parent', 'other_owner', 'symlink_owner'):
            certificate.chmod(0o644); folder.chmod(0o755); os.chown(certificate, 0, 0)
            target = certificate
            if change == 'writable_file': certificate.chmod(0o664)
            elif change == 'writable_parent': folder.chmod(0o777)
            elif change == 'other_owner': os.chown(certificate, 999, 999)
            else:
                target = folder / 'other-user-alias.pem'; target.symlink_to(certificate)
                os.chown(target, 999, 999, follow_symlinks=False)
            with self.subTest(change=change), mock.patch.dict(os.environ, {'SSL_CERT_FILE': str(target)}, clear=True), \
                 mock.patch.object(INSTALL.subprocess, 'Popen') as started:
                with self.assertRaises(INSTALL.InstallError):
                    INSTALL.runner(['/bin/true'], network=True)
                started.assert_not_called()
        os.chown(certificate, 0, 0)

    def test_network_context_requires_root_and_an_explicit_boolean(self):
        for uid, value in ((999, True), (0, 1), (0, 'yes')):
            with self.subTest(uid=uid), mock.patch.object(INSTALL.os, 'geteuid', return_value=uid), \
                 mock.patch.object(INSTALL.subprocess, 'Popen') as started:
                with self.assertRaises(INSTALL.InstallError):
                    INSTALL.runner(['/bin/true'], network=value)
                started.assert_not_called()

    def test_system_runner_bounds_output_during_execution_and_propagates_errors(self):
        for fd in (1,2):
            with self.subTest(fd=fd):
                with self.assertRaisesRegex(INSTALL.InstallError,'exceeded 1 MiB'):
                    INSTALL.runner(['/usr/bin/python3','-I','-c',f'import os; os.write({fd},b"x"*(2*1024*1024))'],timeout=2)
        with self.assertRaises(subprocess.TimeoutExpired):
            INSTALL.runner(['/usr/bin/python3','-I','-c','import time; time.sleep(2)'],timeout=0.05)
        result=INSTALL.runner(['/usr/bin/python3','-I','-c','import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())'],input=b'preserved root cron input\n')
        self.assertEqual(result.stdout,b'preserved root cron input\n')
        with self.assertRaisesRegex(INSTALL.InstallError,'exit 23: concrete failure'):
            INSTALL.runner(['/usr/bin/python3','-I','-c','import sys; print("concrete failure",file=sys.stderr); sys.exit(23)'])
    def test_protected_dependencies_receive_only_a_safe_standard_scratch_directory(self):
        with mock.patch.dict(os.environ, {'TMPDIR':'/var/tmp'}):
            result = INSTALL.runner(['/usr/bin/python3','-I','-c','import os; print(os.environ["TMPDIR"])'])
            self.assertEqual(result.stdout.strip(),b'/var/tmp')
        with mock.patch.dict(os.environ, {'TMPDIR':'/home/asterisk/writable'}):
            with self.assertRaisesRegex(INSTALL.InstallError,'unsupported'):
                INSTALL.runner(['/bin/true'])
    def test_protected_piper_commands_keep_opt_out_in_the_sanitized_environment(self):
        with mock.patch.dict(os.environ, {'ORT_DISABLE_TELEMETRY':'1','GITHUB_TOKEN':'private-fixture'}):
            result=INSTALL.runner(['/usr/bin/python3','-I','-c','import os,json;print(json.dumps({"telemetry":os.environ.get("ORT_DISABLE_TELEMETRY"),"token":os.environ.get("GITHUB_TOKEN")}))'])
        self.assertEqual(json.loads(result.stdout),{'telemetry':'1','token':None})
    def test_bad_retention_is_rejected_before_root_changes(self):
        for value in ('1\n/etc/shadow {}', 366, True, 0):
            self.fs.write(INSTALL.CONFIG,json.dumps({'log_retention_days':value}).encode(),0o640,user=True)
            with self.assertRaises(INSTALL.InstallError): self.action.prepare()
            self.assertFalse(self.fs.path(INSTALL.RUNTIME).exists())
    def test_ambiguous_legacy_config_is_rejected_without_changes(self):
        for raw in (b'{"log_retention_days":30,"log_retention_days":31}',
                    b'{"log_retention_days":30,"other":{"scope":1,"scope":2}}',
                    b'{"log_retention_days":30,"other":1e309}'):
            with self.subTest(raw=raw):
                self.fs.write(INSTALL.CONFIG,raw,0o640,user=True)
                before=self.fs.path(INSTALL.CONFIG).stat()
                with self.assertRaises((ValueError,RuntimeError)): self.action.preflight()
                after=self.fs.path(INSTALL.CONFIG).stat()
                self.assertEqual((before.st_ino,before.st_mode,before.st_uid),
                                 (after.st_ino,after.st_mode,after.st_uid))
                self.assertEqual(self.fs.read(INSTALL.CONFIG),raw)
                self.assertFalse(self.fs.path(INSTALL.RUNTIME).exists())
                self.assertEqual(self.services.calls,[])
    def test_compatibility_venv_is_never_chowned_or_traversed(self):
        self.fs.mkdir(INSTALL.DATA + '/piper/venv',0o755)
        directory = self.fs.path(INSTALL.DATA + '/piper/venv')
        (directory/'approved-link').symlink_to('/unavailable/root/runtime')
        with self.assertRaises(INSTALL.InstallError): self.action.prepare()
        self.assertEqual(directory.stat().st_uid,0)
        self.assertTrue((directory/'approved-link').is_symlink())
        self.assertFalse(self.fs.path(INSTALL.RUNTIME).exists())
    def test_no_crontab_error_does_not_overwrite_inaccessible_schedule(self):
        def bad(args,**kwargs): return subprocess.CompletedProcess(args,1,b'',b'permission denied')
        self.action.run=bad
        with self.assertRaisesRegex(INSTALL.InstallError,'read root crontab'): self.action.root_cron(apply=True)

    def legacy_alias(self):
        self.fs.mkdir(INSTALL.DATA + '/piper',0o750,user=True)
        self.fs.mkdir(INSTALL.DATA + '/piper/venv',0o755,user=True)
        self.fs.mkdir(INSTALL.DATA + '/piper/venv/bin',0o755,user=True)
        directory=self.fs.path(INSTALL.DATA + '/piper/venv')
        (directory/'bin/piper').symlink_to('/usr/local/bin/piper')
        os.chown(directory/'bin/piper',self.fs.account.pw_uid,self.fs.account.pw_gid,follow_symlinks=False)
        return directory

    def test_exact_legacy_service_owned_alias_is_recreated_and_recovery_metadata_retained(self):
        directory=self.legacy_alias(); old_inode=directory.stat().st_ino
        self.fs.write(INSTALL.DATA+'/receipts.json',b'preserved current receipts',0o640,user=True)
        self.action.preflight()
        self.assertEqual(directory.stat().st_uid,self.fs.account.pw_uid)
        self.action.prepare()
        self.assertNotEqual(directory.stat().st_ino,old_inode)
        for path in (directory,directory/'bin'):
            self.assertEqual((path.stat().st_uid,path.stat().st_gid,stat.S_IMODE(path.stat().st_mode)),(0,0,0o755))
        self.assertEqual(os.readlink(directory/'bin/piper'),'/usr/local/bin/piper')
        self.assertEqual((directory/'bin/piper').lstat().st_uid,0)
        saved=list(self.fs.path('/var/lib/sls-mass-notify-piper-migrations').glob('*.json'))
        self.assertEqual(len(saved),1)
        self.assertEqual(json.loads(saved[0].read_bytes())['layout']['venv']['uid'],self.fs.account.pw_uid)
        self.assertEqual(self.fs.read(INSTALL.DATA+'/receipts.json'),b'preserved current receipts')
        self.assertEqual(self.fs.read(INSTALL.CONFIG),self.configuration)
        self.action.prepare(); self.assertEqual(len(list(saved[0].parent.glob('*.json'))),1)

    def test_legacy_alias_with_real_environment_or_wrong_target_is_rejected_before_runtime_copy(self):
        directory=self.legacy_alias()
        (directory/'pyvenv.cfg').write_bytes(b'unknown executable environment')
        with self.assertRaises(INSTALL.InstallError): self.action.prepare()
        self.assertEqual(directory.stat().st_uid,self.fs.account.pw_uid)
        self.assertFalse(self.fs.path(INSTALL.RUNTIME).exists())
        (directory/'pyvenv.cfg').unlink(); (directory/'bin/piper').unlink(); (directory/'bin/piper').symlink_to('/tmp/untrusted-piper')
        with self.assertRaises(INSTALL.InstallError): self.action.prepare()
        self.assertEqual(os.readlink(directory/'bin/piper'),'/tmp/untrusted-piper')

    def wrapper_generations(self):
        name='bin/sls_mass_notify_install_piper_voices.sh'
        script=self.action.contents[name]
        self.assertEqual(hashlib.sha256(script).hexdigest(),self.action.data['files'][name]['sha256'])
        expected=re.search(rb"expected=\"\$\(cat <<'EOF'\n(.*?)\nEOF\n\)\"",script,re.S).group(1)+b'\n'
        previous=expected.replace(b'export ORT_DISABLE_TELEMETRY=1\n',b'',1)
        self.assertEqual(hashlib.sha256(expected).hexdigest(),'dc52fdc05dc72b9d8637cdc89b6e7bbb59e5ebe542652d6551615643f80688f5')
        self.assertEqual(hashlib.sha256(previous).hexdigest(),'a2f9671cb1f69acc055a88f58b9fb610578f5efea43a047938b16ed8634f4d56')
        return expected,previous

    def test_authenticated_preflight_admits_exact_previous_and_current_wrapper_without_mutation(self):
        current,previous=self.wrapper_generations()
        for body in (previous,current):
            for mode in (0o755,0o644):
                with self.subTest(generation='previous' if body==previous else 'current',mode=oct(mode)):
                    self.fs.write('/usr/local/bin/piper',body,mode)
                    path=self.fs.path('/usr/local/bin/piper');before=path.stat()
                    self.services.calls.clear()
                    self.assertTrue(self.action.preflight())
                    after=path.stat()
                    self.assertEqual((after.st_ino,after.st_uid,after.st_gid,after.st_mode),
                                     (before.st_ino,before.st_uid,before.st_gid,before.st_mode))
                    self.assertEqual(path.read_bytes(),body)
                    self.assertEqual([command for command,_ in self.services.calls],[['/usr/bin/crontab','-u','root','-l']])
                    self.assertEqual(self.fs.read(INSTALL.CONFIG),self.configuration)

    def test_authenticated_preflight_refuses_modified_historical_wrapper_bytes(self):
        _current,previous=self.wrapper_generations()
        for body in (previous+b'# administrator customization\n',previous.replace(b'exit 126',b'exit 125'),
                     previous.replace(b'/usr/local/bin/sls_mass_notify',b'/opt/unreviewed_runtime')):
            with self.subTest(digest=hashlib.sha256(body).hexdigest()):
                self.fs.write('/usr/local/bin/piper',body,0o755)
                path=self.fs.path('/usr/local/bin/piper');before=path.stat()
                with self.assertRaisesRegex(INSTALL.InstallError,'wrapper differs'):
                    self.action.preflight()
                self.assertEqual(path.read_bytes(),body)
                self.assertEqual(path.stat().st_ino,before.st_ino)

    def test_recognized_wrapper_hash_never_waives_owner_permission_or_link_guards(self):
        current,previous=self.wrapper_generations()
        path=self.fs.path('/usr/local/bin/piper')
        for label,uid,gid,mode in (
            ('service-owner',self.fs.account.pw_uid,self.fs.account.pw_gid,0o755),
            ('service-group',0,self.fs.account.pw_gid,0o755),
            ('group-writable',0,0,0o775),('other-writable',0,0,0o757),
            ('setuid',0,0,0o4755),('setgid',0,0,0o2755),('sticky',0,0,0o1755),
        ):
            with self.subTest(metadata=label):
                self.fs.write('/usr/local/bin/piper',previous,0o755)
                os.chown(path,uid,gid);path.chmod(mode);before=path.stat()
                with self.assertRaises(INSTALL.InstallError):self.action.preflight()
                after=path.stat()
                self.assertEqual((after.st_ino,after.st_uid,after.st_gid,after.st_mode),
                                 (before.st_ino,before.st_uid,before.st_gid,before.st_mode))
                self.assertEqual(path.read_bytes(),previous)
        self.fs.write('/usr/local/bin/piper',current,0o755)
        duplicate=path.with_name('piper-private-link');os.link(path,duplicate)
        with self.assertRaises(INSTALL.InstallError):self.action.preflight()
        self.assertEqual(path.stat().st_nlink,2);duplicate.unlink();path.unlink()
        for target in ('/tmp/unreviewed-wrapper',INSTALL.RUNTIME+'/piper/venv/bin/piper'):
            with self.subTest(link=target):
                path.symlink_to(target)
                os.chown(path,0,self.fs.account.pw_gid if target.startswith(INSTALL.RUNTIME) else 0,follow_symlinks=False)
                with self.assertRaises(INSTALL.InstallError):self.action.preflight()
                self.assertEqual(os.readlink(path),target);path.unlink()

    def test_exact_legacy_wrapper_catalog_matches_existing_shell_adapters(self):
        expected={'a2f9671cb1f69acc055a88f58b9fb610578f5efea43a047938b16ed8634f4d56',
                  '97792a8e4ca9f3f48be0be0c24202921008807da030ac85438b58034f21130e4',
                  '4c6c0dfe69c1b59b8650c0c5a9d38adf5a9c6cbe311c283a929a7fc5580015c0'}
        self.assertEqual(set(INSTALL.LEGACY_PIPER_WRAPPER_SHA256),expected)
        for path in (ROOT/'tools/install_release.sh',BIN.parent/'sls_mass_notify_install_piper_voices.sh'):
            body=path.read_text()
            for digest in expected:self.assertIn(digest,body)

    def test_authenticated_preflight_keeps_known_root_owned_wrapper_links_without_following(self):
        self.fs.mkdir('/usr/local/bin',0o755)
        path=self.fs.path('/usr/local/bin/piper')
        for target in (INSTALL.RUNTIME+'/piper/venv/bin/piper',INSTALL.DATA+'/piper/venv/bin/piper'):
            with self.subTest(target=target):
                path.symlink_to(target);os.chown(path,0,0,follow_symlinks=False)
                before=path.lstat();self.services.calls.clear()
                self.assertTrue(self.action.preflight())
                after=path.lstat()
                self.assertEqual((after.st_ino,after.st_uid,after.st_gid,after.st_mode),
                                 (before.st_ino,before.st_uid,before.st_gid,before.st_mode))
                self.assertEqual(os.readlink(path),target)
                self.assertEqual([command for command,_ in self.services.calls],[['/usr/bin/crontab','-u','root','-l']])
                path.unlink()

    def test_known_wrapper_without_execute_bit_passes_preflight_without_executing_it(self):
        script=(BIN.parent/'sls_mass_notify_install_piper_voices.sh').read_bytes()
        import re
        expected=re.search(rb"expected=\"\$\(cat <<'EOF'\n(.*?)\nEOF\n\)\"",script,re.S).group(1)+b'\n'
        self.action.contents['bin/sls_mass_notify_install_piper_voices.sh']=script
        self.fs.write('/usr/local/bin/piper',expected,0o644)
        self.action.preflight()
        self.assertEqual(stat.S_IMODE(self.fs.metadata('/usr/local/bin/piper').st_mode),0o644)
        self.assertEqual([command for command,_ in self.services.calls],[['/usr/bin/crontab','-u','root','-l']])
        self.fs.write('/usr/local/bin/piper',expected+b'unreviewed command\n',0o644)
        with self.assertRaises(INSTALL.InstallError): self.action.preflight()

    def test_alias_can_be_restored_after_failed_prepare_and_migrated_on_retry(self):
        directory=self.legacy_alias()
        recovery=module('sls_installer_recovery')
        private=self.base/'recovery';private.mkdir(mode=0o700)
        command=lambda args,check=True: 'LoadState=not-found\nUnitFileState=not-found\nActiveState=inactive'
        helper=recovery.Recovery(private/'static',self.fs.prefix,cron=lambda body=None:b'',user_cron=lambda body=None:b'',command=command,
                                 cron_lock=lambda accounts:__import__('contextlib').nullcontext())
        helper.snapshot_create()
        self.action.prepare(configuration_snapshot=private/'static')
        helper.restore()
        self.assertEqual(directory.stat().st_uid,self.fs.account.pw_uid)
        self.assertEqual((directory/'bin/piper').lstat().st_uid,self.fs.account.pw_uid)
        self.action.prepare()
        self.assertEqual(directory.stat().st_uid,0)
        self.assertEqual(self.fs.read(INSTALL.CONFIG),self.configuration)

if __name__ == '__main__': unittest.main()
