#!/usr/bin/env python3
"""Run real installer PHP helper loading across root and asterisk boundaries."""

import contextlib
import errno
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
INSTALLER = Path(os.environ.get("SLS_INSTALLER_UNDER_TEST", ROOT / "tools/install_release.sh"))
SOURCE = INSTALLER.read_text(encoding="utf-8")
CANONICAL = ROOT / "slsmassnotifyserver/api/sls-mass-notify/config-crypto.php"
RUNTIME_PATH = "/usr/local/bin/sls_mass_notify/sls_config_crypto.php"
UNPRIVILEGED = ("local_web_probe", "verify_desktop_transport", "verify_media_access",
                "verify_control_api_authentication", "verify_fresh_install_defaults")
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("sls_installer_crypto_fixture", ROOT / "slsmassnotifyserver/bin/sls_mass_notify/sls_config_crypto.py")
crypto = importlib.util.module_from_spec(spec)
spec.loader.exec_module(crypto)


def helper_statement(function):
    match = re.search(r"^" + re.escape(function) + r"\(\) \{\n(.*?)(?=^[A-Za-z_][A-Za-z0-9_]*\(\) \{|\Z)",
                      SOURCE, re.MULTILINE | re.DOTALL)
    if not match:
        raise AssertionError("Installer function is missing: " + function)
    statements = [line.strip() for line in match.group(1).splitlines()
                  if line.strip().startswith("require_once ")
                  and ("SLS_CONFIG_CRYPTO_PHP" in line or "sls_config_crypto.php" in line)]
    if len(statements) != 1:
        raise AssertionError("Expected one configuration crypto helper require in " + function)
    return statements[0]


class InstallerCryptoHelperTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.geteuid() != 0:
            raise RuntimeError("This isolated account-boundary test requires root to run PHP as asterisk.")
        cls.account = pwd.getpwnam("asterisk")

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="sls-installer-crypto-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        os.chown(self.root, 0, self.account.pw_gid)
        self.root.chmod(0o750)
        self.stage = self.root / "private-stage"
        self.stage.mkdir(mode=0o700)
        self.runtime = self.root / "installed-runtime"
        self.runtime.mkdir(mode=0o755)
        self.staged_helper = self.stage / "config-crypto.php"
        self.installed_helper = self.runtime / "sls_config_crypto.php"
        expected = hashlib.sha256(CANONICAL.read_bytes()).hexdigest()
        for path in (self.staged_helper, self.installed_helper):
            shutil.copyfile(CANONICAL, path)
            path.chmod(0o644)
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), expected)
        self.keyring = self.root / "keys/config-keys.json"
        ring = crypto.initialize_keyring(self.keyring, self.account.pw_gid)
        # The release builder uses a private umask; code-directory permissions
        # must remain searchable independently of that mask or runtime groups.
        self.runtime.chmod(0o755)
        data = self.root / "data"
        data.mkdir(mode=0o700)
        os.chown(data, self.account.pw_uid, self.account.pw_gid)
        self.configuration = data / "mass-notifications.config"
        self.configuration.write_bytes(crypto.encode_with_keyring({"enabled": "0", "marker": "fixture-preserved"}, ring))
        os.chown(self.configuration, self.account.pw_uid, self.account.pw_gid)
        self.configuration.chmod(0o640)

    def test_native_backup_uid_can_read_after_vendor_drops_only_uid(self):
        # The outside fixture directory represents /etc. Its child is the actual
        # root-controlled key directory created by the production helper.
        self.root.chmod(0o711)
        unrelated = pwd.getpwnam("nobody")
        self.assertNotEqual(unrelated.pw_uid, self.account.pw_uid)
        self.assertNotEqual(unrelated.pw_gid, self.account.pw_gid)
        program = r"""
            require $argv[1];
            try {
                $ring = \FreePBX\modules\SlsConfigCrypto::readKeyring($argv[2]);
                if (count($ring['keys']) < 1 || is_writable($argv[2]) || is_writable(dirname($argv[2]))) {
                    exit(2);
                }
                exit(0);
            } catch (Throwable $e) { exit(1); }
        """
        def probe(uid, gid):
            return subprocess.run(
                ["/usr/bin/php", "-r", program, str(self.installed_helper), str(self.keyring)],
                user=uid, group=gid, extra_groups=[], stdin=subprocess.DEVNULL,
                capture_output=True, timeout=10, check=False,
            ).returncode

        original = self.keyring.read_bytes()
        for phase in ("initial", "existing", "rotated"):
            with self.subTest(phase=phase):
                if phase == "existing":
                    crypto.initialize_keyring(self.keyring, self.account.pw_gid)
                    self.assertEqual(self.keyring.read_bytes(), original)
                if phase == "rotated":
                    ring = crypto.read_keyring(self.keyring)
                    born = ring["keys"][ring["active"]]["created_at"]
                    result = crypto.maintain(self.configuration.parent, self.keyring,
                                            self.account.pw_uid, self.account.pw_gid,
                                            rotate=True, now=born + crypto.ROTATE_SECONDS)
                    self.assertTrue(result["rotated"])
                self.assertEqual(probe(self.account.pw_uid, unrelated.pw_gid), 0,
                                 "Native FreePBX Backup retains its original groups after posix_setuid")
                self.assertEqual(probe(self.account.pw_uid, self.account.pw_gid), 0)
                self.assertEqual(probe(unrelated.pw_uid, unrelated.pw_gid), 1)
                self.assertEqual((self.keyring.stat().st_uid, self.keyring.stat().st_mode & 0o7777), (0, 0o640))
                self.assertEqual((self.keyring.parent.stat().st_uid, self.keyring.parent.stat().st_mode & 0o7777), (0, 0o750))

    def test_key_repair_preserves_a_foreign_acl_without_unmasking_it(self):
        foreign = pwd.getpwnam("nobody").pw_uid
        empty_id = 0xffffffff
        entries = ((1, 6, empty_id), (2, 4, foreign), (4, 4, empty_id), (16, 0, empty_id), (32, 0, empty_id))
        acl = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *row) for row in entries)
        os.setxattr(self.keyring, "system.posix_acl_access", acl)
        before = self.keyring.read_bytes()
        with self.assertRaisesRegex(crypto.ConfigCryptoError, "existing access list"):
            crypto.initialize_keyring(self.keyring, self.account.pw_gid)
        self.assertEqual(self.keyring.stat().st_mode & 0o777, 0o600)
        self.assertEqual(os.getxattr(self.keyring, "system.posix_acl_access"), acl)
        self.assertEqual(self.keyring.read_bytes(), before)

    def test_group_only_filesystem_preserves_native_access_and_reports_the_required_group(self):
        other = self.root / "group-only/config-keys.json"
        warning = io.StringIO()
        with patch.object(crypto.os, "getxattr", side_effect=OSError(errno.ENOTSUP, "unsupported")), contextlib.redirect_stderr(warning):
            ring = crypto.initialize_keyring(other, self.account.pw_gid)
        self.assertIn("runuser -u asterisk", warning.getvalue())
        self.assertEqual(crypto.read_keyring(other), ring)
        self.assertEqual((other.stat().st_uid, other.stat().st_gid, other.stat().st_mode & 0o777),
                         (0, self.account.pw_gid, 0o640))
        result = subprocess.run(["/usr/bin/test", "-r", str(other)], user=self.account.pw_uid,
                                group=self.account.pw_gid, extra_groups=[], check=False, timeout=5)
        self.assertEqual(result.returncode, 0)
        self.root.chmod(0o711)
        fixture = self.runtime / "group-only.php"
        source = CANONICAL.read_text()
        original = "'/etc/sls-mass-notify/config-keys.json'"
        self.assertEqual(source.count(original), 1)
        fixture.write_text(source.replace(original, repr(str(other))))
        fixture.chmod(0o644)
        code = r"""require $argv[1]; try { \FreePBX\modules\SlsConfigCrypto::readKeyring(); }
            catch (Throwable $e) { echo $e->getMessage(); exit(1); }"""
        denied = subprocess.run(["/usr/bin/php", "-r", code, str(fixture)], user=self.account.pw_uid,
                                group=pwd.getpwnam("nobody").pw_gid, extra_groups=[], capture_output=True,
                                text=True, check=False, timeout=5)
        self.assertEqual(denied.returncode, 1)
        self.assertIn("runuser -u asterisk -- fwconsole backup", denied.stdout)

    def php(self, statement, as_asterisk):
        # Only replace the deployment path. The account decision and require
        # expression are the actual installer bytes being tested.
        statement = statement.replace(RUNTIME_PATH, str(self.installed_helper))
        program = statement + r'''
        $settings=\FreePBX\modules\SlsConfigCrypto::readFile($argv[1],$argv[2],false);
        echo json_encode(['uid'=>posix_geteuid(),'settings'=>$settings],JSON_THROW_ON_ERROR);
        '''
        def drop_privileges():
            os.setgroups([self.account.pw_gid])
            os.setgid(self.account.pw_gid)
            os.setuid(self.account.pw_uid)
        return subprocess.run(["php", "-r", program, str(self.configuration), str(self.keyring)],
                              env={**os.environ, "SLS_CONFIG_CRYPTO_PHP": str(self.staged_helper)},
                              preexec_fn=drop_privileges if as_asterisk else None,
                              capture_output=True, text=True, timeout=5)

    def test_each_unprivileged_verifier_uses_readable_installed_helper(self):
        for function in UNPRIVILEGED:
            with self.subTest(function=function):
                result = self.php(helper_statement(function), True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, "")
                payload = json.loads(result.stdout)
                self.assertEqual(payload["uid"], self.account.pw_uid)
                self.assertEqual(payload["settings"]["marker"], "fixture-preserved")
        self.assertEqual(self.stage.stat().st_mode & 0o777, 0o700)

    def test_fresh_verifier_accepts_real_module_defaults_in_both_profiles(self):
        producer = r'''interface BMO{};require $argv[1];
        $reflection=new ReflectionClass(\FreePBX\modules\Slsmassnotifyserver::class);
        $module=$reflection->newInstanceWithoutConstructor();
        echo json_encode($reflection->getMethod('getDefaultSettings')->invoke($module),JSON_THROW_ON_ERROR);'''
        result = subprocess.run(['php', '-r', producer,
            str(ROOT / 'slsmassnotifyserver/Slsmassnotifyserver.class.php')],
            capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        defaults = json.loads(result.stdout)
        match = re.search(r"^verify_fresh_install_defaults\(\).*?php -r '\n(.*?)\n' \|\|", SOURCE, re.M | re.S)
        self.assertIsNotNone(match)
        program = match.group(1).replace(RUNTIME_PATH, str(self.installed_helper))
        program = program.replace('::decode((string)file_get_contents(getenv("CONFIG_PATH")))',
            '::decode((string)file_get_contents(getenv("CONFIG_PATH")), $argv[1])')
        ring = json.loads(self.keyring.read_text())
        for profile in ('standard', 'lite'):
            settings = dict(defaults, deployment_profile=profile)
            if profile == 'lite':
                settings['speech_queue_limit'] = 2
            for unsafe in (False, True):
                with self.subTest(profile=profile, unsafe_enabled=unsafe):
                    settings['enabled'] = '1' if unsafe else '0'
                    self.configuration.write_bytes(crypto.encode_with_keyring(settings, ring))
                    result = subprocess.run(['php', '-r', program, str(self.keyring)],
                        env={**os.environ, 'CONFIG_PATH':str(self.configuration),
                            'SLS_INIT_PHONE_CAPACITY':'25', 'SLS_INIT_DEPLOYMENT_PROFILE':profile},
                        capture_output=True, text=True, timeout=5)
                    if unsafe:
                        self.assertNotEqual(result.returncode, 0, 'Fresh notifications were accepted as enabled.')
                    else:
                        self.assertEqual(result.returncode, 0,
                            'The actual module defaults failed the installer verifier: '+result.stderr)

    def test_resource_retry_reads_retained_configuration_from_exact_cached_crypto(self):
        cache=self.root/'signed-cache'
        helper=cache/('slsmassnotifyserver-'+'a'*64)/'module/bin/sls_mass_notify/sls_config_crypto.py'
        helper.parent.mkdir(parents=True,mode=0o700)
        cache.chmod(0o700)
        helper.write_bytes((ROOT/'slsmassnotifyserver/bin/sls_mass_notify/sls_config_crypto.py').read_bytes())
        helper.chmod(0o600)
        settings={'desktop_client_limit':25,'phone_device_limit':25,'deployment_profile':'lite'}
        self.configuration.write_bytes(crypto.encode_config(settings))
        before=self.configuration.read_bytes()
        installer=self.root/'retry-installer.sh'
        body=SOURCE.replace('Path("/var/lib/sls-mass-notify-trust")','Path('+repr(str(cache))+')')
        body=body.replace('/usr/local/bin/sls_mass_notify/sls_config_crypto.py',str(self.root/'missing-runtime.py'))
        installer.write_text(body)
        for scenario in ('exact','published','tampered','writable','linked'):
            with self.subTest(scenario=scenario):
                original=(ROOT/'slsmassnotifyserver/bin/sls_mass_notify/sls_config_crypto.py').read_bytes()
                if scenario=='published':
                    original=gzip.decompress((ROOT/'tools/fixtures/published-0.2.0-config-crypto.py.gz').read_bytes())
                    self.assertEqual(hashlib.sha256(original).hexdigest(),
                                     'e944ceec47e3db62ae2071aac6d4368f40447764976d554ba4662c620b46a215')
                helper.write_bytes(original);helper.chmod(0o600)
                if scenario=='tampered':helper.write_bytes(original+b'\nraise RuntimeError("Untrusted cached code executed")\n')
                elif scenario=='writable':helper.chmod(0o660)
                elif scenario=='linked':
                    helper.rename(helper.with_name('original.py'));helper.symlink_to(helper.with_name('original.py'))
                result=subprocess.run(['bash','-c','source "$1"; CONFIG_FILE="$2"; bootstrap_resource_capacity --config "$2" --mode prepare',
                    'fixture',str(installer),str(self.configuration)],capture_output=True,text=True,timeout=15)
                if scenario in ('exact','published'):
                    self.assertIn(result.returncode,(0,2),result.stdout+result.stderr)
                    report=json.loads(result.stdout)
                    self.assertEqual(report['deployment_profile'],'lite')
                    self.assertNotIn('resource_probe_failed',[v['code'] for v in report['errors']])
                else:
                    self.assertNotEqual(result.returncode,0)
                    self.assertNotIn('Untrusted cached code executed',result.stdout+result.stderr)
                self.assertEqual(self.configuration.read_bytes(),before)
                if scenario=='linked':helper.unlink();helper.with_name('original.py').rename(helper)

    def test_cached_crypto_pin_matches_the_complete_published_helper(self):
        match=re.search(r'^CONFIG_CRYPTO_BOOTSTRAP_SHA256="([0-9a-f]{64})"$',SOURCE,re.M)
        self.assertIsNotNone(match)
        self.assertEqual(match[1],hashlib.sha256((ROOT/'slsmassnotifyserver/bin/sls_mass_notify/sls_config_crypto.py').read_bytes()).hexdigest())

    def test_unverified_configuration_reader_has_its_own_preflight_failure(self):
        copy = self.root / 'preflight.sh'
        original = 'decoder="/usr/local/bin/sls_mass_notify/sls_config_crypto.php"'
        self.assertEqual(SOURCE.count(original), 1)
        copy.write_text(SOURCE.replace(original,'decoder="$3"'))
        decoder = self.root / 'incorrect.php'
        decoder.write_text('<?php\n// incomplete reader\n')
        code = r'''source "$1"
CONFIG_FILE="$2"; capture_local_web_probe_authority() { return 0; }
authenticated_local_web_probe_program() { printf '%s' reviewed; }
log() { printf '%s\n' "$*" >&2; }
if preflight_local_web_authority active fixture "$3"; then exit 81; fi
printf '%s' "$INSTALL_ERROR_CATEGORY"
'''
        missing = self.root / 'missing.php'
        linked = self.root / 'link.php'
        linked.symlink_to(self.installed_helper)
        fifo = self.root / 'fifo'
        os.mkfifo(fifo)
        oversized = self.root / 'large.php'
        with oversized.open('wb') as out:
            out.truncate(262145)
        for path in (decoder,missing,linked,fifo,oversized):
            with self.subTest(path=path.name):
                result = subprocess.run(['bash','-c',code,'fixture',str(copy),str(self.configuration),str(path)],
                                        capture_output=True,text=True,timeout=5)
                self.assertEqual((result.returncode,result.stdout),(0,'apache_config_reader_unverified'),result.stderr)
                self.assertIn('configuration reader',result.stderr)
                self.assertNotIn(str(path),result.stderr)

    def test_root_preflight_uses_verified_private_stage_before_activation(self):
        # An old runtime is not eligible to supply executable code to root.
        self.installed_helper.write_text('<?php throw new RuntimeException("Old runtime must not run as root.");', encoding="ascii")
        result = self.php(helper_statement("validate_preserved_config_prerequisites"), False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["uid"], 0)
        self.assertEqual(json.loads(result.stdout)["settings"]["marker"], "fixture-preserved")

    def test_legacy_recovery_uses_original_snapshot_retention_only(self):
        fixture=self.root/'config.snapshot'
        fixture.write_bytes(b'{"log_retention_days":"037"}')
        fixture.chmod(0o600)
        script=r'''source "$1"
RECOVERY_PROGRAM_DIR="$2"; CONFIG_SNAPSHOT="$3"; CONFIG_HASH_BEFORE="$4"
legacy_recovery_rotation_days
'''
        def query(path,expected):
            return subprocess.run(['bash','-c',script,'fixture',str(INSTALLER),str(ROOT/'slsmassnotifyserver/bin/sls_mass_notify'),str(path),expected],
                                  capture_output=True,text=True,timeout=8)
        self.assertEqual(query('', '').stdout.strip(),'90')
        digest=hashlib.sha256(fixture.read_bytes()).hexdigest()
        result=query(fixture,digest)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(result.stdout.strip(),'37')
        self.assertNotEqual(query(fixture,'0'*64).returncode,0)
        fixture.write_bytes(b'{"log_retention_days":366}')
        self.assertNotEqual(query(fixture,hashlib.sha256(fixture.read_bytes()).hexdigest()).returncode,0)

    def test_missing_root_stage_cannot_fall_back_to_installed_executable(self):
        statement=helper_statement("validate_preserved_config_prerequisites").replace(RUNTIME_PATH,str(self.installed_helper))
        probe=subprocess.run(["php","-r",statement+" echo 'loaded';"],
                             env={**os.environ,"SLS_CONFIG_CRYPTO_PHP":""},
                             capture_output=True,text=True,timeout=5)
        self.assertNotEqual(probe.returncode,0,probe.stdout+probe.stderr)
        self.assertNotIn("loaded",probe.stdout)

    def test_original_inherited_stage_selection_is_actually_inaccessible_to_asterisk(self):
        original = 'require_once (getenv("SLS_CONFIG_CRYPTO_PHP") ?: "' + RUNTIME_PATH + '");'
        result = self.php(original, True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Permission denied", result.stderr)
        self.assertNotIn("fixture-preserved", result.stdout)
        self.assertEqual(self.stage.stat().st_mode & 0o777, 0o700)

    def test_unprivileged_missing_runtime_fails_without_opening_private_stage(self):
        self.installed_helper.unlink()
        for function in UNPRIVILEGED:
            with self.subTest(function=function):
                result = self.php(helper_statement(function), True)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("fixture-preserved", result.stdout)
                self.assertNotIn("Permission denied", result.stderr)
                self.assertIn(str(self.installed_helper), result.stderr)
        self.assertEqual(self.stage.stat().st_mode & 0o777, 0o700)


class InstallerLocalAssetTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="sls-local-release-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        match = re.search(r"^copy_private_release_asset\(\) \{\n.*?^\}",
                          SOURCE, re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(match, "The actual local-asset copy helper is missing.")
        self.helper = match.group(0)

    def copy(self, source, target, bound=4096):
        return subprocess.run(
            ["bash", "-c", self.helper + '\ncopy_private_release_asset "$1" "$2" "$3"',
             "fixture", str(source), str(target), str(bound)],
            capture_output=True, text=True, timeout=5)

    def test_missing_asset_has_actionable_error_without_traceback(self):
        source = self.root / "missing.tgz"
        target = self.root / "copy.tgz"
        result = self.copy(source, target)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("Traceback", result.stderr)
        self.assertIn(str(source), result.stderr)
        self.assertIn("SLS_MASS_NOTIFY_TGZ_URL", result.stderr)
        self.assertIn("release-manifest.json", result.stderr)
        self.assertIn("SLS_MASS_NOTIFY_SHA256", result.stderr)
        self.assertFalse(target.exists())

    def test_valid_copy_preserves_source_and_refuses_existing_destination(self):
        source = self.root / "package.tgz"
        target = self.root / "copy.tgz"
        source.write_bytes(b"synthetic authenticated-package workspace fixture")
        original = source.read_bytes()
        result = self.copy(source, target)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(target.read_bytes(), original)
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        self.assertEqual(source.read_bytes(), original)
        target.write_bytes(b"existing destination")
        result = self.copy(source, target)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(target.read_bytes(), b"existing destination")
        self.assertEqual(source.read_bytes(), original)

    def test_links_special_files_empty_and_oversized_assets_remain_rejected(self):
        original = self.root / "original"
        original.write_bytes(b"preserved")
        link = self.root / "link"
        link.symlink_to(original)
        hardlink = self.root / "hardlink"
        os.link(original, hardlink)
        fifo = self.root / "fifo"
        os.mkfifo(fifo, 0o600)
        empty = self.root / "empty"
        empty.touch()
        oversized = self.root / "oversized"
        oversized.write_bytes(b"x" * 4097)
        target = self.root / "copy.tgz"
        for source in (link, hardlink, fifo, empty, oversized):
            with self.subTest(source=source.name):
                result = self.copy(source, target)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(target.exists())
        self.assertEqual(original.read_bytes(), b"preserved")


if __name__ == "__main__":
    unittest.main(verbosity=2)
