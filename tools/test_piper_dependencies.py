#!/usr/bin/env python3
"""Exact dependency reconciliation using metadata and installer command fixtures."""
import importlib.metadata
import importlib.util
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / 'slsmassnotifyserver/bin/sls_mass_notify'
HELPER = RUNTIME / 'sls_piper_dependencies.py'
REQUIREMENTS = RUNTIME / 'piper-requirements.txt'
SPEC = importlib.util.spec_from_file_location('piper_dependency_fixture', HELPER)
DEPENDENCIES = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DEPENDENCIES)
PINS = DEPENDENCIES.load_pins(REQUIREMENTS)
VOICE_INSTALLER = (ROOT / 'slsmassnotifyserver/bin/sls_mass_notify_install_piper_voices.sh').read_text()
MODULE_SOURCE = (ROOT / 'slsmassnotifyserver/Slsmassnotifyserver.class.php').read_text()
ENSURE_RUNTIME = 'ensure_piper_runtime() {' + VOICE_INSTALLER.split('ensure_piper_runtime() {', 1)[1].split('\ninstall_piper_wrapper() {', 1)[0]
VALIDATE_RUNTIME = 'validate_piper_runtime_tree() {' + VOICE_INSTALLER.split('validate_piper_runtime_tree() {', 1)[1].split('\nsecure_piper_runtime_tree() {', 1)[0]
ENSURE_RUNTIME = VALIDATE_RUNTIME + '\n' + ENSURE_RUNTIME
SECURE_RUNTIME = 'secure_piper_runtime_tree() {' + VOICE_INSTALLER.split('secure_piper_runtime_tree() {', 1)[1].split('\nsecure_piper_voice_tree() {', 1)[0]
REPAIR_PERMISSIONS = 'repair_piper_permissions_only() {' + VOICE_INSTALLER.split('repair_piper_permissions_only() {', 1)[1].split('\nPIPER_ACTION=', 1)[0]


class PiperDependencyTests(unittest.TestCase):
    def test_full_voice_operation_finalizes_permissions_once_for_fresh_and_reused_files(self):
        function='repair_piper_permissions_only() {'+VOICE_INSTALLER.split('repair_piper_permissions_only() {',1)[1].split('\n}',1)[0]+'\n}'
        remainder=VOICE_INSTALLER.split('failures=()',1)[1].split('\ndone\n',1)[1]
        finalization=remainder.split('if [ "${#failures[@]}"',1)[0]
        for change in ('fresh','reused','missing_bin','missing_voices','link_parent','fail_runtime','fail_voice','fail_wrapper','fail_compat'):
            with self.subTest(change=change),tempfile.TemporaryDirectory() as directory:
                root=Path(directory)
                runtime=root/'runtime'
                runtime.mkdir()
                binary=runtime/'piper'
                binary.write_text('fixture executable')
                binary.chmod(0o644 if change=='missing_bin' else 0o755)
                data=root/'data';data.mkdir()
                sub=data/'piper';sub.mkdir()
                voices=sub/'voices'
                if change!='missing_voices':voices.mkdir()
                if change=='link_parent':
                    sub.rename(root/'relocated')
                    sub.symlink_to(root/'relocated',target_is_directory=True)
                harness="""set -euo pipefail
PIPER_DIR="$1"; PIPER_BIN="$2"; VOICE_DIR="$3"; FAULT="$4"
export HTTP_PROXY=fixture HTTPS_PROXY=fixture ALL_PROXY=fixture http_proxy=fixture https_proxy=fixture all_proxy=fixture
export NO_PROXY=fixture no_proxy=fixture SSL_CERT_FILE=fixture PIP_CERT=fixture REQUESTS_CA_BUNDLE=fixture CURL_CA_BUNDLE=fixture
secure_piper_runtime_tree() {
  local key
  for key in HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy NO_PROXY no_proxy SSL_CERT_FILE PIP_CERT REQUESTS_CA_BUNDLE CURL_CA_BUNDLE; do
    [[ ! -v "$key" ]] || return 2
  done
  echo runtime; [[ "$FAULT" != fail_runtime ]]
}
secure_piper_voice_tree() { echo voice; [[ "$FAULT" != fail_voice ]]; }
install_piper_wrapper() { echo wrapper; [[ "$FAULT" != fail_wrapper ]]; }
install_piper_compatibility_path() { echo compat; [[ "$FAULT" != fail_compat ]]; }
"""
                harness+=function.replace('/var/lib/asterisk/SLS_Mass_Notifications_Plugin',str(data))+'\n'+finalization
                proc=subprocess.run(['bash','-c',harness,'fixture',str(runtime),str(binary),str(voices),change],capture_output=True,text=True)
                if change in ('fresh','reused'):
                    self.assertEqual(proc.returncode,0,proc.stderr)
                    self.assertEqual(proc.stdout.splitlines(),['runtime','voice','wrapper','compat'])
                else:
                    self.assertNotEqual(proc.returncode,0,proc.stdout+proc.stderr)
                    if change!='fail_compat':self.assertNotIn('compat',proc.stdout.splitlines())

    def test_direct_wrapper_sets_lifetime_telemetry_opt_out_before_each_exec_branch(self):
        wrapper=VOICE_INSTALLER.split('install_piper_wrapper() {',1)[1].split("<<'EOF'\n",1)[1].split('\nEOF',1)[0]+'\n'
        with tempfile.TemporaryDirectory(prefix='sls-wrapper-privacy-') as directory:
            root=Path(directory);binary=root/'piper';python=root/'python';script=root/'wrapper'
            script.write_text(wrapper.replace('/usr/local/bin/sls_mass_notify/piper/venv/bin/piper',str(binary)).replace('/usr/local/bin/sls_mass_notify/piper/venv/bin/python',str(python)));script.chmod(0o755)
            probe='#!/bin/sh\nprintf "%s\\n" "$ORT_DISABLE_TELEMETRY"\n'
            for mode in ('binary','script','module'):
                with self.subTest(mode=mode):
                    binary.write_text(probe);binary.chmod(0o755 if mode=='binary' else 0o644)
                    python.write_text(probe);python.chmod(0o755)
                    if mode=='module':binary.unlink()
                    result=subprocess.run([str(script),'--help'],env={**os.environ,'ORT_DISABLE_TELEMETRY':'0'},capture_output=True,text=True,timeout=5)
                    self.assertEqual(result.returncode,0,result.stderr)
                    self.assertEqual(result.stdout.strip(),'1')

    def test_wrapper_admits_exact_pre_telemetry_current_generation(self):
        block=VOICE_INSTALLER.split('install_piper_wrapper() {',1)[1].split('\nensure_piper_install_directories() {',1)[0]
        self.assertIn('a2f9671cb1f69acc055a88f58b9fb610578f5efea43a047938b16ed8634f4d56',block)

    @unittest.skipUnless(os.geteuid()==0, 'Requires root-owned private wrapper fixtures')
    def test_wrapper_upgrade_accepts_exact_old_bytes_and_preserves_unknown_bytes(self):
        function='install_piper_wrapper() {'+VOICE_INSTALLER.split('install_piper_wrapper() {',1)[1].split('\nensure_piper_install_directories() {',1)[0]
        wrapper=function.split("<<'EOF'\n",1)[1].split('\nEOF',1)[0]+'\n'
        previous=wrapper.replace('export ORT_DISABLE_TELEMETRY=1\n','')
        self.assertEqual(hashlib.sha256(previous.encode()).hexdigest(),'a2f9671cb1f69acc055a88f58b9fb610578f5efea43a047938b16ed8634f4d56')
        with tempfile.TemporaryDirectory(prefix='sls-wrapper-upgrade-') as directory:
            target=Path(directory)/'piper'
            script=function.replace('/usr/local/bin/piper',str(target)).replace('/usr/local/bin/.sls-piper',str(Path(directory)/'.sls-piper'))+'\ninstall_piper_wrapper\n'
            for mode in (0o755,0o644):
                with self.subTest(mode=oct(mode)):
                    target.write_text(previous);target.chmod(mode)
                    result=subprocess.run(['/bin/bash','-c',script],capture_output=True,text=True,timeout=5)
                    self.assertEqual(result.returncode,0,result.stderr)
                    self.assertEqual(target.read_text(),wrapper)
            unknown=previous+'# private administrator customization\n'
            target.write_text(unknown);target.chmod(0o755)
            result=subprocess.run(['/bin/bash','-c',script],capture_output=True,text=True,timeout=5)
            self.assertNotEqual(result.returncode,0)
            self.assertEqual(target.read_text(),unknown)

    def test_shared_runtime_helper_receives_opt_out_without_root_package_execution(self):
        function='ensure_piper_runtime() {'+VOICE_INSTALLER.split('ensure_piper_runtime() {',1)[1].split('\ninstall_piper_wrapper() {',1)[0]
        with tempfile.TemporaryDirectory(prefix='sls-runtime-smoke-privacy-') as directory:
            root=Path(directory);helper=root/'helper.py';marker=root/'environment';piper=root/'piper';piper.mkdir()
            helper.write_text('import os\nfrom pathlib import Path\nPath('+repr(str(marker))+').write_text(os.environ.get("ORT_DISABLE_TELEMETRY","missing"))\n')
            script=function.replace('/usr/local/bin/sls_mass_notify/sls_piper_environment.py',str(helper))+'\nPIPER_DIR='+repr(str(piper))+'\nLOG_FD=2\nlog(){ :; }\nensure_piper_runtime\n'
            result=subprocess.run(['/bin/bash','-c',script],env={**os.environ,'ORT_DISABLE_TELEMETRY':'0'},capture_output=True,text=True,timeout=5)
            self.assertEqual(result.returncode,0,result.stderr);self.assertEqual(marker.read_text(),'1')

    def test_voice_cli_forwards_lite_to_replacement_after_reuse_declines(self):
        parser = 'PIPER_ACTION="all"' + VOICE_INSTALLER.split('PIPER_ACTION="all"', 1)[1].split(
            'if [ "$PIPER_ACTION" = repair-permissions-only ]', 1)[0]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            helper = root / 'helper.py'
            helper.write_text('import sys\nprint(" ".join(sys.argv[1:]), flush=True)\n'
                              'sys.exit(int("--probe-reuse" in sys.argv))\n')
            function = ENSURE_RUNTIME.replace('/usr/local/bin/sls_mass_notify/sls_piper_environment.py', str(helper))
            harness = (function + '\nlog() { :; }\nopen_append_log() { LOG_FD=2; }\n'
                       f'PIPER_DIR="{root}"; PIPER_WHEELHOUSE=""; LOG_FILE=/dev/null\n' + parser +
                       '\nensure_piper_runtime\n')
            result = subprocess.run(['/bin/bash', '-c', harness, '_', '--workers-paused', '--resource-profile', 'lite'],
                                    capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr.splitlines(), ['--probe-reuse', '--workers-paused --resource-profile lite'])

    def test_optional_voice_selection_does_not_create_root_only_runtime_bytecode(self):
        block = VOICE_INSTALLER.split("<<'SLS_OPTIONAL_VOICES'\n", 1)[1].split('\nSLS_OPTIONAL_VOICES', 1)[0]
        with tempfile.TemporaryDirectory(prefix='sls-optional-voice-bytecode-') as directory:
            root = Path(directory)
            (root / 'sls_config_crypto.py').write_bytes((RUNTIME / 'sls_config_crypto.py').read_bytes())
            program = block.replace('/usr/local/bin/sls_mass_notify', str(root)).replace(
                '/var/lib/asterisk/SLS_Mass_Notifications_Plugin/mass-notifications.config', str(root / 'absent.config'))
            result = subprocess.run(['/usr/bin/python3', '-I', '-'], input=program, capture_output=True,
                                    text=True, timeout=5, umask=0o027)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, '')
            self.assertFalse(any(root.rglob('__pycache__')),
                             'Root-only bytecode makes the normal PBX capacity check report unreadable storage')

    def test_wrapper_admission_uses_exact_historical_hashes(self):
        block = VOICE_INSTALLER.split('install_piper_wrapper() {', 1)[1].split('\nensure_piper_install_directories() {', 1)[0]
        self.assertNotIn("grep -Eq 'sls_mass_notify/piper|SLS_Mass_Notifications_Plugin/piper'", block)
        self.assertIn('wrapper_permissions & 07022', block)
        self.assertIn('97792a8e4ca9f3f48be0be0c24202921008807da030ac85438b58034f21130e4', block)
        self.assertIn('4c6c0dfe69c1b59b8650c0c5a9d38adf5a9c6cbe311c283a929a7fc5580015c0', block)

    @unittest.skipUnless(os.geteuid() == 0, 'Permission repair requires a root-owned fixture')
    def test_permission_repair_restores_a_missing_executable_bit(self):
        with tempfile.TemporaryDirectory(prefix='sls-piper-mode-',dir='/root') as directory:
            root=Path(directory);binary=root/'venv/bin/piper';binary.parent.mkdir(parents=True)
            binary.write_text('#!/bin/sh\nexit 0\n');binary.chmod(0o644)
            script=(VALIDATE_RUNTIME+'\n'+SECURE_RUNTIME+'\n'+REPAIR_PERMISSIONS+r'''
PIPER_DIR="$1"
PIPER_BIN="$1/venv/bin/piper"
VOICE_DIR="$1/missing-voices"
install_piper_wrapper() { :; }
install_piper_compatibility_path() { :; }
repair_piper_permissions_only
''')
            result=subprocess.run(['/bin/bash','-c',script,'fixture',str(root)],capture_output=True,text=True,timeout=5)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(binary.stat().st_mode&0o777,0o755)

    @unittest.skipUnless(os.geteuid() == 0, 'Mount containment requires the isolated root fixture')
    def test_runtime_permission_repair_rejects_nested_bind_mount_before_mutation(self):
        with tempfile.TemporaryDirectory(prefix='sls-piper-mount-',dir='/root') as directory:
            base=Path(directory);runtime=base/'runtime';mounted=runtime/'venv/lib/python';mounted.mkdir(parents=True)
            outside=base/'outside';outside.mkdir();sentinel=outside/'private.py';sentinel.write_text('preserved')
            sentinel.chmod(0o600);before=(sentinel.read_bytes(),sentinel.stat().st_uid,sentinel.stat().st_mode)
            subprocess.run(['/usr/bin/mount','--bind',str(outside),str(mounted)],check=True,capture_output=True,text=True)
            try:
                script=VALIDATE_RUNTIME+'\n'+SECURE_RUNTIME+'\nPIPER_DIR="$1"; secure_piper_runtime_tree'
                result=subprocess.run(['/bin/bash','-c',script,'fixture',str(runtime)],capture_output=True,text=True,timeout=5)
                self.assertNotEqual(result.returncode,0)
                self.assertIn('mount boundary',result.stderr)
                self.assertEqual((sentinel.read_bytes(),sentinel.stat().st_uid,sentinel.stat().st_mode),before)
            finally:
                subprocess.run(['/usr/bin/umount',str(mounted)],check=True,capture_output=True,text=True)

    def test_post_restore_verifies_every_supported_voice_artifact(self):
        names = set(re.findall(r'\["([^"\n]+\.onnx(?:\.json)?)"\]', VOICE_INSTALLER))
        block = re.search(r'\$hashes\s*=\s*[^\n]*\+\s*\[(.*?)\n\s*\];', MODULE_SOURCE, re.S).group(1)
        self.assertTrue(names)
        self.assertEqual([name for name in sorted(names) if repr(name) not in block], [])

    def test_exact_versions_and_equivalent_release_spelling(self):
        installed = dict(PINS)
        installed['pip'] = PINS['pip'] + '.0'
        self.assertEqual(DEPENDENCIES.mismatches(PINS, installed.__getitem__), [])

    def test_healthy_older_and_newer_packages_both_require_reconciliation(self):
        for name in PINS:
            for wrong in ('0.0.1', '999.0.0'):
                with self.subTest(name=name, wrong=wrong):
                    installed = dict(PINS)
                    installed[name] = wrong
                    self.assertEqual(DEPENDENCIES.mismatches(PINS, installed.__getitem__),
                                     [{'package': name, 'required': PINS[name], 'installed': wrong}])

    def test_missing_package_is_reported(self):
        def installed(name):
            if name == 'piper-tts':
                raise importlib.metadata.PackageNotFoundError(name)
            return PINS[name]
        self.assertEqual(DEPENDENCIES.mismatches(PINS, installed)[0]['installed'], None)

    def test_unpinned_and_duplicate_requirements_are_rejected(self):
        with tempfile.TemporaryDirectory(prefix='sls-piper-lock-') as name:
            path = Path(name) / 'requirements.txt'
            for suffix in ('\nnumpy>=1\n', '\n-e https://example.test/package\n', '\nPIPER_tts==1.4.2\n'):
                path.write_text(REQUIREMENTS.read_text() + suffix)
                with self.assertRaises(ValueError):
                    DEPENDENCIES.load_pins(path)

    def test_packaging_bootstrap_uses_same_manifest(self):
        result = subprocess.run(['python3', str(HELPER), '--requirements', str(REQUIREMENTS), '--packaging-pins'],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [name + '==' + PINS[name] for name in ('pip', 'setuptools', 'wheel')])

    def runtime_fixture(self, mode):
        with tempfile.TemporaryDirectory(prefix='sls-piper-runtime-', dir='/root' if os.geteuid() == 0 else None) as name:
            fixture = Path(name)
            binary = fixture / 'venv/bin'
            binary.mkdir(parents=True)
            for filename in ('piper', 'pip'):
                path = binary / filename
                path.write_text('#!/bin/bash\nexit 0\n')
                path.chmod(0o755)
            python = binary / 'python'
            python.write_text(r'''#!/bin/bash
set -euo pipefail
[[ "$1" == '-I' ]] || exit 98
shift
runtime="$(dirname "$0")/.."
if [[ "$MODE" == broken-python && -e "$runtime/old-runtime-marker" ]]; then exit 126; fi
if [[ "$1" == '-c' ]]; then
  [[ "$MODE" != invalid-prefix || ! -e "$runtime/old-runtime-marker" ]]
  exit $?
fi
if [[ "$*" == '-m pip --version' ]]; then
  [[ "$MODE" != broken-pip || ! -e "$runtime/old-runtime-marker" ]]
  exit $?
fi
if [[ "$*" == '-m piper -h' || "$*" == '-m pip check' ]]; then exit 0; fi
if [[ "$1" == "$CHECKER" ]]; then
  [[ "$MODE" == exact || -e "$runtime/reconciled" ]] && [[ "$MODE" != postcheck-failure ]]
  exit $?
fi
if [[ "$1 $2 $3 $4" == '-m pip --isolated install' ]]; then
  printf '%s\n' "$*" >>"$FIXTURE/installs"
  [[ "$MODE" != install-failure ]] || exit 22
  if [[ " $* " == *" -r "* ]]; then touch "$runtime/reconciled"; fi
  exit 0
fi
printf 'Unexpected fixture interpreter invocation\n' >&2
exit 99
''')
            python.chmod(0o755)
            (fixture / 'interpreter-template').write_bytes(python.read_bytes())
            if mode == 'missing-python':
                python.unlink()
            (fixture / 'venv/old-runtime-marker').write_text('broken runtime')
            (fixture / 'voices').mkdir()
            (fixture / 'voices/model.onnx').write_text('preserve voice model')
            (fixture / 'mass-notifications.config').write_text('preserve protected config')
            # Exercise the real exchange/rollback helper with a private package
            # builder. Full namespace/wheel qualification is tested separately.
            replacement = fixture / 'replacement.py'
            replacement.write_text('''import importlib.util, os, shutil, subprocess, sys
from pathlib import Path
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('replacement', %r)
helper = importlib.util.module_from_spec(spec); spec.loader.exec_module(helper)
root = Path(os.environ['FIXTURE'])
# Only this inert package builder consumes these fixture-only controls. Keep
# actual product child environments restricted to the production allowlist.
fixture_environment = helper.runtime_environment
helper.runtime_environment = lambda: {**fixture_environment(), **{name:os.environ[name] for name in ('FIXTURE','MODE','CHECKER')}}
helper.admit_replacement_capacity=lambda *a,**kw:{'schema':1,'replacement_capacity_admitted':True}
if '--probe-reuse' in sys.argv:
    descriptor=helper.protected_directory(root);os.close(descriptor);helper.validate_tree(root/'venv')
    mode=os.environ['MODE']
    if mode!='exact' and (not (root/'venv/reconciled').exists() or mode=='postcheck-failure'):
        raise SystemExit(1)
    # Production validates the actual console in addition to Python modules.
    # Keep that independent check for this inert executable's shebang.
    try: console=subprocess.run([str(root/'venv/bin/piper'),'-h'],check=False,timeout=3)
    except OSError: raise SystemExit(1)
    raise SystemExit(console.returncode)
def builder(stage, lock):
    binary = stage / 'venv/bin'; binary.mkdir()
    shutil.copyfile(root / 'interpreter-template', binary / 'python')
    (binary / 'python').chmod(0o755)
    (binary / 'piper').write_text('#!/bin/bash\\nexit 0\\n'); (binary / 'piper').chmod(0o755)
    for filename in ('piper-packaging.lock', 'piper-requirements.lock'):
        helper.checked([str(binary / 'python'), '-I', '-m', 'pip', '--isolated', 'install',
                        '--no-cache-dir', '--only-binary=:all:', '--require-hashes',
                        '-r', str(Path(%r) / filename)])
    helper.checked([str(binary / 'python'), '-I', os.environ['CHECKER']])
def validator(root):
    helper.checked([str(root / 'venv/bin/python'), '-I', os.environ['CHECKER']])
helper.replace_environment(root, builder, validator, workers_paused=True)
''' % (str(RUNTIME / 'sls_piper_environment.py'), str(RUNTIME)))
            script = ENSURE_RUNTIME.replace('"/usr/local/bin/sls_mass_notify/piper"', repr(str(fixture)))
            script = script.replace('/usr/local/bin/sls_mass_notify/sls_piper_environment.py', str(replacement)) + r'''
PIPER_DIR="$1"
PIPER_BIN="$1/venv/bin/piper"
PIPER_PY="$1/venv/bin/python"
PIPER_DEPENDENCY_CHECK="$2"
PIPER_REQUIREMENTS="$3"
PIPER_ARTIFACTS_CHANGED=0
LOG_FILE="$1/log"
exec {LOG_FD}>>"$LOG_FILE"
log() { printf '%s\n' "$*" >>"$LOG_FILE"; }
ensure_piper_runtime
'''
            result = subprocess.run(['bash', '-c', script, '_', str(fixture), str(HELPER), str(REQUIREMENTS)],
                                    env={**os.environ, 'FIXTURE': str(fixture), 'MODE': mode, 'CHECKER': str(HELPER)},
                                    capture_output=True, text=True, timeout=15)
            installs = (fixture / 'installs').read_text().splitlines() if (fixture / 'installs').exists() else []
            self.assertEqual((fixture / 'voices/model.onnx').read_text(), 'preserve voice model')
            self.assertEqual((fixture / 'mass-notifications.config').read_text(), 'preserve protected config')
            rebuilt = not (fixture / 'venv/old-runtime-marker').exists()
            if result.returncode:
                self.assertEqual((fixture / 'venv/old-runtime-marker').read_text(), 'broken runtime')
            return result, installs, rebuilt

    @unittest.skipUnless(os.geteuid() == 0,'Root ownership boundary requires root fixture')
    def test_untrusted_venv_descendants_are_rejected_before_interpreter_execution(self):
        import pwd
        account = pwd.getpwnam('asterisk')
        for kind in ('foreign-owner','writable','writable-root','hardlink','fifo','external-link'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(prefix='sls-piper-admission-',dir='/root') as directory:
                base=Path(directory); (base/'venv/bin').mkdir(parents=True)
                interpreter=base/'venv/bin/python'
                interpreter.write_text('#!/bin/bash\ntouch "'+str(base/'EXECUTED')+'"\nexit 0\n'); interpreter.chmod(0o755)
                entry=base/'venv/unsafe.py'
                entry.write_text('never execute'); entry.chmod(0o644)
                victim=base/'outside'; victim.write_text('preserved'); victim.chmod(0o600)
                if kind=='foreign-owner': os.chown(entry,account.pw_uid,account.pw_gid)
                elif kind=='writable': entry.chmod(0o666)
                elif kind=='writable-root': base.chmod(0o777)
                elif kind=='hardlink': entry.unlink(); os.link(victim,entry)
                elif kind=='fifo': entry.unlink(); os.mkfifo(entry)
                else: interpreter.unlink(); interpreter.symlink_to(victim)
                validation=base/'candidate-validator.py'
                validation.write_text('import importlib.util,os,sys\nfrom pathlib import Path\ns=importlib.util.spec_from_file_location("candidate",'+repr(str(RUNTIME/'sls_piper_environment.py'))+'); m=importlib.util.module_from_spec(s);s.loader.exec_module(m)\nroot=Path('+repr(str(base))+'); fd=m.protected_directory(root);os.close(fd);m.validate_tree(root/"venv")\nraise SystemExit(1)\n')
                script=ENSURE_RUNTIME.replace('/usr/local/bin/sls_mass_notify/sls_piper_environment.py',str(validation))+'\nPIPER_DIR="$1"; PIPER_PY="$1/venv/bin/python"; PIPER_BIN="$1/venv/bin/piper"; LOG_FD=2; log() { :; }; ensure_piper_runtime'
                result=subprocess.run(['/bin/bash','-c',script,'_',str(base)],capture_output=True,text=True,timeout=5)
                self.assertNotEqual(result.returncode,0,result.stderr)
                self.assertFalse((base/'EXECUTED').exists())
                self.assertEqual(victim.read_text(),'preserved')
                self.assertEqual(victim.stat().st_mode & 0o777,0o600)
    @unittest.skipUnless(os.geteuid() == 0,'Root ownership boundary requires root fixture')
    def test_permission_repair_never_adopts_hardlinked_executable(self):
        import pwd
        account=pwd.getpwnam('asterisk')
        secure='secure_piper_runtime_tree() {'+VOICE_INSTALLER.split('secure_piper_runtime_tree() {',1)[1].split('\nsecure_piper_voice_tree() {',1)[0]
        with tempfile.TemporaryDirectory(prefix='sls-piper-metadata-',dir='/root') as directory:
            base=Path(directory); runtime=base/'runtime'; (runtime/'venv').mkdir(parents=True)
            victim=base/'victim'; victim.write_text('preserved'); victim.chmod(0o600); os.chown(victim,account.pw_uid,account.pw_gid)
            os.link(victim,runtime/'venv/payload.py')
            script=VALIDATE_RUNTIME+'\n'+secure+'\nPIPER_DIR="$1"; secure_piper_runtime_tree'
            result=subprocess.run(['/bin/bash','-c',script,'_',str(runtime)],capture_output=True,text=True,timeout=5)
            self.assertNotEqual(result.returncode,0,result.stderr)
            self.assertEqual((victim.stat().st_uid,victim.stat().st_mode & 0o777),(account.pw_uid,0o600))
    def test_healthy_exact_environment_does_not_install(self):
        result, installs, rebuilt = self.runtime_fixture('exact')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(installs, [])
        self.assertFalse(rebuilt)

    def test_healthy_but_stale_environment_cannot_short_circuit(self):
        result, installs, rebuilt = self.runtime_fixture('stale')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(installs), 2)
        self.assertTrue(rebuilt)
        self.assertIn('piper-packaging.lock', installs[0])
        self.assertIn('pip==' + PINS['pip'], (RUNTIME / 'piper-packaging.lock').read_text())
        self.assertIn(' -r ', installs[1])
        for command in installs:
            self.assertIn('--no-cache-dir --only-binary=:all:', command)
            self.assertIn('--require-hashes', command)
            self.assertIn('--isolated', command)

    def test_install_and_post_install_validation_failures_propagate(self):
        for mode in ('install-failure', 'postcheck-failure'):
            with self.subTest(mode=mode):
                result, installs, rebuilt = self.runtime_fixture(mode)
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(installs)
                self.assertFalse(rebuilt)

    @unittest.skipUnless(os.geteuid() == 0, 'Managed runtime repair requires root ownership')
    def test_executable_but_broken_interpreter_or_pip_is_rebuilt(self):
        for mode in ('missing-python', 'broken-python', 'broken-pip', 'invalid-prefix'):
            with self.subTest(mode=mode):
                result, installs, rebuilt = self.runtime_fixture(mode)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(rebuilt)
                self.assertEqual(len(installs), 2)

if __name__ == '__main__':
    unittest.main()
