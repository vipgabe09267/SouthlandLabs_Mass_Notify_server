#!/usr/bin/python3
"""Verify the loopback prerequisite probe through an isolated PHP HTTP handler."""
import contextlib
import json
import xml.etree.ElementTree as ET
import importlib.util
import os
import pwd
from pathlib import Path
import socket
import tempfile
import shutil
import subprocess
import time
import unittest
import urllib.error
import urllib.request

if os.environ.get('SLS_TEST_NAMESPACE') != 'entered' or any(
    os.environ.get('SLS_TEST_PARENT_' + label + '_NS') in (None, '', os.readlink('/proc/self/ns/' + kind))
    for label, kind in [('MOUNT', 'mnt'), ('NET', 'net'), ('PID', 'pid')]
):
    raise SystemExit('Use the private fixture runner; served-PHP isolation verification failed.')

ROOT = Path(__file__).resolve().parents[1]
CURRENT_VERSION = ET.parse(ROOT / 'slsmassnotifyserver/module.xml').findtext('version')


class PreflightIncident(unittest.TestCase):
    def test_web_failures_reach_the_protected_log_with_their_own_remediation(self):
        fixture = r'''source "$1"
failure="$2"
LOG_FILE="$3"
# End this isolated invocation at the selected production preflight boundary.
# Package, service and coordination operations belong to their separate suites.
for prerequisite in ensure_installer_log_prerequisites preflight_profile_identity \
    acquire_update_coordination acquire_maintenance_coordination check_interrupted_installation \
    preflight_hardware_requirements require_freepbx preflight_native_dependency_versions \
    preflight_platform preflight_python detect_served_php_profiles download_tgz verify_tgz \
    stage_module_directory prepare_installer_bootstrap verify_php_security_versions_before_mutation \
    choose_admin_ui stage_admin_ui_asset preflight_local_web_authority verify_freepbx_web_response; do
    eval "$prerequisite() { [ '$prerequisite' != \"\$failure\" ]; }"
done
bootstrap_missing_dashboard() { exit 98; }
guard_config_on_exit() { local code=$?; record_transaction_incident "$code"; exit "$code"; }
main
'''
        cases = (
            ('verify_tgz', 'release download and validation', 'install_command_failed', 'checksum'),
            ('verify_php_security_versions_before_mutation', 'platform validation', 'php_security_preflight_failed', 'PHP'),
            ('choose_admin_ui', 'platform validation', 'freepbx_web_preflight_failed', 'interface'),
            ('stage_admin_ui_asset', 'platform validation', 'freepbx_web_preflight_failed', 'sll-admin.html'),
            ('verify_freepbx_web_response', 'platform validation', 'freepbx_web_preflight_failed', 'administrative'),
        )
        with tempfile.TemporaryDirectory() as tmp:
            for failure, stage, category, remedy in cases:
                with self.subTest(failure=failure):
                    output = Path(tmp) / (failure + '.log')
                    result = subprocess.run(['bash', '-c', fixture, 'fixture', str(ROOT/'tools/install_release.sh'),
                                             failure, str(output)], capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    incidents = [line for line in output.read_text().splitlines() if 'Installer failure:' in line]
                    self.assertEqual(len(incidents), 1, output.read_text())
                    self.assertIn('stage=' + stage + ' category=' + category, incidents[0])
                    self.assertIn(remedy, incidents[0])
                    if failure != 'verify_tgz':
                        self.assertNotIn('GitHub', incidents[0])


class ServedPhp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workspace=tempfile.TemporaryDirectory(prefix='sls-served-php-')
        cls.web=Path(cls.workspace.name);cls.web.chmod(0o755)
        shutil.copytree(ROOT/'slsmassnotifyserver',cls.web,dirs_exist_ok=True,ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
        cls.web.chmod(0o755)
    @classmethod
    def tearDownClass(cls):cls.workspace.cleanup()
    def prerequisite_failure(self, disabled=False):
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]
        command=['php']
        if disabled: command.extend(['-d','disable_functions='+(disabled if isinstance(disabled,str) else 'exec,proc_open')])
        command.extend(['-S',f'127.0.0.1:{port}','-t',str(self.web)])
        if disabled: command=['/usr/sbin/runuser','-u','asterisk','--']+command
        process=subprocess.Popen(command,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            url=f'http://127.0.0.1:{port}/api/sls-mass-notify/?sls_installer_runtime=1'
            for unused in range(50):
                try:
                    with urllib.request.urlopen(url,timeout=2) as response:
                        self.fail('Unsafe served runtime passed preflight')
                except urllib.error.HTTPError as error:
                    self.assertEqual(error.code,503);body=json.loads(error.read());break
                except OSError: time.sleep(.05)
            else: self.fail('Isolated PHP prerequisite handler did not start')
            self.assertEqual(body['probe'],'sls_served_php_v1');self.assertFalse(body['ok'])
            if isinstance(disabled,str): self.assertIn(disabled+'_enabled',body['missing'])
            elif disabled: self.assertTrue({'exec_enabled','proc_open_enabled'}<=set(body['missing']))
            else: self.assertIn('web_runtime_must_run_as_asterisk',body['missing'])
            self.assertNotIn('uid',body);self.assertNotIn('username',body)
        finally:
            process.terminate()
            try:process.wait(timeout=5)
            except subprocess.TimeoutExpired:process.kill();process.wait(timeout=5)

    @staticmethod
    def healthy_runtime():
        return {'probe':'sls_served_php_v1','ok':True,'missing':[],'module_version':CURRENT_VERSION,
                 'php_version':'8.2.36','php_sapi':'apache2handler','runtime_account_ok':True,
                 'extensions':dict.fromkeys(('pdo_sqlite','curl','dom','mbstring','posix','openssl','sodium'),True),
                 'functions':dict.fromkeys(('exec','proc_open','posix_geteuid','posix_getpwnam','openssl_encrypt',
                       'openssl_decrypt','sodium_crypto_aead_xchacha20poly1305_ietf_encrypt','sodium_crypto_pwhash_str',
                       'sem_get','sem_acquire','sem_remove','fsync','sodium_crypto_pwhash'),True)}

    def test_installer_recognizes_media_and_anonymous_api_results_before_selecting(self):
        php=r'''require $argv[1];$rows=json_decode(stream_get_contents(STDIN),true,16,JSON_THROW_ON_ERROR);
foreach($rows as [$path,$code,$body,$digest]){
echo json_encode(\FreePBX\modules\SlsLocalWebProbe::installerResponseMatches($path,$code,$body,$digest))."\n";}'''
        import hashlib
        probe='/sls_mass_notify/installer-render-check-01234.png'
        digest=hashlib.sha256(b'expected image').hexdigest()
        cases=[(probe,200,'unrelated login',digest,False),(probe,200,'expected image',digest,True),
               (probe,403,'[]',digest,False),(probe,403,'{"ok":false,"error":"media_network_denied"}',digest,True),
               ('/api/sipnotify/desktop',401,'<html>login</html>','',False),
               ('/api/sipnotify/desktop/stream',401,'{"ok":false,"error":"unauthorized"}','',True),
               ('/api/sls-mass-notify/',403,'{"ok":false,"error":"ip_not_allowed"}','',True),
               ('/api/sls-mass-notify/sms-callback.php',405,'{"ok":false,"error":"method_not_allowed"}','',True),
               ('/api/sls-mass-notify/sms-callback.php',405,'{"ok":false,"error":"unauthorized"}','',False)]
        proc=subprocess.run(['php','-r',php,str(ROOT/'slsmassnotifyserver/LocalWebProbe.php')],
            input=json.dumps([r[:-1] for r in cases]),capture_output=True,text=True,timeout=10)
        self.assertEqual(proc.returncode,0,proc.stderr)
        self.assertEqual([json.loads(r) for r in proc.stdout.splitlines()],[r[-1] for r in cases])

    def test_real_mod_php_and_fpm_pool_override_on_separate_admin_ports(self):
        # A private Apache with the ordinary mod_php configuration and a private
        # FPM pool prove the post-activation check sees per-SAPI restrictions.
        with tempfile.TemporaryDirectory() as working:
            working=Path(working)
            working.chmod(0o755)
            with contextlib.ExitStack() as stack:
                reservations=[stack.enter_context(socket.socket()) for _ in range(2)]
                for sock in reservations:sock.bind(('127.0.0.1',0))
                ports=[sock.getsockname()[1] for sock in reservations]
            fpm_socket=working/'fpm.sock'
            fpm_conf=working/'fpm.conf'
            fpm_conf.write_text(f"""[global]
pid = {working}/fpm.pid
error_log = {working}/fpm.log
daemonize = no
[fixture]
user = asterisk
group = asterisk
listen = {fpm_socket}
listen.owner = asterisk
listen.group = asterisk
pm = static
pm.max_children = 1
php_admin_value[disable_functions] = exec,fsync,sodium_crypto_pwhash
""")
            apache_conf=working/'httpd.conf'
            modules='/usr/lib/apache2/modules'
            apache_conf.write_text(f"""ServerRoot "{working}"
ServerName pbx.fixture.invalid
DefaultRuntimeDir "{working}"
PidFile "{working}/apache.pid"
ErrorLog "{working}/apache.log"
LoadModule mpm_prefork_module {modules}/mod_mpm_prefork.so
LoadModule authz_core_module {modules}/mod_authz_core.so
LoadModule dir_module {modules}/mod_dir.so
LoadModule proxy_module {modules}/mod_proxy.so
LoadModule proxy_fcgi_module {modules}/mod_proxy_fcgi.so
LoadModule php_module {modules}/libphp8.2.so
User asterisk
Group asterisk
DocumentRoot "{self.web}"
<Directory "{self.web}">
  Require all granted
  AllowOverride None
  DirectoryIndex index.php
</Directory>
Listen 127.0.0.1:{ports[0]}
Listen 127.0.0.1:{ports[1]}
<VirtualHost 127.0.0.1:{ports[0]}>
  <FilesMatch "[.]php$">
    SetHandler application/x-httpd-php
  </FilesMatch>
</VirtualHost>
<VirtualHost 127.0.0.1:{ports[1]}>
  <FilesMatch "[.]php$">
    SetHandler "proxy:unix:{fpm_socket}|fcgi://localhost"
  </FilesMatch>
</VirtualHost>
""")
            processes=[]
            try:
                for argv in (['/usr/sbin/php-fpm8.2','--nodaemonize','--fpm-config',str(fpm_conf)],
                             ['/usr/sbin/apache2','-X','-f',str(apache_conf)]):
                    processes.append(subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                                             stderr=subprocess.DEVNULL,start_new_session=True))
                results=[]
                for port in ports:
                    url=f'http://127.0.0.1:{port}/api/sls-mass-notify/?sls_installer_runtime=1'
                    for _ in range(40):
                        try:
                            with urllib.request.urlopen(url,timeout=.7) as response:
                                results.append((response.status,json.load(response)))
                            break
                        except urllib.error.HTTPError as error:
                            raw=error.read()
                            if error.code==503 and raw.lstrip().startswith(b'{'):
                                results.append((503,json.loads(raw)));break
                        except OSError:pass
                        if any(process.poll() is not None for process in processes):
                            self.fail('A private Apache or FPM worker could not start')
                        time.sleep(.05)
                    else:self.fail('The private Apache route did not return the served PHP response')
                self.assertEqual([code for code,_ in results],[200,503])
                self.assertEqual([data['php_sapi'] for _,data in results],['apache2handler','fpm-fcgi'])
                self.assertTrue(all(data['module_version']==CURRENT_VERSION for _,data in results))
                self.assertTrue(all(data['runtime_account_ok'] for _,data in results))
                self.assertEqual(set(results[1][1]['missing']),{'exec_enabled','fsync_enabled','sodium_crypto_pwhash_enabled'})
            finally:
                import signal
                for process in reversed(processes):
                    if process.poll() is None:
                        os.killpg(process.pid,signal.SIGTERM)
                        try:process.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            os.killpg(process.pid,signal.SIGKILL)
                            process.wait(timeout=3)

    def test_native_two_listener_release_reconciliation(self):
        spec=importlib.util.spec_from_file_location('fixture_transport',ROOT/'tools/test_local_web_transport.py')
        transport=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(transport)
        healthy=self.healthy_runtime()
        failed=dict(healthy,ok=False,runtime_account_ok=False,missing=['web_runtime_must_run_as_asterisk'])
        php=r'''require $argv[1];$fixture=json_decode(stream_get_contents(STDIN),true,16,JSON_THROW_ON_ERROR);
$observations=\FreePBX\modules\SlsLocalWebProbe::responses($fixture["host"],"/api/sls-mass-notify/?sls_installer_runtime=1",[],2,$fixture["vhosts"],$fixture["config"],$diagnostics);
echo json_encode(\FreePBX\modules\SlsLocalWebProbe::servedRuntimeResult($observations,$argv[2]),JSON_THROW_ON_ERROR);'''
        for first,second,expected in [(b'<html>private-test-body</html>',healthy,'ok'),(json.dumps(healthy).encode(),failed,'apache_probe_runtime_failed')]:
            with self.subTest(expected=expected),contextlib.ExitStack() as listeners:
                sets=[listeners.enter_context(transport.listener(transport.reply(first))),
                      listeners.enter_context(transport.listener(transport.reply(json.dumps(second).encode(),b'200 OK' if second['ok'] else b'503 Service Unavailable')))]
                vhosts,config=transport.inventory([(port,transport.HOST,'/var/www/html',False) for port,_ in sets])
                request={'vhosts':vhosts,'config':config,'host':transport.HOST}
                proc=subprocess.run(['php','-r',php,str(ROOT/'slsmassnotifyserver/LocalWebProbe.php'),CURRENT_VERSION],
                    input=json.dumps(request),capture_output=True,text=True,timeout=10)
                self.assertEqual(proc.returncode,0,proc.stderr)
                result=json.loads(proc.stdout)
                self.assertEqual(result['category'],expected,result)
                self.assertEqual(set(result['ports']),{port for port,_ in sets})
                self.assertTrue(all(len(calls)==1 and calls[0]['authorization'] is None for _,calls in sets))
                self.assertNotIn('private-test-body',proc.stdout+proc.stderr)

    def test_installer_selects_only_consistent_identified_runtime_results(self):
        healthy=self.healthy_runtime()
        def response(status, value, error=''):
            return {'status':status,'body':json.dumps(value) if not isinstance(value,str) else value,
                    'port':50121,'transport_error':error,'elapsed_ms':2}
        good=response(200,healthy)
        other=response(200,'<html>private-form-marker</html>')
        bad=response(503,dict(healthy,ok=False,runtime_account_ok=False,missing=['web_runtime_must_run_as_asterisk']))
        cases=[([good],'ok'),([other,good],'ok'),([response(503,'<html>login</html>'),good],'ok'),
               ([bad],'apache_probe_runtime_failed'),([good,bad],'apache_probe_runtime_failed'),
               ([bad,good],'apache_probe_runtime_failed'),([good,response(200,dict(healthy,module_version='0.1.9-beta'))],'apache_probe_version_mismatch'),
               ([other],'apache_probe_invalid_json'),([response(200,dict(probe='other'))],'apache_probe_identity_mismatch'),
               ([response(503,dict(healthy,ok=False))],'apache_probe_invalid_schema'),
               ([response(200,dict(healthy,missing=[{'private-form-marker':'x'}]))],'apache_probe_invalid_schema'),
               ([response(200,dict(healthy,functions={}))],'apache_probe_invalid_schema'),
               ([response(200,dict(healthy,extensions=dict(healthy['extensions'],curl=False)))],'apache_probe_invalid_schema'),
               ([response(503,dict(healthy,ok=False,missing=['curl'],extensions=dict(healthy['extensions'],curl=False)))],'apache_probe_runtime_failed'),
               ([response(503,dict(healthy,ok=False,missing=['exec_enabled'],functions=dict(healthy['functions'],exec=False)))],'apache_probe_runtime_failed'),
               ([response(200,dict(healthy,php_sapi='cli'))],'apache_probe_invalid_schema'),
               ([response(200,[])],'apache_probe_invalid_json'),([response(200,'null')],'apache_probe_invalid_json'),
               ([response(200,'"private-form-marker"')],'apache_probe_invalid_json'),
               ([response(301,'private-form-marker')],'apache_probe_redirected'),([response(302,'private-form-marker')],'apache_probe_redirected'),
               ([response(403,'private-form-marker')],'apache_probe_forbidden'),([response(404,'private-form-marker')],'apache_probe_not_found'),
               ([response(500,'private-form-marker')],'apache_probe_http_error'),
               ([response(0,'','timeout')],'apache_probe_timeout'),([response(0,'','unreachable')],'apache_listener_unreachable'),
               ([good,response(0,'','budget_exhausted')],'apache_probe_timeout'),([],'apache_no_qualified_route')]
        added={'fsync','sodium_crypto_pwhash'}
        cron={'sem_get','sem_acquire','sem_remove'}
        for version,omitted in [('0.1.9-beta',added|cron),('0.2.0-beta',added)]:
            old={k:v for k,v in healthy['functions'].items() if k not in omitted}
            cases.extend([([response(200,dict(healthy,module_version=version,functions=old))],'apache_probe_version_mismatch'),
                          ([response(200,dict(healthy,functions=old))],'apache_probe_invalid_schema')])
        for key in added:
            cases.append(([response(503,dict(healthy,ok=False,missing=[key+'_enabled'],functions={**healthy['functions'],key:False}))],'apache_probe_runtime_failed'))
        php=r'''require $argv[1];$cases=json_decode(stream_get_contents(STDIN),true,16,JSON_THROW_ON_ERROR);
foreach($cases as $rows){echo json_encode(\FreePBX\modules\SlsLocalWebProbe::servedRuntimeResult($rows,$argv[2]),JSON_THROW_ON_ERROR)."\n";}'''
        proc=subprocess.run(['php','-r',php,str(ROOT/'slsmassnotifyserver/LocalWebProbe.php'),CURRENT_VERSION],
                            input=json.dumps([r for r,_ in cases]),capture_output=True,text=True,timeout=10)
        self.assertEqual(proc.returncode,0,proc.stderr)
        self.assertNotIn('private-form-marker',proc.stdout+proc.stderr)
        results=[json.loads(line) for line in proc.stdout.splitlines()]
        self.assertEqual([r['category'] for r in results],[c for _,c in cases])
        self.assertTrue(results[4]['conflicting'])
        self.assertTrue(results[5]['conflicting'])
        self.assertEqual(results[3]['missing'],['web_runtime_must_run_as_asterisk'])

    def test_runtime_diagnostic_protocol_persists_only_classified_metadata(self):
        script="""source "$1"; CANDIDATE_RELEASE_VERSION="$INSTALLER_RELEASE_VERSION"; INSTALL_LOG_FD=3
exec 3>"$2"
capture_local_web_probe_authority() { :; }
authenticated_local_web_probe_program() { printf approved; }
sls_supervised_as_asterisk() { printf '%s' "$FIXTURE_REPORT"; printf 'private-provider-token' >&2; }
if verify_served_php_runtime; then exit 8; fi
printf 'CATEGORY=%s\n' "$INSTALL_ERROR_CATEGORY"
"""
        for name,extra,want in [('web_runtime_must_run_as_asterisk',{},'apache_probe_runtime_failed'),
                                ('fsync_enabled',{},'apache_probe_runtime_failed'),('sodium_crypto_pwhash_enabled',{},'apache_probe_runtime_failed'),
                                ('private-provider-token',{},'apache_probe_invalid_schema')]:
            report={'category':'apache_probe_runtime_failed','ports':[50121],'statuses':[503],
                    'candidate_count':1,'attempts':1,'elapsed_ms':10,'conflicting':False,'missing':[name],**extra}
            with tempfile.TemporaryDirectory() as d:
                log=Path(d)/'protected.log'
                proc=subprocess.run(['/bin/bash','-c',script,'fixture',str(ROOT/'tools/install_release.sh'),str(log)],
                                    env={**os.environ,'FIXTURE_REPORT':json.dumps(report)},capture_output=True,text=True)
                self.assertEqual(proc.returncode,0,proc.stderr)
                self.assertIn('CATEGORY='+want,proc.stdout)
                self.assertIn(want,log.read_text())
                self.assertNotIn('private-provider-token',proc.stdout+proc.stderr+log.read_text())
                if want=='apache_probe_runtime_failed':
                    self.assertIn(name,log.read_text())
                    self.assertIn('50121',log.read_text())

    def test_release_version_is_bound_before_served_verification(self):
        source=(ROOT/'tools/install_release.sh').read_text()
        served=source.split('verify_served_php_runtime()',1)[1].split('verify_dashboard_integration()',1)[0]
        self.assertIn('CANDIDATE_RELEASE_VERSION',served)
        self.assertNotIn(CURRENT_VERSION,served)
        self.assertNotIn('result.get(',served)

    def test_root_php_runtime_is_rejected(self): self.prerequisite_failure()
    def test_disabled_process_functions_are_rejected(self): self.prerequisite_failure(True)

    def test_disabled_durable_write_and_password_derivation_are_reported_by_the_handler(self):
        for name in ('fsync','sodium_crypto_pwhash'):
            with self.subTest(function=name):
                self.prerequisite_failure(name)

    def test_served_profile_simulation_names_disabled_durable_and_password_functions(self):
        source=(ROOT/'tools/install_release.sh').read_text()
        body=source.split('verify_served_php_configuration() {',1)[1]
        code=body.split(" -r '\n",1)[1].split("\n' \"$policy\"",1)[0]
        policy=(ROOT/'slsmassnotifyserver/bin/sls_mass_notify/php-security-policy.json').read_text()
        for name in ('fsync','sodium_crypto_pwhash'):
            proc=subprocess.run(['php','-d','disable_functions='+name,'-r',code,policy],capture_output=True,text=True,timeout=6)
            self.assertNotEqual(proc.returncode,0,name)
            self.assertIn(name+'_enabled',proc.stderr)

    def test_disabled_native_cron_functions_are_rejected_by_served_runtime(self):
        for function in ('sem_get','sem_acquire','sem_remove'):
            with self.subTest(function=function):self.prerequisite_failure(function)

    def test_cli_durable_write_and_cron_capabilities_are_checked_before_mutation(self):
        source=(ROOT/'tools/install_release.sh').read_text()
        gate=source[source.index('verify_php_security_versions_before_mutation() {'):source.index('\nverify_freepbx_web_response()')]
        for function in ('fsync','sem_get','sem_acquire','sem_remove'):
            definition=gate.replace('/usr/bin/php -r','/usr/bin/php -d disable_functions='+function+' -r',1)
            script='set -euo pipefail\nlog(){ printf "%s\n" "$*"; }\n'+definition+'\nSTAGING_DIR="$1";MODULE=slsmassnotifyserver;SERVED_PHP_PROFILES="";verify_php_security_versions_before_mutation\nprintf MUTATION-REACHED\n'
            result=subprocess.run(['/bin/bash','-c',script,'fixture',str(ROOT)],capture_output=True,text=True,timeout=5)
            self.assertNotEqual(result.returncode,0,result.stdout+result.stderr)
            self.assertNotIn('MUTATION-REACHED',result.stdout)
            self.assertIn(function,result.stdout+result.stderr)

    def test_probe_is_read_only_get_and_rejects_forwarded_requests(self):
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0)); port = sock.getsockname()[1]
        process = subprocess.Popen(['/usr/sbin/runuser','-u','asterisk','--','php','-S',f'127.0.0.1:{port}','-t',str(self.web)],
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            url = f'http://127.0.0.1:{port}/api/sls-mass-notify/?sls_installer_runtime=1'
            def fetch(method='GET', headers=None):
                request = urllib.request.Request(url,method=method,headers=headers or {})
                try: response = urllib.request.urlopen(request,timeout=2)
                except urllib.error.HTTPError as error: response = error
                with response: return response.status, json.loads(response.read()), response.headers
            for unused in range(50):
                try: status, body, headers = fetch(); break
                except (OSError,ValueError): time.sleep(.05)
            else: self.fail('Isolated PHP HTTP handler did not start')
            self.assertEqual(status,200)
            self.assertEqual(body['probe'],'sls_served_php_v1');self.assertTrue(body['ok']);self.assertEqual(body['missing'],[])
            self.assertTrue(body['runtime_account_ok']);self.assertRegex(body['php_version'],r'^8\.[0-9]+\.[0-9]+')
            self.assertEqual(body['php_sapi'],'cli-server')
            self.assertEqual(body['module_version'],CURRENT_VERSION)
            self.assertTrue(all(value is True for value in body['extensions'].values()))
            self.assertTrue(all(value is True for value in body['functions'].values()))
            self.assertEqual(set(body),{'probe','ok','missing','module_version','php_version','php_sapi','runtime_account_ok','extensions','functions'})
            self.assertEqual(headers['Cache-Control'],'no-store')
            spec=importlib.util.spec_from_file_location('served_php_doctor_fixture',ROOT/'slsmassnotifyserver/bin/sls_mass_notify/sls_install_doctor.py')
            doctor=importlib.util.module_from_spec(spec);spec.loader.exec_module(doctor)
            evidence=doctor.served_php_probe([('http','127.0.0.1',port,'localhost')])
            self.assertTrue(evidence['ok']);self.assertEqual(evidence['php_version'],body['php_version'])
            self.assertEqual(evidence['php_sapi'],'cli-server');self.assertTrue(evidence['runtime_account_ok'])
            for method, forwarded in [('POST',{}),('GET',{'Forwarded':'for=192.0.2.1'}),
                                      ('GET',{'X-Forwarded-For':'192.0.2.1'})]:
                status, body, unused = fetch(method,forwarded)
                self.assertNotEqual(status,200)
                self.assertNotIn('probe',body)
        finally:
            process.terminate()
            try: process.wait(timeout=5)
            except subprocess.TimeoutExpired: process.kill(); process.wait(timeout=5)


if __name__ == '__main__': unittest.main()
