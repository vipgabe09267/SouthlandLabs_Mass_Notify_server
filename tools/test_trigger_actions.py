#!/usr/bin/python3
"""Real private-network adapter traffic and unprivileged approved scripts only."""
import hashlib
import http.server
import importlib.util
import json
import os
import pwd
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

if os.environ.get('SLS_TEST_NAMESPACE') != 'entered' or any(
    os.environ.get('SLS_TEST_PARENT_' + label + '_NS') in (None, '', os.readlink('/proc/self/ns/' + kind))
    for label, kind in [('MOUNT', 'mnt'), ('NET', 'net'), ('PID', 'pid')]
):
    raise SystemExit('Use the private fixture runner; trigger isolation verification failed.')

ROOT = Path(__file__).resolve().parents[1]
WORKER = ROOT / 'slsmassnotifyserver/bin/sls_mass_notify/sls_trigger_actions.py'
spec = importlib.util.spec_from_file_location('sls_trigger_actions', WORKER)
actions = importlib.util.module_from_spec(spec)
spec.loader.exec_module(actions)


class TriggerActions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
        subprocess.run(['ip', 'address', 'add', '192.168.240.10/32', 'dev', 'lo'], check=True)
        cls.directory = Path('/var/lib/asterisk/approved-script-fixtures')
        cls.directory.mkdir(mode=0o755)
        cls.directory.chmod(0o755)
        cls.worker_path = cls.directory / 'sls_trigger_actions.py'
        cls.worker_path.write_bytes(WORKER.read_bytes())
        cls.worker_path.chmod(0o644)

    def worker(self, action, event=None, timeout=15, worker_path=None):
        value = {'action': action, 'event': event or {'event_id':'test','message':'fixture only'}}
        result = subprocess.run(['/usr/sbin/runuser', '-u', 'nobody', '--', '/usr/bin/python3', str(worker_path or self.worker_path)],
            input=json.dumps(value), capture_output=True, text=True, timeout=timeout,
            env={'PATH':'/usr/bin:/bin','SHOULD_NOT_REACH_SCRIPT':'secret','PYTHONDONTWRITEBYTECODE':'1'})
        self.assertTrue(result.stdout, result.stderr)
        return json.loads(result.stdout)

    def script(self, text, extension='sh'):
        path = self.directory / ('script-' + os.urandom(8).hex() + '.' + extension)
        path.write_text(text); path.chmod(0o644)
        return {'enabled':True,'kind':'script','path':str(path),'sha256':hashlib.sha256(path.read_bytes()).hexdigest(),
            'execution_mode':'trusted'}

    def test_restricted_command_passes_the_sealed_script_and_disables_nested_user_namespaces(self):
        def fixture_path(value):
            return Path('/usr/bin/false') if value == '/usr/bin/bwrap' else Path(value)
        with mock.patch.object(actions, 'Path', side_effect=fixture_path):
            command = actions.restricted_command(9, '/bin/bash')
            javascript = actions.restricted_command(9, '/usr/bin/node')
        self.assertNotIn('/usr/share/nodejs', javascript)
        builtin = '/usr/share/nodejs/cjs-module-lexer/lexer.js'
        if Path(builtin).is_file():
            self.assertIn(builtin, javascript)
            self.assertNotIn(builtin, command)
        for flag in ('--unshare-all', '--unshare-user', '--disable-userns'):
            self.assertIn(flag, command)
        start = command.index('--ro-bind-data')
        self.assertEqual(command[start:start + 3], ['--ro-bind-data', '9', '/run/action.sh'])
        if Path('/lib64').is_symlink() and Path('/usr/lib64').is_dir():
            self.assertIn('/usr/lib64', command)

    def test_restricted_mode_requires_isolation_without_fallback(self):
        action=self.script('echo SHOULD_NOT_RUN\n');action['execution_mode']='restricted'
        if not Path('/usr/bin/bwrap').exists():
            result=self.worker(action)
            self.assertEqual(result['state'],'failed');self.assertIn('No unrestricted fallback',result['detail'])
            self.assertNotIn('SHOULD_NOT_RUN',result['detail'])
        else:
            command=actions.restricted_command(7,'/bin/bash')
            self.assertIn('--unshare-all',command);self.assertIn('--disable-userns',command)
            self.assertNotIn('/etc',command);self.assertNotIn('/var/lib/asterisk',command)

    def test_omitted_execution_mode_is_restricted_not_trusted(self):
        action=self.script('echo SHOULD_NOT_RUN\n')
        action.pop('execution_mode')
        if not Path('/usr/bin/bwrap').exists():
            result=self.worker(action)
            self.assertEqual(result['state'],'failed')
            self.assertIn('No unrestricted fallback',result['detail'])

    def test_actual_restricted_script_when_private_binary_is_supplied(self):
        binary=os.environ.get('SLS_BWRAP_FIXTURE','')
        if not binary:self.skipTest('Supply the private verified Debian bubblewrap binary for kernel qualification.')
        self.assertTrue(Path(binary).is_file())
        subprocess.run(['mount','--bind',binary,'/usr/bin/false'],check=True,timeout=5)
        try:
            probe=subprocess.run(['/usr/sbin/runuser','-u','nobody','--','/usr/bin/false','--unshare-user','--ro-bind','/','/','--','/bin/true'],capture_output=True,text=True,timeout=5,cwd='/')
            if probe.returncode and any(message in probe.stderr for message in ['Operation not permitted','kernel does not allow non-privileged user namespaces']):self.skipTest('The current kernel denies unprivileged user namespaces; no unrestricted fallback is permitted.')
            self.assertEqual(probe.returncode,0,probe.stderr)
            worker=self.directory/'restricted-wire.py'
            source=WORKER.read_text();old="binary=Path('/usr/bin/bwrap')";self.assertIn(old,source)
            worker.write_text(source.replace(old,"binary=Path('/usr/bin/false')"));worker.chmod(0o644)
            action=self.script('test -z "${SHOULD_NOT_REACH_SCRIPT:-}" || exit 11\ntest ! -e /var/lib/asterisk || exit 12\ntest ! -e /etc/sls-mass-notify || exit 13\nprintf private > /tmp/in-sandbox-only\n/usr/bin/python3 -I -c \'import socket; s=socket.socket(); s.settimeout(1); assert s.connect_ex(("192.168.240.10",9)) != 0\'\n')
            action['execution_mode']='restricted'
            result=self.worker(action,worker_path=worker)
            self.assertEqual(result['state'],'completed',result)
            self.assertFalse(Path('/tmp/in-sandbox-only').exists())
            javascript = self.script(
                'const fs = require("fs"); const event = JSON.parse(fs.readFileSync(0, "utf8"));'
                'if (event.message !== "fixture only" || fs.existsSync("/var/lib/asterisk")) process.exit(9);',
                'js')
            javascript['execution_mode'] = 'restricted'
            js_result = self.worker(javascript, worker_path=worker)
            self.assertEqual(js_result['state'], 'completed', js_result)
        finally:subprocess.run(['umount','/usr/bin/false'],check=True,timeout=5)

    def test_script_requires_unprivileged_account(self):
        action = self.script('exit 0\n')
        with self.assertRaises(actions.ActionError): actions.run_script(action, {})
        self.assertEqual(self.worker(action)['state'], 'completed')

    def test_script_input_and_environment(self):
        action = self.script('test -z "${SHOULD_NOT_REACH_SCRIPT:-}" || exit 5\nIFS= read -r input\nprintf "%s" "$input" | /usr/bin/python3 -c \'import json,sys; d=json.load(sys.stdin); assert d["message"] == "$(touch /tmp/should-not-exist)"\'\n')
        self.assertEqual(self.worker(action, {'message':'$(touch /tmp/should-not-exist)'})['state'],'completed')
        self.assertFalse(Path('/tmp/should-not-exist').exists())

    def test_javascript(self):
        action = self.script("let raw='';process.stdin.on('data',d=>raw+=d);process.stdin.on('end',()=>{if(JSON.parse(raw).event_id!=='test')process.exit(7);});\n", 'js')
        self.assertEqual(self.worker(action)['state'],'completed')

    def test_cap_batch_through_php_worker_and_real_adapters(self):
        """A full-length Unicode event should reach every action exactly once."""
        paths = []

        class Tower(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                paths.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'OK')

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(('192.168.240.10', 0), Tower)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        account = pwd.getpwnam('nobody')
        runtime = self.directory / 'private-runtime'
        runtime.mkdir(mode=0o700)
        worker = runtime / self.worker_path.name
        worker.write_bytes(self.worker_path.read_bytes())
        worker.chmod(0o600)
        for path in (runtime, worker):
            os.chown(path, account.pw_uid, account.pw_gid)
        js = self.script("""
            const input = JSON.parse(require('fs').readFileSync(0,'utf8'));
            if (!input.is_test || input.message !== 'ñ'.repeat(100) + '\\n\\n' + 'ñ'.repeat(1896) + '\\n\\n' + '📣'.repeat(1000)) process.exit(5);
        """, 'js')
        php = r'''
        require $argv[1].'/slsmassnotifyserver/Automations.php';
        define('PRIVATE_RUNTIME',$argv[2]);
        if(!posix_initgroups('nobody',(int)$argv[3]) || !posix_setgid((int)$argv[3]) || !posix_setuid((int)$argv[4]) || posix_geteuid()===0){exit(2);}
        class TriggerFixture {
            use \FreePBX\modules\SlsAutomations;
            const RUNTIME_DIR=PRIVATE_RUNTIME;
            function __construct(private array $settings){}
            function getActiveSettings(){return $this->settings;}
            protected function automationStoreDirectory():string{return PRIVATE_RUNTIME.'/automations';}
            function service(){return $this->automationService();}
        }
        $actions=json_decode(stream_get_contents(STDIN),true,16,JSON_THROW_ON_ERROR);
        $rule=\SLS\MassNotify\AutomationConfig::rule(['id'=>'trg_'.str_repeat('a',24),'kind'=>'cap','enabled'=>true,
            'name'=>'Office CAP','allow_tests'=>true,'event'=>'Fixture','sender'=>'site@example.org',
            'feed_url'=>'https://alerts.example.org/feed','action_ids'=>array_column($actions,'id')]);
        $worker=(new TriggerFixture(['runtime_enabled'=>true,'automations'=>['rules'=>[$rule],'actions'=>$actions]]))->service();
        $xml='<alert xmlns="urn:oasis:names:tc:emergency:cap:1.2"><identifier>test-one</identifier><sender>site@example.org</sender><sent>'.gmdate('c').'</sent>'
            .'<status>Test</status><msgType>Alert</msgType><scope>Public</scope><info><event>Fixture</event><expires>'.gmdate('c',time()+300).'</expires>'
            .'<headline>'.str_repeat('ñ',100).'</headline><description>'.str_repeat('ñ',1896).'</description><instruction>'.str_repeat('📣',1000).'</instruction></info></alert>';
        $row=$worker->ingestCap($rule,$xml)['queued'][0];
        $first=$worker->process($row['id']);
        $second=$worker->process($row['id']);
        if($first!==$second){exit(3);}
        echo json_encode([$first['state'],$first['results']]);
        '''
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
                receiver.bind(('192.168.240.10', 0))
                receiver.settimeout(.4)
                devices = [js, {'kind':'brightsign_udp', 'host':'192.168.240.10', 'port':receiver.getsockname()[1], 'message':'test.route'},
                           {'kind':'patlite_nhv','host':'192.168.240.10','port':server.server_port,'scheme':'http','led':'12000','clear':False}]
                for number, item in enumerate(devices):
                    item.update(id='act_'+format(number, '024x'), enabled=True, name='Fixture '+str(number))
                result = subprocess.run(['/usr/bin/php','-r',php,str(ROOT),str(runtime),str(account.pw_gid),str(account.pw_uid)],
                    input=json.dumps(devices), capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode, 0, result.stderr)
                state, receipts = json.loads(result.stdout)
                self.assertEqual(state, 'complete', receipts)
                self.assertEqual([receipts[item['id']]['state'] for item in devices], ['completed','submitted','submitted'])
                self.assertEqual(paths, ['/api/control?led=12000'])
                self.assertEqual(receiver.recvfrom(256)[0], b'test.route')
                with self.assertRaises(socket.timeout):
                    receiver.recvfrom(256)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_changed_hash_link_and_permissions(self):
        action = self.script('exit 0\n'); Path(action['path']).write_text('exit 2\n')
        self.assertEqual(self.worker(action)['state'],'failed')
        Path(action['path']).chmod(0o666)
        self.assertEqual(self.worker(action)['state'],'failed')
        Path(action['path']).unlink(); Path(action['path']).symlink_to('/etc/passwd')
        self.assertEqual(self.worker(action)['state'],'failed')
        action = self.script('exit 0\n'); os.link(action['path'], action['path']+'.link')
        self.assertEqual(self.worker(action)['state'],'failed')

    def test_output_and_timeout_boundaries(self):
        action = self.script('/usr/bin/yes unsafe-output\n')
        self.assertEqual(self.worker(action)['state'],'uncertain')
        action = self.script('sleep 90 &\nwait\n')
        self.assertEqual(self.worker(action)['state'],'uncertain')

    def test_nonzero_script_is_not_success(self):
        result = self.worker(self.script('exit 23\n'))
        self.assertEqual(result['state'],'failed'); self.assertEqual(result['exit_code'],23)

    def test_brightsign_actual_datagram(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
            receiver.bind(('192.168.240.10',0)); receiver.settimeout(2)
            result = actions.execute({'enabled':True,'kind':'brightsign_udp','host':'192.168.240.10','port':receiver.getsockname()[1],'message':'fixture-event'}, {})
            self.assertEqual(result['state'],'submitted'); self.assertEqual(receiver.recvfrom(256)[0], b'fixture-event')

    def test_patlite_exact_command_and_redirect_refusal(self):
        paths = []; status = [200]
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                paths.append(self.path); self.send_response(status[0]); self.send_header('Location','http://127.0.0.1/never'); self.end_headers(); self.wfile.write(b'OK')
            def log_message(self, *args): pass
        server = http.server.HTTPServer(('192.168.240.10',0),Handler)
        thread = threading.Thread(target=server.serve_forever,daemon=True); thread.start()
        try:
            action = {'enabled':True,'kind':'patlite_nhv','host':'192.168.240.10','port':server.server_port,'scheme':'http','led':'12000','clear':False}
            self.assertEqual(actions.execute(action,{})['state'],'submitted'); self.assertEqual(paths[-1],'/api/control?led=12000')
            action['clear']=True; actions.execute(action,{}); self.assertEqual(paths[-1],'/api/control?clear=1')
            status[0]=302; self.assertEqual(actions.execute(action,{})['state'],'failed'); self.assertEqual(len(paths),3)
        finally: server.shutdown(); server.server_close(); thread.join()

    def test_denied_targets_and_payloads(self):
        for host in ('127.0.0.1','169.254.169.254','8.8.8.8','224.0.0.1','192.168.1.255','192.168.1.0','localhost','192.168.1.2/other'):
            with self.assertRaises(actions.ActionError): actions.execute({'enabled':True,'kind':'brightsign_udp','host':host,'port':5000,'message':'x'}, {})
        with self.assertRaises(actions.ActionError): actions.execute({'enabled':False,'kind':'script'}, {})


if __name__ == '__main__': unittest.main()
