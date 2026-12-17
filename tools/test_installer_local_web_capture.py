#!/usr/bin/python3
"""Root inspection passes bounded nonsecret route authority to the web UID."""
import ast
import http.server
import json
import os
from pathlib import Path
import pwd
import shutil
import signal
import socket
import subprocess
import tarfile
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
import unittest

if os.environ.get('SLS_TEST_NAMESPACE')!='entered': raise RuntimeError('Use the isolated wrapper')
ROOT=Path(__file__).resolve().parents[1]


class RootRouteCapture(unittest.TestCase):
    def native_environment(self,tmp):
        # Apache derives the unnamed identity via this machine hostname.
        # Resolve it inside the isolated namespace without a DNS server.
        hosts=Path(tmp)/'hosts'
        hosts.write_text('127.0.0.1 localhost\n192.0.2.24 '+socket.gethostname()+'\n')
        subprocess.run(['mount','--bind',str(hosts),'/etc/hosts'],check=True)
        self.addCleanup(subprocess.run,['umount','/etc/hosts'],check=True)
        return {**os.environ,'APACHE_CONFDIR':tmp,'APACHE_ENVVARS':tmp+'/none',
                'APACHE_RUN_DIR':tmp,'APACHE_LOCK_DIR':tmp,'APACHE_RUN_USER':'asterisk',
                'APACHE_RUN_GROUP':'asterisk','APACHE_PID_FILE':tmp+'/pid'}

    def test_sangoma_custom_admin_and_service_routes(self):
        fixture=json.loads((ROOT/'tools/fixtures/freepbx17-sangoma-custom-acp-route.json').read_text())
        installer=(ROOT/'tools/install_release.sh').read_text()
        block=installer.split('capture_local_web_probe_authority() {',1)[1].split('\n}\n',1)[0]
        sanitizer=block.split("| /usr/bin/python3 -I -c '\n",1)[1].split("\n')\"",1)[0]
        guarded='\n'.join(fixture['form_guard'])
        def inspect(config, port=50121):
            dump=fixture['vhosts'].replace(':50121 ',f':{port} ')
            raw=dump+'\n# In file: /fixture/sangoma.conf\n'+config
            parsed=json.loads(subprocess.run(['/usr/bin/python3','-I','-c',sanitizer],input=raw,
                capture_output=True,text=True,timeout=5,check=True).stdout)
            for inventory in (config,parsed['config']):
                routes=self.unnamed_routes(dump,inventory,fixture['public_host'])
                yield {k:{i['connect_url'] for i in values} for k,values in routes.items()}
        for port,scheme,listener,hosts in [(50121,'http','50121',['127.0.0.1','[::1]']),
                (80,'http','127.0.0.1:80',['127.0.0.1']),(443,'https','[::1]:443',['[::1]']),
                (50443,'https','50443',['127.0.0.1','[::1]'])]:
            config=fixture['config'].replace('Listen 50121','Listen '+listener).replace(
                '<VirtualHost *:50121>',f'<VirtualHost *:{port}>'+('\nSSLEngine on' if scheme=='https' else ''))
            for observed in inspect(config,port):
                expected={f'{scheme}://{address}:{port}' for address in hosts}
                self.assertEqual(observed,{'api':expected,'media':expected})
        for change in (guarded.replace('[NC]','[NC,OR]'),guarded.replace('>100000','>50'),
                       guarded.replace('[F,L]','[F,L,NE]'),guarded.splitlines()[-1],
                       guarded.replace('>100000','>100000 [OR]'),guarded.replace('.* - ','^ /different ')):
            for observed in inspect(fixture['config'].replace(guarded,change)):
                self.assertEqual(observed,{'api':set(),'media':set()})

    def test_internal_dispatch_changes_never_authorize_directory_credentials(self):
        base='Listen 50121\n<VirtualHost *:50121>\nDocumentRoot /var/www/html\n'
        native='*:50121 192.0.2.15 (/fixture/pbx.conf:1)'
        for directive in ('DirectoryIndex /other/service','DirectoryIndex custom.php index.php',
                          'DirectoryIndexRedirect permanent','FallbackResource /other/service',
                          'Action application/x-httpd-php /other/service',
                          'UnclassifiedRouteModule enabled','Unclassified_Module enabled',
                          '<Directory />\nRequire all denied\n</Directory>',
                          '<Location /api/sls-mass-notify/index.php>\nRequire all denied\n</Location>'):
            with self.subTest(directive=directive):
                self.assertEqual(self.unnamed_routes(native,base+directive+'\n</VirtualHost>\n','pbx')['api'],[])

    def test_per_directory_configuration_matches_the_reviewed_route(self):
        with tempfile.TemporaryDirectory(dir='/run',prefix='sls-apache-override-') as tmp:
            root=Path(tmp); root.chmod(0o755)
            # A fresh Apache host has a document root but no SLL API directory.
            # Build the entire route in the fixture before exposing it to PHP.
            api=root/'api'/'sls-mass-notify'
            api.mkdir(parents=True)
            api.parent.chmod(0o755); api.chmod(0o755)
            mount=Path('/var/www/html')
            subprocess.run(['mount','--bind',tmp,str(mount)],check=True)
            try:
                access=api/'.htaccess'
                access.write_bytes((ROOT/'slsmassnotifyserver/api/sls-mass-notify/.htaccess').read_bytes()); access.chmod(0o644)
                self.assertTrue(self.unnamed_routes()['api'])
                access.write_text('DirectoryIndex custom.php')
                self.assertFalse(self.unnamed_routes()['api'])
            finally:
                subprocess.run(['umount',str(mount)],check=True)

    def test_repair_qualifies_each_requested_path_and_authenticates_the_error_body(self):
        source=(ROOT/'slsmassnotifyserver/Slsmassnotifyserver.class.php').read_text()
        method=source.split('private function verifyNativePostRestoreIntegration(',1)[1].split('private function verifyNativeLocalApiAuthentication(',1)[0]
        self.assertIn('nativeLocalApiProbeResponses($settings, $path,',method)
        self.assertIn('SlsLocalWebProbe::installerResponseMatches($path,',method)
        page='/api/sipnotify/desktop/page'
        self.assertIn(page,method)
        installer=(ROOT/'tools/install_release.sh').read_text()
        self.assertIn('"'+page+'"',installer)
        self.assertIn('verify_local_api_route '+page+' ',installer)
        self.assertNotIn('SlsLocalWebProbe::targets($probeHost)',method)
        reload=method[method.index('if ($rootChecks)',method.index('hasCanonicalSlsUserCron')):method.index('$dialplanText =')]
        self.assertIn('--private-reload /usr/sbin/runuser -u asterisk --',reload)
        self.assertIn('SLS_MASS_NOTIFY_PRESERVE_PENDING=1',reload)
        self.assertEqual(method.count('/usr/sbin/fwconsole reload'),1)
        self.assertLess(reload.index('/usr/sbin/fwconsole reload'),reload.index('\n\t\t}\n'))
        self.assertGreater(reload.index('dialplan show sls-alert-audio'),reload.index('\n\t\t}\n'))
        desktop=source.split('private function verifyNativeLocalApiAuthentication(',1)[1].split('private function nativeLocalApiProbeResponses(',1)[0]
        self.assertIn('SlsDesktopTransportProbe::verify($desktopClient, $responses)',desktop)
        self.assertIn('$this->nativeLocalApiProbeResponses(',desktop)
        self.assertIn('$transport !== 0 && $transport !== 4',desktop)


    def test_operator_portal_qualifies_its_own_directory_index(self):
        native='127.0.0.1:50443 pbx (/fixture/admin.conf:1)'
        conf='Listen 127.0.0.1:50443\n<VirtualHost 127.0.0.1:50443>\nServerName pbx\nDocumentRoot /var/www/html\nSSLEngine on\n'
        for directive,expected in [('',1),('<Location /mass-notify/index.php>\nRequire all denied\n</Location>',0)]:
            php=r"""require $argv[1]; echo count(\FreePBX\modules\SlsLocalWebProbe::targets("pbx",$argv[2],$argv[3],"/mass-notify/"));"""
            result=subprocess.run(['/usr/bin/php','-r',php,str(ROOT/'slsmassnotifyserver/LocalWebProbe.php'),native,
                conf+directive+'\n</VirtualHost>'],capture_output=True,text=True,check=True)
            self.assertEqual(int(result.stdout),expected)

    def test_canonical_portal_redirect_applies_only_to_its_literal_host(self):
        fixture=json.loads((ROOT/'tools/fixtures/freepbx17-sangoma-custom-acp-route.json').read_text())
        source=(ROOT/'tools/install_release.sh').read_text().split('capture_local_web_probe_authority() {',1)[1]
        sanitizer=source.split("| /usr/bin/python3 -I -c '\n",1)[1].split("\n')\"",1)[0]
        cond=r'RewriteCond %{HTTP_HOST} ^legacy\.example\.test(?::[0-9]+)?$ [NC]'
        rule='RewriteRule ^ https://pbx.invalid%{REQUEST_URI} [R=308,L,NE]'
        php=r"""require $argv[1]; echo count(\FreePBX\modules\SlsLocalWebProbe::targets($argv[2],$argv[3],$argv[4],"/mass-notify/"));"""
        for guard,host,expected in [(cond,'canonical.example.test',2),(cond,'legacy.example.test',0),
                                   (cond.replace('[NC]','[NC,OR]')+'\nRewriteCond %{HTTP:X-Unknown} ^yes$','canonical.example.test',0),
                                   (cond.replace('legacy','leg.*'),'canonical.example.test',0)]:
            raw=fixture['config'].replace('RewriteEngine On','RewriteEngine On\n'+guard+'\n'+rule)
            # Default Debian MIME type associations also scope this DirectoryIndex.
            raw='AddType text/html .html\n'+raw
            data=fixture['vhosts']+'\n# In file: /fixture/site.conf\n'+raw
            result=subprocess.run(['/usr/bin/python3','-I','-c',sanitizer],input=data,capture_output=True,text=True,check=True)
            for config in (raw,json.loads(result.stdout)['config']):
                r=subprocess.run(['/usr/bin/php','-r',php,str(ROOT/'slsmassnotifyserver/LocalWebProbe.php'),
                                  host,fixture['vhosts'],config],capture_output=True,text=True,check=True)
                self.assertEqual(int(r.stdout),expected,(guard,host))

    def test_loopback_peer_guard_and_legacy_admin_redirect(self):
        native = '*:443 pbx (/fixture/admin.conf:1)\n alias notify.example.test'
        site = ('Listen 443\n<VirtualHost *:443>\nServerName pbx\nServerAlias notify.example.test\n'
                'SSLEngine on\nDocumentRoot /var/www/html\n')
        peer = "%{CONN_REMOTE_ADDR}"
        excluded = f"! ({peer} -ipmatch '192.0.2.0/24' || {peer} == '127.0.0.1' || {peer} == '::1')"
        redirect = r'RedirectMatch 302 "^/admin(?:/?|/(?:config|index|ajax)\.php(?:/.*)?)$" "https://login.example.test/admin/config.php"'
        legacy = (r'RewriteCond %{HTTP_HOST} ^legacy\.example\.test(?::[0-9]+)?$ [NC]' + '\n'
                  + r'RewriteCond %{REQUEST_URI} ^/($|admin(/?|/(config|index|ajax)\.php(/.*)?)$) [NC]' + '\n'
                  + 'RewriteRule ^ https://login.example.test%{REQUEST_URI} [R=302,L,NE]')
        sanitizer=ROOT/'slsmassnotifyserver/bin/sls_mass_notify/sls_apache_probe_inventory.py'
        for condition, alternate, host, expected in [
                (excluded, '', 'notify.example.test', 2),
                ("%{HTTPS} == 'on' && "+excluded, '', 'notify.example.test', 2),
                (excluded.replace('::1', '::2'), '', 'notify.example.test', 0),
                (excluded.replace('CONN_REMOTE_ADDR','REMOTE_ADDR'), '', 'notify.example.test', 0),
                (excluded.replace('||', '&&'), '', 'notify.example.test', 0),
                (excluded, '<Else>\n'+redirect+'\n</Else>', 'notify.example.test', 0),
                (excluded, '', 'legacy.example.test', 0)]:
            raw=(site+'ServerAlias legacy.example.test\n'+legacy+'\n<If "'+condition+'">\n'+redirect
                 +'\n</If>\n'+alternate+'\n</VirtualHost>')
            projected=json.loads(subprocess.check_output(['/usr/bin/python3','-I',str(sanitizer)],text=True,
                input=native+'\n# In file: /fixture/admin.conf\n'+raw))['config']
            self.assertNotIn('192.0.2.0/24',projected)
            self.assertNotIn('login.example.test',projected)
            for config in (raw,projected):
                result=self.unnamed_routes(native,config,host,'/admin/config.php')
                self.assertEqual(len(result['media']),expected,(condition,alternate,host,config==projected))

    def test_split_origin_policy_binds_only_an_explicit_tls_name(self):
        native = '*:443 pbx.example.test (/fixture/admin.conf:1)'
        site = ('Listen 443\n<VirtualHost *:443>\nServerName pbx.example.test\n'
                'SSLEngine on\nDocumentRoot /var/www/html\n</VirtualHost>')
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); policy=root/'origin.conf'; helper=root/'probe.php'
            helper.write_text((ROOT/'slsmassnotifyserver/LocalWebProbe.php').read_text().replace(
                '/etc/sls-mass-notify-apache-origin.conf',str(policy)))
            public='notify.example.test'; origin='pbx.example.test'
            program=r"""require $argv[1];try{$r=\FreePBX\modules\SlsLocalWebProbe::targets($argv[2],$argv[3],$argv[4],'/admin/config.php');echo json_encode(array_column($r,'host'));}catch(\Throwable $e){echo $e->getMessage();}"""
            def run(host=public,authority=native,config=site,diagnostic=False,path='/admin/config.php'):
                source = program.replace("'/admin/config.php'", "$argv[5]")
                if diagnostic:
                    source = source.replace('::targets(', '::diagnosticTargets(')
                return subprocess.check_output(['php','-r',source,str(helper),host,authority,config,path],text=True)
            self.assertEqual(json.loads(run()),[])
            unnamed = run(host='')
            policy.write_text(json.dumps({'public_host':public,'origin_host':origin}));policy.chmod(0o644)
            self.assertEqual(json.loads(run()),[origin,origin])
            self.assertEqual(run(host=''), unnamed)
            self.assertEqual(json.loads(run(host='', diagnostic=True)), [origin,origin])
            self.assertEqual(json.loads(run(host='', diagnostic=True, path='/api/sls-mass-notify/')), [origin,origin])
            self.assertEqual(json.loads(run(host='other.example.test', diagnostic=True)), [])
            self.assertEqual(json.loads(run(host='', diagnostic=True, config=site.replace('SSLEngine on','SSLEngine off'))), [])
            self.assertEqual(run(host='', diagnostic=True, path='/api/sipnotify/desktop'), 'Unsupported diagnostic route.')
            self.assertEqual(json.loads(run(host='other.example.test')),[])
            self.assertEqual(json.loads(run(config=site.replace('SSLEngine on','SSLEngine off'))),[])
            self.assertEqual(json.loads(run(config=site.replace('ServerName '+origin,'ServerName other\nServerAlias *.example.test'),
                                            authority=native.replace(origin,'other'))),[])
            self.assertEqual(json.loads(run(config=site.replace('ServerName '+origin,''))),[])
            self.assertEqual(json.loads(run(config=site.replace('SSLEngine on','SSLEngine on\nRequire all denied'))),[])
            policy.chmod(0o666);self.assertEqual(run(),'apache_origin_policy_invalid')
            self.assertEqual(run(host='', diagnostic=True), 'apache_origin_policy_invalid');policy.chmod(0o644)
            target=root/'other';policy.rename(target);policy.symlink_to(target);self.assertEqual(run(),'apache_origin_policy_invalid')
            policy.unlink();policy.write_text('{"bad":true}');self.assertEqual(run(),'apache_origin_policy_invalid')

    def test_legacy_admin_redirect_matches_in_raw_and_projected_inventory(self):
        native = '*:443 origin.example.test (/fixture/admin.conf:1)'
        site = ('Listen 443\n<VirtualHost *:443>\nServerName origin.example.test\n'
                'ServerAlias legacy.example.test\nSSLEngine on\nDocumentRoot /var/www/html\n'
                r'RewriteCond %{HTTP_HOST} ^legacy\.example\.test(?::[0-9]+)?$ [NC]' + '\n'
                r'RewriteCond %{REQUEST_URI} ^/($|admin(/?|/(config|index|ajax)\.php(/.*)?)$) [NC]' + '\n'
                'RewriteRule ^ https://dashboard.example.test/admin/config.php [R=302,L,NE]\n</VirtualHost>')
        sanitizer=ROOT/'slsmassnotifyserver/bin/sls_mass_notify/sls_apache_probe_inventory.py'
        for raw in (site, site.replace('[NC]\nRewriteCond', '[NC,OR]\nRewriteCond'),
                    site.replace('R=302,L,NE','P,L')):
            projected=json.loads(subprocess.check_output(['/usr/bin/python3','-I',str(sanitizer)],text=True,
                input=native+'\n# In file: /fixture/admin.conf\n'+raw))['config']
            for config in (raw,projected):
                for host in ('origin.example.test','legacy.example.test'):
                    routes=self.unnamed_routes(native,config,host,'/admin/config.php')
                    self.assertEqual(len(routes['media']),2 if raw==site and host=='origin.example.test' else 0)

    def test_desktop_check_uses_only_the_qualified_desktop_origin(self):
        native='*:443 origin.example.test (/fixture/admin.conf:1)'
        site=('Listen 443\n<VirtualHost *:443>\nServerName origin.example.test\n'
              'SSLEngine on\nDocumentRoot /var/www/html\n</VirtualHost>')
        # Record cURL initialization without opening a connection.
        program=r'''namespace FreePBX\modules;
            function curl_init($url) { $GLOBALS['requests'][]=$url; return false; }
            require $argv[1]; require $argv[2];
            putenv('SLS_LOCAL_WEB_VHOST_DUMP='.$argv[3]);
            putenv('SLS_LOCAL_WEB_CONFIG_DUMP='.$argv[4]);
            $requests=[];
            SlsAdvertisedAddress::checkLocalHttps(['public_pbx_host'=>'desktop.example.test',
                'sipnotify'=>['base_url'=>'https://desktop.example.test:8443/api/sipnotify']]);
            echo json_encode($requests);'''
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); policy=root/'origin.conf'; helper=root/'probe.php'
            helper.write_text((ROOT/'slsmassnotifyserver/LocalWebProbe.php').read_text().replace(
                '/etc/sls-mass-notify-apache-origin.conf',str(policy)))
            def run(extra=''):
                config=site.replace('</VirtualHost>',extra+'\n</VirtualHost>')
                return json.loads(subprocess.check_output(['php','-r',program,str(helper),
                    str(ROOT/'slsmassnotifyserver/AdvertisedAddress.php'),native,config],text=True))
            self.assertEqual(run(),[])
            policy.write_text(json.dumps({'public_host':'desktop.example.test','origin_host':'origin.example.test'}))
            policy.chmod(0o644)
            expected=['https://origin.example.test/api/sipnotify/desktop']*2
            self.assertEqual(run(),expected)
            self.assertEqual(run('ProxyPass /api/sls-mass-notify/ http://example.invalid/'),expected)
            for path in ('/api/sipnotify/desktop','/api/sipnotify/index.php'):
                self.assertEqual(run('ProxyPass '+path+' http://example.invalid/'),[])

    def test_freepbx_gui_uses_its_own_qualified_paths_before_or_after_activation(self):
        shell=(ROOT/'tools/install_release.sh').read_text()
        wrapper=shell.split('preflight_local_web_authority() {',1)[1].split('local_web_probe() {',1)[0]
        self.assertIn('"/admin/config.php"',wrapper.split('$paths=',1)[1].split(';',1)[0])
        self.assertIn('if ($path === "/admin/config.php")',wrapper)
        self.assertIn('SLS_ADMIN_WEB_ROUTES="$result"',wrapper)

    def test_alias_with_vhost_proxy_and_client_certificate_header_cleanup(self):
        native = '*:443 pbx (/fixture/admin.conf:1)\n alias admin.example.test'
        site = ('Listen 443\n<VirtualHost *:443>\nServerName pbx\nServerAlias admin.example.test\n'
                'SSLEngine on\nDocumentRoot /var/www/html\n')
        cleanup = 'RequestHeader unset X-Client-Verify\nRequestHeader unset X-Client-S-DN'
        proxy = 'ProxyPreserveHost On'
        sanitizer = ROOT/'slsmassnotifyserver/bin/sls_mass_notify/sls_apache_probe_inventory.py'
        for directives, count in [
                ('', 2), (proxy, 2), (cleanup, 2), (proxy+'\n'+cleanup, 2),
                ('ProxyPreserveHost "On"', 2),
                ("RequestHeader 'unset' 'X-Client-Verify:'", 2),
                ('RequestHeader "unset" "X-Client-S-DN"', 2),
                ('RequestHeader unset X-Client-S-DN:', 2),
                ('RequestHeader "unset X-Client-Verify"', 0),
                ('RequestHeader unset "X-Client-Verify:" early', 2),
                ('RequestHeader unset X-Client-Verify::', 0),
                ('RequestHeader unset "X-Client-S-DN " ', 0),
                ('<Location /epm/>\n'+proxy+'\n</Location>', 2),
                (proxy+'\nProxyPass / http://other.invalid/', 0),
                (cleanup+'\nRequire all denied', 0),
                ('RequestHeader unset Authorization', 0),
                ('RequestHeader unset X-Client-Verify early', 2),
                ('RequestHeader unset X-Client-Verify early other', 0),
                ('RequestHeader unset X-Client-Verify env=early', 0),
                ('RequestHeader set X-Client-Verify SUCCESS', 0)]:
            raw = site + directives + '\n</VirtualHost>'
            projected = json.loads(subprocess.check_output(
                ['/usr/bin/python3','-I',str(sanitizer)], text=True,
                input=native+'\n# In file: /fixture/admin.conf\n'+raw))
            for config in (raw, projected['config']):
                with self.subTest(directives=directives, sanitized=config!=raw):
                    routes = self.unnamed_routes(native, config, 'admin.example.test', '/admin/config.php')
                    for kind in ('api', 'media'):
                        self.assertEqual(len(routes[kind]), count)
                        self.assertTrue(all(row['host']=='admin.example.test' for row in routes[kind]))

    def test_litenet_reverse_mappings_and_early_headers_on_every_dispatch_path(self):
        native = '*:443 admin.example.test (/fixture/ssl.conf:1)\n alias pbx.example.test'
        site = ('Listen 443\n<VirtualHost *:443>\nServerName admin.example.test\n'
                'ServerAlias pbx.example.test\nDocumentRoot /var/www/html\nSSLEngine on\n'
                'ProxyPreserveHost On\nRequestHeader unset X-Client-Verify early\n'
                'RequestHeader unset X-Client-S-DN early\n')
        paths = ['/admin/config.php', '/api/sls-mass-notify/', '/api/sipnotify/desktop/stream',
                 '/api/sipnotify/desktop', '/api/sipnotify/desktop/page', '/api/sls-mass-notify/sms-callback.php',
                 '/sls_mass_notify/installer-probe.png', '/mass-notify/']
        php = r"""require $argv[1]; $data=json_decode(stream_get_contents(STDIN),true,16,JSON_THROW_ON_ERROR);
            foreach ($data['paths'] as $path) {
                $routes=\FreePBX\modules\SlsLocalWebProbe::targets('pbx.example.test',$data['vhosts'],$data['config'],$path);
                $result[$path]=array_column($routes,'connect_url');
            } echo json_encode($result,JSON_THROW_ON_ERROR);"""
        sanitizer = ROOT/'slsmassnotifyserver/bin/sls_mass_notify/sls_apache_probe_inventory.py'
        destination = 'https://backend-fixture.invalid/private-backend/'
        reverse = ('ProxyPassReverse /callGen/ '+destination+'\nProxyPassReverse "/ws" '
                   '"wss://backend-fixture.invalid/socket"\nProxyPassReverse /epm/ '+destination+'\n')
        for line, denied in [
                ('', []), ('ProxyPassReverse /admin '+destination, paths[:1]),
                ('ProxyPassReverse /api/sipnotify/index.php '+destination, paths[2:5]),
                ('ProxyPassReverse /api/sipnotify/desktop/page '+destination, paths[3:5]),
                ('ProxyPassReverse /api/sls-mass-notify/media.php '+destination, [paths[1], paths[6]]),
                ('ProxyPassReverse /mass-notify/index.php '+destination, [paths[-1]]),
                ('ProxyPassReverse / '+destination, paths), ('ProxyPassReverse /epm/ '+destination+' interpolate', paths),
                ('ProxyPassReverse /epm/../admin '+destination, paths), ('ProxyPassReverse '+destination, paths),
                ('ProxyPass / '+destination, paths), ('RequestHeader set X-Client-Verify SUCCESS', paths)]:
            raw = site+reverse+line+'\n</VirtualHost>'
            projected = json.loads(subprocess.check_output(['/usr/bin/python3','-I',str(sanitizer)],
                input=native+'\n# In file: /fixture/ssl.conf\n'+raw, text=True))
            self.assertNotIn('backend-fixture', projected['config'])
            self.assertNotIn('private-backend', projected['config'])
            for config in [raw, projected['config']]:
                with self.subTest(directive=line, sanitized=config!=raw):
                    actual = json.loads(subprocess.check_output(['/usr/bin/php','-r',php,
                        str(ROOT/'slsmassnotifyserver/LocalWebProbe.php')], text=True,
                        input=json.dumps({'vhosts':native,'config':config,'paths':paths})))
                    self.assertEqual(actual, {p: [] if p in denied else
                        ['https://127.0.0.1:443','https://[::1]:443'] for p in paths})

    def test_admin_static_500_response_preserves_route_authority(self):
        address = '127.0.0.1:50443'
        vhosts = address + ' pbx (/fixture/admin.conf:1)'
        site = f'Listen {address}\n<VirtualHost {address}>\nServerName pbx\nDocumentRoot /var/www/html\n'
        location = r'<LocationMatch "^/(?:admin/(?:config\.php|index\.php)?|ucp/(?:index\.php)?)$">'
        message = 'Fixture private error text. Try again.'
        error = f'ErrorDocument 500 "{message}"'
        sanitizer = ROOT/'slsmassnotifyserver/bin/sls_mass_notify/sls_apache_probe_inventory.py'
        php = r'''require $argv[1]; $i=json_decode(stream_get_contents(STDIN),true,8,JSON_THROW_ON_ERROR);
echo count(\FreePBX\modules\SlsLocalWebProbe::targets("pbx",$i["vhosts"],$i["config"],$argv[2]));'''
        cases = [
            ('ProxyErrorOverride On 500\n' + error, 1),
            (error + '\nProxyErrorOverride On 500', 1),
            ('ProxyErrorOverride Off\nErrorDocument 500 default', 1),
            ('ProxyErrorOverride On\n' + error, 0),
            ('ProxyErrorOverride On 500 503\n' + error, 0),
            ('ProxyErrorOverride On 500\nErrorDocument 500 /custom-error.php', 0),
            ('ProxyErrorOverride On 500\nErrorDocument 500 "https://other.example.test/error"', 0),
            ('ProxyErrorOverride On 500\nErrorDocument 500 "%{REQUEST_URI}"', 0),
            ('ProxyErrorOverride On 500\n' + error + '\nRequire all denied', 0),
        ]
        for directives, expected in cases:
            raw = site + location + '\n' + directives + '\n</LocationMatch>\n</VirtualHost>'
            sanitized = subprocess.run(['/usr/bin/python3','-I',str(sanitizer)],
                input=vhosts+'\n# In file: /fixture/admin.conf\n'+raw, text=True, capture_output=True, check=True)
            projected = json.loads(sanitized.stdout)
            self.assertNotIn(message, projected['config'])
            for inventory in (raw, projected['config']):
                for path, count in [('/admin/config.php', expected), ('/api/sls-mass-notify/', 1)]:
                    with self.subTest(directives=directives,path=path,projected=inventory!=raw):
                        result = subprocess.run(['/usr/bin/php','-r',php,str(ROOT/'slsmassnotifyserver/LocalWebProbe.php'),path],
                            input=json.dumps({'vhosts':vhosts,'config':inventory}),text=True,capture_output=True,check=True)
                        self.assertEqual(int(result.stdout),count)

        # A policy on the API itself retains its existing authorization requirements.
        global_policy = site + 'ProxyErrorOverride On 500\n' + error + '\n</VirtualHost>'
        result = subprocess.run(['/usr/bin/php','-r',php,str(ROOT/'slsmassnotifyserver/LocalWebProbe.php'),'/api/sls-mass-notify/'],
            input=json.dumps({'vhosts':vhosts,'config':global_policy}),text=True,capture_output=True,check=True)
        self.assertEqual(int(result.stdout),0)

    def test_gui_refuses_changed_inventory_before_or_during_the_anonymous_request(self):
        shell=(ROOT/'tools/install_release.sh').read_text()
        proc=shell.split('\nverify_freepbx_web_response() {',1)[1].split('\n}\n',1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);mark=root/'called'
            runtime=root/'fixture/bin/sls_mass_notify';runtime.mkdir(parents=True)
            (runtime/'sls_web_readiness.py').write_text('from pathlib import Path\nPath('+repr(str(mark))+').touch()\nprint(\"ready\")\n')
            for first,second,expect_rc,called in [('a','a',0,True),('b','a',1,False),('a','b',1,True)]:
                with self.subTest(first=first,second=second):
                    mark.unlink(missing_ok=True)
                    functions="verify_freepbx_web_response() {"+proc+"\n}\n"
                    program=functions+"""
set -u
STAGING_DIR=$1; MODULE=fixture; LOG_FILE=$1/probe.log
SLS_ADMIN_WEB_ROUTES='[]'; SLS_ADMIN_WEB_AUTHORITY_DIGEST=$2
i=0; first=$3; second=$4
log() { :; }
capture_local_web_probe_authority() {
  if [ "$i" = 0 ]; then SLS_LOCAL_WEB_AUTHORITY_DIGEST=$first; else SLS_LOCAL_WEB_AUTHORITY_DIGEST=$second; fi
  i=$((i+1))
}
verify_freepbx_web_response
"""
                    result=subprocess.run(['/bin/bash','-c',program,'test',tmp,'a'*64,first*64,second*64],capture_output=True)
                    self.assertEqual(result.returncode,expect_rc)
                    self.assertEqual(mark.exists(),called)

    def test_gui_preflight_reports_the_live_reason_without_private_page_contents(self):
        script = ROOT/'tools/install_release.sh'
        shell = r'''source "$1"
STAGING_DIR="$2"
LOG_FILE="$3"
exec {INSTALL_LOG_FD}>>"$LOG_FILE"
SLS_ADMIN_WEB_ROUTES="$4"
SLS_ADMIN_WEB_AUTHORITY_DIGEST="$(printf %064d 1)"
capture_local_web_probe_authority() { SLS_LOCAL_WEB_AUTHORITY_DIGEST="$SLS_ADMIN_WEB_AUTHORITY_DIGEST"; }
verify_freepbx_web_response
'''
        class Site(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                status = self.server.status if self.headers.get('User-Agent') == 'SLL-Mass-Notify-Installer' else 500
                self.send_response(status)
                self.send_header('Content-Length', str(len(self.server.page)))
                self.end_headers()
                self.wfile.write(self.server.page)
            def log_message(self, *args):
                pass
        cases = ((200, b'<!doctype html><html>Script error: the ionCube Loader is required.</html>',
                  'freepbx_vendor_loader_unavailable'),
                 (200, b'<!doctype html><html>Welcome</html>', 'freepbx_web_response_not_identified'),
                 (500, b'Static admin error', 'freepbx_web_http_500'),
                 (503, b'Service unavailable', 'freepbx_web_http_503'),
                 (200, b'<!doctype html><html><form id="loginform"></form></html>', None))
        with http.server.ThreadingHTTPServer(('127.0.0.1',0),Site) as site, tempfile.TemporaryDirectory() as tmp:
            listener=threading.Thread(target=site.serve_forever,daemon=True)
            listener.start()
            routes=json.dumps([['http','127.0.0.1',site.server_port,'pbx']])
            try:
                for index,(status,page,reason) in enumerate(cases):
                    with self.subTest(reason=reason):
                        site.status=status
                        site.page=page+b'fixture-private-response'
                        log=Path(tmp)/str(index)
                        log.touch(mode=0o600)
                        result=subprocess.run(['bash','-c',shell,'fixture',str(script),str(ROOT),str(log),routes],
                                              capture_output=True,text=True,timeout=12)
                        self.assertEqual(result.returncode,1 if reason else 0,result.stderr)
                        if reason:
                            self.assertIn(reason,result.stdout)
                            self.assertIn(reason,log.read_text())
                        self.assertNotIn('fixture-private-response',log.read_text()+result.stdout+result.stderr)
            finally:
                site.shutdown()
                listener.join(3)

    def test_pre_activation_qualifies_signed_routes_before_workers_or_modules_change(self):
        installer=(ROOT/'tools/install_release.sh').read_text()
        main=installer.split('\nmain() {',1)[1]
        check=main.index('\n  preflight_local_web_authority')
        self.assertLess(main.index('\n  verify_tgz'),check)
        for operation in ('bootstrap_missing_dashboard','begin_install_transaction','acquire_worker_coordination',
                          'activate_staged_module','verify_served_php_runtime'):
            self.assertLess(check,main.index('\n  '+operation))

    def test_sangoma_policy_from_a_real_disposable_apache_config_dump(self):
        fixture=json.loads((ROOT/'tools/fixtures/freepbx17-sangoma-custom-acp-route.json').read_text())
        with tempfile.TemporaryDirectory(dir='/run',prefix='sls-sangoma-apache-') as tmp:
            root=Path(tmp)
            # apache2 -t expands the genuine modules and sections. Use a synthetic
            # machine identity; its inferred native name is host-dependent.
            shell=r'''source "$1"; LOG_FILE="$2/log"
capture_local_web_probe_authority || exit 1
export SLS_LOCAL_WEB_CONFIG_DUMP SLS_LOCAL_WEB_VHOST_DUMP
/usr/bin/php -r 'require $argv[1]; echo json_encode(\FreePBX\modules\SlsLocalWebProbe::targets("pbx"));' "$3"
'''
            env=self.native_environment(tmp)
            for mpm in ('prefork','event','worker'):
                with self.subTest(mpm=mpm):
                    modules=['mpm_'+mpm,'authz_core','rewrite','alias']
                    native_policy='Include /etc/apache2/mods-available/mpm_'+mpm+'.conf\n'
                    if mpm!='prefork':
                        modules.extend(['proxy','proxy_fcgi','setenvif'])
                        native_policy+='Include /etc/apache2/conf-available/php8.2-fpm.conf\n'
                    config='ServerRoot '+tmp+'\nDefaultRuntimeDir '+tmp+'\nErrorLog /dev/null\nPidFile '+tmp+'/pid\n'+''.join(
                        'LoadModule '+name+'_module /usr/lib/apache2/modules/mod_'+name+'.so\n' for name in modules)
                    (root/'apache2.conf').write_text(config+native_policy+fixture['config'])
                    result=subprocess.run(['/bin/bash','-c',shell,'native',str(ROOT/'tools/install_release.sh'),
                        tmp,str(ROOT/'slsmassnotifyserver/LocalWebProbe.php')],capture_output=True,text=True,timeout=12,env=env)
                    self.assertEqual(result.returncode,0,result.stderr)
                    self.assertEqual({i['connect_url'] for i in json.loads(result.stdout)},{
                        'http://127.0.0.1:50121','http://[::1]:50121'})
            self.assertFalse((root/'pid').exists())

    def test_native_prefork_serves_candidate_on_sangoma_admin_port(self):
        self.check_native_sangoma_runtime()

    def test_native_prefork_serves_candidate_on_ipv4_only_high_https(self):
        self.check_native_sangoma_runtime('127.0.0.1')

    def test_native_prefork_serves_candidate_on_ipv6_only_high_https(self):
        self.check_native_sangoma_runtime('::1')

    def check_native_sangoma_runtime(self,tls_address=None):
        fixture=json.loads((ROOT/'tools/fixtures/freepbx17-sangoma-custom-acp-route.json').read_text())
        version=ET.parse(ROOT/'slsmassnotifyserver/module.xml').findtext('version')
        tree=ast.parse((ROOT/'slsmassnotifyserver/bin/sls_mass_notify/sls_privileged_install.py').read_text())
        overlay=next(ast.literal_eval(row.value) for row in tree.body if isinstance(row,ast.Assign)
                     and any(isinstance(t,ast.Name) and t.id=='APACHE' for t in row.targets))
        self.assertNotEqual(os.readlink('/proc/self/ns/net'),os.environ['SLS_TEST_PARENT_NET_NS'])
        with tempfile.TemporaryDirectory(dir='/run',prefix='sls-native-served-') as tmp:
            root=Path(tmp); root.chmod(0o755); env=self.native_environment(tmp)
            web=root/'html'; web.mkdir(mode=0o755); web.chmod(0o755)
            subprocess.run(['mount','--bind',str(web),'/var/www/html'],check=True)
            try:
                for directory in ['api','api/sls-mass-notify','api/sipnotify','sls_mass_notify','mass-notify',
                                  'ucp','restapps','provisioning','sangomaphone']:
                    (web/directory).mkdir(exist_ok=True); (web/directory).chmod(0o755)
                for basename in ['index.php','runtime-security.php','.htaccess']:
                    destination=web/'api/sls-mass-notify'/basename
                    shutil.copyfile(ROOT/'slsmassnotifyserver/api/sls-mass-notify'/basename,destination)
                    destination.chmod(0o644)
                modules=['mpm_prefork','authz_core','rewrite','alias','dir','setenvif']
                address,port='127.0.0.1',50121
                expected_targets={'http://127.0.0.1:50121','http://[::1]:50121'}
                if tls_address is not None:
                    address,port=tls_address,50443
                    binding=f'[{address}]:{port}' if ':' in address else f'{address}:{port}'
                    cert,key=root/'synthetic.crt',root/'synthetic.key'
                    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-sha256','-nodes',
                        '-days','1','-subj','/CN=pbx','-keyout',str(key),'-out',str(cert)],
                        stdin=subprocess.DEVNULL,capture_output=True,timeout=10,check=True)
                    modules.extend(('ssl','socache_shmcb'))
                    fixture['config']=fixture['config'].replace('Listen 50121',f'Listen {binding} https').replace(
                        '<VirtualHost *:50121>',f'<VirtualHost {binding}>\nSSLEngine on\nSSLCertificateFile {cert}\nSSLCertificateKeyFile {key}')
                    expected_targets={f'https://{binding}'}
                config=('ServerRoot '+tmp+'\nErrorLog '+tmp+'/error.log\nPidFile '+tmp+'/pid\n'
                    +'User asterisk\nGroup asterisk\n'+''.join(
                        'LoadModule '+name+'_module /usr/lib/apache2/modules/mod_'+name+'.so\n' for name in modules)
                    +'LoadModule php_module /usr/lib/apache2/modules/libphp8.2.so\n'
                    +'<FilesMatch "\\.php$">\nSetHandler application/x-httpd-php\n</FilesMatch>\nDirectoryIndex index.php\n'
                    +fixture['config']+overlay)
                (root/'apache2.conf').write_text(config)
                # Independent PHP configuration. Inheriting an unrelated PBX's
                # local auto_prepend_file would no longer represent the fixture.
                scan=root/'php.d'; scan.mkdir()
                ini=root/'php.ini'
                ini.write_text('display_errors=off\n'+''.join(
                    'extension='+name+'.so\n' for name in ('pdo','pdo_sqlite','curl','dom','mbstring','posix','sysvsem')))
                daemon_env={**env,'PHPRC':str(ini),'PHP_INI_SCAN_DIR':str(scan)}
                daemon=subprocess.Popen(['/usr/sbin/apache2','-d',tmp,'-f',str(root/'apache2.conf'),'-DFOREGROUND'],
                    env=daemon_env,start_new_session=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                try:
                    for _ in range(80):
                        if daemon.poll() is not None: self.fail('Isolated native Apache failed to start')
                        try:
                            with socket.create_connection((address,port),.1): break
                        except OSError: time.sleep(.05)
                    else: self.fail('Isolated native Apache listener did not start')
                    script=r"""source "$1"
LOG_FILE="$2/log"; capture_local_web_probe_authority || exit 1
program="$(tail -n +2 "$3")"
sls_supervised_as_asterisk /usr/bin/timeout --signal=TERM --kill-after=2 20 /usr/bin/php -r "$program"'
$rows=SlsLocalWebProbe::responses("pbx","/api/sls-mass-notify/?sls_installer_runtime=1",["Accept: application/json"],3);
$summary=SlsLocalWebProbe::servedRuntimeResult($rows,$argv[1]);
$summary["qualified_targets"]=array_column(SlsLocalWebProbe::targets("pbx"),"connect_url");
echo json_encode($summary);' "$4"
"""
                    result=subprocess.run(['/bin/bash','-c',script,'native',str(ROOT/'tools/install_release.sh'),tmp,
                        str(ROOT/'slsmassnotifyserver/LocalWebProbe.php'),version],
                        env=env,capture_output=True,text=True,timeout=28)
                    self.assertEqual(result.returncode,0,result.stderr)
                    observed=json.loads(result.stdout)
                    self.assertEqual(observed['category'],'ok',observed)
                    self.assertEqual(observed['ports'],[port])
                    self.assertEqual(set(observed['qualified_targets']),expected_targets)
                    self.assertIn(200,observed['statuses'])
                    self.assertFalse(observed['missing'])
                    # This inherited-root service deliberately denies the same path.
                    with socket.create_connection(('127.0.0.1',83),2) as restricted:
                        restricted.sendall(b'GET /api/sls-mass-notify/ HTTP/1.0\r\nHost: pbx\r\n\r\n')
                        self.assertIn(b' 403 ',restricted.recv(128).splitlines()[0])
                finally:
                    if daemon.poll() is None: os.killpg(daemon.pid,signal.SIGTERM)
                    try: daemon.wait(timeout=4)
                    except subprocess.TimeoutExpired:
                        os.killpg(daemon.pid,signal.SIGKILL); daemon.wait(timeout=4)
            finally:
                subprocess.run(['umount','/var/www/html'],check=True)

    def test_full_preflight_uses_pinned_candidate_and_refuses_changed_native_authority(self):
        fixture=json.loads((ROOT/'tools/fixtures/freepbx17-sangoma-custom-acp-route.json').read_text())
        with tempfile.TemporaryDirectory(dir='/run',prefix='sls-preflight-route-') as tmp:
            root=Path(tmp); root.chmod(0o755)
            carrier=root/'carrier'; carrier.mkdir(mode=0o700)
            bootstrap=carrier/'bootstrap'; bootstrap.mkdir(mode=0o700)
            with tarfile.open(carrier/'package.tgz','w:gz') as archive:
                archive.add(ROOT/'slsmassnotifyserver/LocalWebProbe.php',arcname='slsmassnotifyserver/LocalWebProbe.php')
            (carrier/'package.tgz').chmod(0o600)
            stage=root/'stage/slsmassnotifyserver/api/sls-mass-notify'
            stage.mkdir(parents=True)
            shutil.copyfile(ROOT/'slsmassnotifyserver/api/sls-mass-notify/config-crypto.php',stage/'config-crypto.php')
            settings=root/'settings'
            settings.write_text(json.dumps({'public_pbx_host':'pbx','operator_access':{'portal_enabled':True}}))
            settings.chmod(0o644)
            native=root/'apache2.conf'
            modules=('mpm_prefork','authz_core','rewrite','alias','proxy','headers')
            config = fixture['config'].replace('<VirtualHost *:50121>', '<VirtualHost *:50121>\n'
                'ProxyPreserveHost "On"\nRequestHeader unset "X-Client-Verify:"\nRequestHeader unset X-Client-S-DN')
            admin_policy = ('\n<Location /admin/config.php>\nProxyErrorOverride On 500\n'
                            'ErrorDocument 500 "Fixed private admin error message."\n</Location>\n')
            native.write_text('ServerRoot '+tmp+'\nErrorLog /dev/null\nPidFile '+tmp+'/pid\n'+''.join(
                'LoadModule '+name+'_module /usr/lib/apache2/modules/mod_'+name+'.so\n' for name in modules)+config+admin_policy)
            shell=r"""source "$1"
LOG_FILE="$2/log"; CONFIG_FILE="$2/missing"
exec {INSTALL_LOG_FD}>>"$LOG_FILE"
INSTALL_BOOTSTRAP_DIR="$2/carrier/bootstrap"; TGZ="$2/carrier/package.tgz"
PRIVILEGED_INSTALL_BOOTSTRAP="$3/slsmassnotifyserver/bin/sls_mass_notify/sls_privileged_install.py"
STAGING_DIR="$2/stage"
preflight_local_web_authority || exit 1
printf 'ROUTES=%s\n' "$SLS_ADMIN_WEB_ROUTES"
CONFIG_FILE="$2/settings"
preflight_local_web_authority || exit 10
grep -Fq 'saved hostname is unavailable' "$LOG_FILE" && exit 11
capture_local_web_probe_authority || exit 1
program="$(authenticated_local_web_probe_program "$TGZ")" || exit 1
local_check() { SLS_VERIFY_WEB_EPOCH=1 sls_supervised_as_asterisk /usr/bin/timeout --signal=TERM --kill-after=1 10 /usr/bin/php -r "$program"'
$r=new \ReflectionMethod(SlsLocalWebProbe::class,"verifyAuthorityEpoch");$r->invoke(null);' 2>/dev/null; }
local_check || exit 2
sed -i 's/>100000/>99999/' "$2/apache2.conf"
if local_check; then exit 3; fi
if preflight_local_web_authority; then exit 4; fi
[ "$INSTALL_ERROR_CATEGORY" = apache_rewrite_unqualified ]
"""
            env=self.native_environment(tmp)
            result=subprocess.run(['/bin/bash','-c',shell,'preflight',str(ROOT/'tools/install_release.sh'),tmp,
                                  str(ROOT)],env=env,capture_output=True,text=True,timeout=30)
            self.assertEqual(result.returncode,0,result.stderr+result.stdout)
            routes=json.loads(next(i[7:] for i in result.stdout.splitlines() if i.startswith('ROUTES=')))
            self.assertEqual({(r[0],r[1],r[2]) for r in routes},{('http','127.0.0.1',50121),('http','::1',50121)})
            self.assertIn('path=/admin/config.php',result.stdout)
            self.assertRegex(result.stdout,r'candidate_ports=[0-9,]*50121\b')
            self.assertIn('path=/admin/config.php',(root/'log').read_text())
            self.assertNotIn('Fixed private admin error message',result.stdout+result.stderr+(root/'log').read_text())
            self.assertFalse((root/'pid').exists())

    def test_unprivileged_native_fallback_rejects_oversized_output_before_php_allocation(self):
        self.assertNotEqual(os.environ['SLS_TEST_PARENT_MOUNT_NS'],os.readlink('/proc/self/ns/mnt'))
        with tempfile.TemporaryDirectory(dir='/run',prefix='sls-bounded-dump-') as name:
            root=Path(name); producer=root/'apache2ctl'
            producer.write_text('#!/usr/bin/python3 -I\nimport sys\n'
                'if "DUMP_VHOSTS" in sys.argv: print("*:50121 pbx (/fixture/admin.conf:1)")\n'
                'else:\n for _ in range(128): sys.stdout.buffer.write(b"#"+b" "*65534+b"\\n")\n')
            producer.chmod(0o755)
            subprocess.run(['mount','--bind',str(producer),'/usr/sbin/apache2ctl'],check=True)
            try:
                helper=(ROOT/'slsmassnotifyserver/LocalWebProbe.php').read_text()[6:]+r"""
try { SlsLocalWebProbe::targets("pbx",null,null,"/api/sls-mass-notify/",$d); exit(9); }
catch (\RuntimeException $failure) { echo $d["category"]; }
"""
                result=subprocess.run(['/usr/sbin/runuser','-u','asterisk','--','/usr/bin/php',
                                       '-d','memory_limit=6M','-r',helper],capture_output=True,text=True,timeout=10)
                self.assertEqual((result.returncode,result.stdout,result.stderr),(0,'apache_inventory_invalid',''))
            finally:
                subprocess.run(['umount','/usr/sbin/apache2ctl'],check=True)

    def test_opaque_static_host_comparison_retains_independent_uri_exclusion(self):
        native='127.0.0.1:50443 pbx (/fixture/admin.conf:1)'
        conf=('Listen 127.0.0.1:50443\n<VirtualHost 127.0.0.1:50443>\nServerName pbx\nDocumentRoot /var/www/html\n'
              'RewriteCond %{HTTP_HOST} ^legacy[.]example$ [NC]\n'
              'RewriteCond %{REQUEST_URI} !^/api/sls-mass-notify/\n'
              'RewriteRule ^ https://other.invalid%{REQUEST_URI} [R=308,L,NE]\n</VirtualHost>')
        rows=self.unnamed_routes(native,conf,'pbx')
        self.assertTrue(rows['api'])
        self.assertFalse(rows['media'])

    def test_rewrite_conditions_preserve_route_scope_without_passing_secrets(self):
        installer=(ROOT/'tools/install_release.sh').read_text()
        block=installer.split('capture_local_web_probe_authority() {',1)[1].split('\n}\n',1)[0]
        sanitizer=block.split("| /usr/bin/python3 -I -c '\n",1)[1].split("\n')\"",1)[0]
        exclusion='!^/(api/(sipnotify|sls-mass-notify)|sls_mass_notify)(/|$)'
        raw=('# In file: /audit/apache.conf\n'
             'RewriteCond %{HTTP:Authorization} hidden-secret [OR]\n'
             f'RewriteCond %{{REQUEST_URI}} {exclusion}\n'
             'RewriteRule ^ https://hidden-endpoint.invalid/path [R=308,L,NE]\n'
             'RewriteCond %{REQUEST_URI} !^/public/\n'
             'AllowOverride None\n'
             'RewriteRule ^ https://hidden-endpoint.invalid/ [R=302,L]\n'
             'RewriteCond %{LA-U:REQUEST_FILENAME} -U [OR]\n'
             'RewriteCond %{REQUEST_URI} -F\n'
             'RewriteCond %{HTTP_HOST} ^pbx[.]example$ [NC]\n')
        result=subprocess.run(['/usr/bin/python3','-I','-c',sanitizer],input=raw,
                              capture_output=True,text=True,timeout=5,check=True)
        self.assertEqual(json.loads(result.stdout)['config'].splitlines(),[
            'RewriteCond UNKNOWN UNKNOWN [OR]', f'RewriteCond %{{REQUEST_URI}} {exclusion}',
            'RewriteRule ^ UNQUALIFIED_REMOTE_HANDLER [R=308,L,NE]',
            'RewriteCond %{REQUEST_URI} !^/public/', 'SLSRewriteBoundary reset', 'allowoverride none',
            'RewriteRule ^ UNQUALIFIED_REMOTE_HANDLER [R=302,L]',
            'RewriteCond UNKNOWN UNKNOWN [UNKNOWN]', 'RewriteCond UNKNOWN UNKNOWN [UNKNOWN]',
            'RewriteCond UNKNOWN UNKNOWN [NC]'])

    def test_normal_installer_uses_current_carrier_on_ipv4(self):
        self.check_carrier('127.0.0.1', recovery=False)

    def test_corrected_recovery_uses_current_carrier_on_ipv6(self):
        self.check_carrier('::1', recovery=True)

    def check_carrier(self, address, recovery):
        # Run the normal installer function and actual PHP/libcurl as asterisk.
        # Both the private network namespace and the ephemeral listener are local.
        self.assertEqual(os.environ['SLS_TEST_NAMESPACE'], 'entered')
        self.assertNotEqual(os.readlink('/proc/self/ns/net'), os.environ['SLS_TEST_PARENT_NET_NS'])
        calls = []
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                calls.append((self.path, self.headers['Host']))
                self.send_response(200); self.end_headers(); self.wfile.write(b'fixture\x00media')
            def log_message(self, *args):
                pass
        class LocalServer(http.server.ThreadingHTTPServer):
            address_family = socket.AF_INET6 if ':' in address else socket.AF_INET

        server = LocalServer((address, 0), Handler)
        self.addCleanup(server.server_close)
        with tempfile.TemporaryDirectory(dir='/run', prefix='sls-carrier-route-') as name:
            root = Path(name); root.chmod(0o755)
            worker = threading.Thread(target=server.serve_forever, daemon=True); worker.start()
            self.addCleanup(worker.join, 2); self.addCleanup(server.shutdown)
            carrier = root/'carrier'; carrier.mkdir(mode=0o700)
            (carrier/'bootstrap').mkdir(mode=0o700)
            probe = ROOT/'slsmassnotifyserver/LocalWebProbe.php'
            with tarfile.open(carrier/'package.tgz', 'w:gz') as archive:
                archive.add(probe, arcname='slsmassnotifyserver/LocalWebProbe.php')
            (carrier/'package.tgz').chmod(0o600)
            config = root/'settings.json'; config.write_text('{"public_pbx_host":"pbx.fixture.invalid"}'); config.chmod(0o644)
            crypto = root/'crypto.php'; shutil.copyfile(ROOT/'slsmassnotifyserver/api/sls-mass-notify/config-crypto.php', crypto); crypto.chmod(0o644)
            installer = root/'installer.sh'
            installer.write_text((ROOT/'tools/install_release.sh').read_text().replace(
                '/usr/local/bin/sls_mass_notify/sls_config_crypto.php', str(crypto)).replace(
                '/var/lib/asterisk/SLS_Mass_Notifications_Plugin/mass-notifications.config',str(config)).replace(
                '/var/www/html/admin/modules/slsmassnotifyserver/LocalWebProbe.php',str(root/'absent-legacy-helper.php')))
            private = root/'private'; private.mkdir(mode=0o700)
            output=private/'response'; port=str(server.server_port); host='pbx.fixture.invalid'
            binding = ('[' + address + ']' if ':' in address else address) + ':' + port
            inventory=binding+' '+host+' (/fixture/native.conf:1)'
            base='Listen '+binding+'\n<VirtualHost '+binding+'>\nServerName '+host+'\nDocumentRoot /var/www/html\n'
            shell=r'''source "$1"
INSTALL_BOOTSTRAP_DIR="$2/carrier/bootstrap"
if [ "$5" = recovery ]; then
  RECOVERY_PROGRAM_DIR="$INSTALL_BOOTSTRAP_DIR"
  INSTALL_BOOTSTRAP_DIR="$2/absent-obsolete/bootstrap"
fi
LOG_FILE="$2/installer.log"
capture_local_web_probe_authority() { SLS_LOCAL_WEB_VHOST_DUMP="$vhosts"; SLS_LOCAL_WEB_CONFIG_DUMP="$configuration"; }
curl() { return 1; }
local_web_probe "$3" "$4" '^200$'
'''
            def run(path, directives=''):
                output.unlink(missing_ok=True)
                return subprocess.run(['/bin/bash','-c',shell,'fixture',str(installer),str(root),path,str(output),
                                       'recovery' if recovery else 'normal'],
                    env={**os.environ,'vhosts':inventory,'configuration':base+directives+'</VirtualHost>\n'},
                    capture_output=True,text=True,timeout=12)
            media='/sls_mass_notify/installer-render-check-425.png'
            result=run(media)
            self.assertEqual((result.returncode,result.stdout),(0,'200\n'),result.stderr)
            self.assertEqual(output.read_bytes(),b'fixture\x00media')
            self.assertEqual(calls,[(media,host+':'+port)])
            # A scoped native alias must refuse this exact media path while the API remains usable.
            override='Alias /sls_mass_notify /srv/other-fixture\n'
            result=run(media,override)
            self.assertNotEqual(result.returncode,0); self.assertEqual(result.stdout,'000\n')
            self.assertEqual(len(calls),1)
            api='/api/sls-mass-notify/?sls_installer_runtime=1'
            result=run(api,override)
            self.assertEqual((result.returncode,result.stdout),(0,'200\n'),result.stderr)
            self.assertEqual(calls[-1],(api,host+':'+port))
            (carrier/'package.tgz').write_bytes(b'not the approved carrier')
            result=run(api)
            self.assertNotEqual(result.returncode,0); self.assertEqual(result.stdout,'000\n')
            self.assertEqual(len(calls),2)

    def unnamed_routes(self, vhosts=None, config=None, host=None, path=None):
        fixture=json.loads((ROOT/'tools/fixtures/freepbx17-manual-unnamed-apache-route.json').read_text())
        tree=ast.parse((ROOT/'slsmassnotifyserver/bin/sls_mass_notify/sls_privileged_install.py').read_text())
        apache=next(ast.literal_eval(node.value) for node in tree.body
                    if isinstance(node,ast.Assign) and any(isinstance(target,ast.Name) and target.id=='APACHE'
                                                         for target in node.targets))
        php=r'''
require $argv[1];
$input=json_decode(stream_get_contents(STDIN),true,32,JSON_THROW_ON_ERROR);
echo json_encode([
    'api'=>\FreePBX\modules\SlsLocalWebProbe::targets($input['host'],$input['vhosts'],$input['config']),
    'media'=>\FreePBX\modules\SlsLocalWebProbe::targets($input['host'],$input['vhosts'],$input['config'],$input['path'])
],JSON_THROW_ON_ERROR);
'''
        result=subprocess.run(['/usr/bin/php','-r',php,str(ROOT/'slsmassnotifyserver/LocalWebProbe.php')],
            input=json.dumps({'host':fixture['public_host'] if host is None else host, 'path':path or fixture['media_path'],
                              'vhosts':fixture['vhosts'] if vhosts is None else vhosts,
                              'config':(fixture['config'] if config is None else config)+'\n'+apache}),
            capture_output=True,text=True,timeout=5,check=True)
        self.assertEqual(result.stderr,'')
        return json.loads(result.stdout)

    def test_sole_unnamed_native_vhost_accepts_saved_machine_hostname(self):
        # Regression: requiring an inferred ServerName rejected the ordinary
        # manual install although its only vhost serves every valid Host.
        result=self.unnamed_routes()
        for kind in ('api','media'):
            with self.subTest(kind=kind):
                self.assertEqual(len(result[kind]),2,'The sole native unnamed PBX vhost must authorize both loopback families')
                self.assertEqual({row['connect_url'] for row in result[kind]},
                                 {'http://127.0.0.1:80','http://[::1]:80'})
                self.assertTrue(all(row['host']=='manual-pbx.audit.invalid' and row['route_authorized']
                                    for row in result[kind]),'The configured Host must remain intact')

    def test_unnamed_admission_requires_unique_native_authority_and_no_explicit_name(self):
        unnamed='<VirtualHost *:80>\nDocumentRoot /var/www/html\n</VirtualHost>\n'
        named=unnamed.replace('DocumentRoot','ServerName named.audit.invalid\nDocumentRoot')
        cases=[
            ('explicit_server_name','*:80 named.audit.invalid (/audit/pbx.conf:1)','Listen 80\n'+named),
            ('explicit_alias','*:80 127.0.1.1 (/audit/pbx.conf:1)',
             'Listen 80\n'+unnamed.replace('DocumentRoot','ServerAlias alias.audit.invalid\nDocumentRoot')),
            ('inherited_name','*:80 named.audit.invalid (/audit/pbx.conf:1)',
             'ServerName named.audit.invalid\nListen 80\n'+unnamed),
            ('unclassified_explicit_name','*:80 pbx_host.audit.invalid (/audit/pbx.conf:1)',
             'Listen 80\n'+unnamed.replace('DocumentRoot','ServerName pbx_host.audit.invalid\nDocumentRoot')),
            ('unclassified_explicit_alias','*:80 127.0.1.1 (/audit/pbx.conf:1)',
             'Listen 80\n'+unnamed.replace('DocumentRoot','ServerAlias pbx_alias.audit.invalid\nDocumentRoot')),
            ('unclassified_inherited_name','*:80 pbx_host.audit.invalid (/audit/pbx.conf:1)',
             'ServerName pbx_host.audit.invalid\nListen 80\n'+unnamed),
            ('missing_native_inventory','','Listen 80\n'+unnamed),
            ('multiple_config_vhosts','*:80 127.0.1.1 (/audit/pbx.conf:1)',
             'Listen 80\n'+unnamed+'<VirtualHost *:80>\nDocumentRoot /var/www/decoy\n</VirtualHost>\n'),
            ('multiple_native_vhosts','*:80 is a NameVirtualHost\n port 80 namevhost 127.0.1.1 (/audit/one.conf:1)\n'
             ' port 80 namevhost 127.0.1.1 (/audit/two.conf:1)','Listen 80\n'+unnamed),
            ('unparsed_more_specific_native','*:80 127.0.1.1 (/audit/pbx.conf:1)\n'
             '127.0.0.1:80 decoy.audit.invalid (/audit/decoy.conf:1)','Listen 127.0.0.1:80\n'+unnamed),
            ('unparsed_native_wildcard_port','*:80 127.0.1.1 (/audit/pbx.conf:1)\n'
             '127.0.0.1:* decoy.audit.invalid (/audit/decoy.conf:1)','Listen 127.0.0.1:80\n'+unnamed),
            ('more_specific_decoy','*:80 127.0.1.1 (/audit/pbx.conf:1)\n'
             '127.0.0.1:80 decoy.audit.invalid (/audit/decoy.conf:1)',
             'Listen 127.0.0.1:80\n'+unnamed+'<VirtualHost 127.0.0.1:80>\nServerName decoy.audit.invalid\nDocumentRoot /var/www/decoy\n</VirtualHost>\n'),
            ('wildcard_port_decoy','*:80 127.0.1.1 (/audit/pbx.conf:1)\n'
             '127.0.0.1:* decoy.audit.invalid (/audit/decoy.conf:1)',
             'Listen 127.0.0.1:80\n'+unnamed+'<VirtualHost 127.0.0.1:*>\nDocumentRoot /var/www/decoy\n</VirtualHost>\n'),
            ('omitted_port_decoy','*:80 127.0.1.1 (/audit/pbx.conf:1)\n'
             '127.0.0.1:* decoy.audit.invalid (/audit/decoy.conf:1)',
             'Listen 127.0.0.1:80\n'+unnamed+'<VirtualHost 127.0.0.1>\nDocumentRoot /var/www/decoy\n</VirtualHost>\n'),
            ('wrong_root','*:80 127.0.1.1 (/audit/pbx.conf:1)',
             'Listen 80\n'+unnamed.replace('/var/www/html','/var/www/decoy')),
            ('remote_handler','*:80 127.0.1.1 (/audit/pbx.conf:1)',
             'Listen 80\n'+unnamed.replace('DocumentRoot','SetHandler proxy:fcgi://remote.audit.invalid:9000\nDocumentRoot')),
        ]
        for label,vhosts,config in cases:
            with self.subTest(case=label):
                self.assertEqual(self.unnamed_routes(vhosts,config),{'api':[],'media':[]})

    def test_sanitization_cannot_hide_an_unclassified_competing_native_vhost(self):
        config='Listen 127.0.0.1:80\n<VirtualHost *:80>\nDocumentRoot /var/www/html\n</VirtualHost>\n'
        raw=('VirtualHost configuration:\n*:80 127.0.1.1 (/audit/pbx.conf:1)\n'
             '127.0.0.1:* decoy.audit.invalid (/audit/decoy.conf:1)\n# In file: /audit/apache.conf\n'+config)
        installer=(ROOT/'tools/install_release.sh').read_text()
        block=installer.split('capture_local_web_probe_authority() {',1)[1].split('\n}\n',1)[0]
        sanitizer=block.split("| /usr/bin/python3 -I -c '\n",1)[1].split("\n')\"",1)[0]
        result=subprocess.run(['/usr/bin/python3','-I','-c',sanitizer],input=raw,
                              capture_output=True,text=True,timeout=5,check=True)
        authority=json.loads(result.stdout)
        self.assertEqual(self.unnamed_routes(authority['vhosts'],authority['config']),{'api':[],'media':[]},
                         'Root sanitization must retain the fact that native binding authority is incomplete')

    def test_named_route_cannot_ignore_unclassified_more_specific_binding(self):
        named='<VirtualHost *:80>\nServerName manual-pbx.audit.invalid\nDocumentRoot /var/www/html\n</VirtualHost>\n'
        native='*:80 manual-pbx.audit.invalid (/audit/pbx.conf:1)\n127.0.0.1:* decoy.audit.invalid (/audit/decoy.conf:1)'
        for config in ('Listen 127.0.0.1:80\n'+named,
                       'Listen 127.0.0.1:80\n'+named+'<VirtualHost 127.0.0.1:*>\nDocumentRoot /var/www/decoy\n</VirtualHost>\n'):
            with self.subTest(config=config):
                self.assertEqual(self.unnamed_routes(native,config),{'api':[],'media':[]},
                                 'A named wildcard must not authorize credentials for an unclassified exact-address vhost')

    def test_inferred_name_cannot_bypass_sole_unnamed_vhost_proof(self):
        native='*:80 is a NameVirtualHost\n port 80 namevhost 127.0.1.1 (/audit/one.conf:1)\n port 80 namevhost 127.0.1.1 (/audit/two.conf:1)'
        unnamed='<VirtualHost *:80>\nDocumentRoot /var/www/html\n</VirtualHost>\n'
        for config in ('Listen 80\n'+unnamed,'Listen 80\n'+unnamed+unnamed,
                       'Listen 80\n'+unnamed.replace('DocumentRoot','ServerAlias pbx_alias.audit.invalid\nDocumentRoot'),
                       'ServerName 127.0.1.1\nListen 80\n'+unnamed,
                       'ServerName pbx_host.audit.invalid\nListen 80\n'+unnamed):
            with self.subTest(config=config):
                self.assertEqual(self.unnamed_routes(native,config,host='127.0.1.1'),{'api':[],'media':[]},
                                 'Matching an inferred name cannot skip native/config multiplicity checks')

    def test_matching_inherited_name_retains_single_route_authority(self):
        native='*:80 manual-pbx.audit.invalid (/audit/pbx.conf:1)'
        config='ServerName manual-pbx.audit.invalid\nListen 127.0.0.1:80\n<VirtualHost *:80>\nDocumentRoot /var/www/html\n</VirtualHost>\n'
        result=self.unnamed_routes(native,config)
        for kind in ('api','media'):
            self.assertEqual(len(result[kind]),1)
            self.assertEqual(result[kind][0]['host'],'manual-pbx.audit.invalid')

    def test_named_and_main_routes_require_matching_native_binding_rank_and_count(self):
        named='<VirtualHost *:80>\nServerName manual-pbx.audit.invalid\nDocumentRoot /var/www/html\n</VirtualHost>\n'
        other='<VirtualHost *:80>\nServerName decoy.audit.invalid\nDocumentRoot /var/www/decoy\n</VirtualHost>\n'
        one='*:80 manual-pbx.audit.invalid (/audit/pbx.conf:1)'
        two='*:80 is a NameVirtualHost\n port 80 namevhost decoy.audit.invalid (/audit/one.conf:1)\n port 80 namevhost manual-pbx.audit.invalid (/audit/two.conf:1)'
        cases=[
            ('native_extra_vhost',two,'Listen 127.0.0.1:80\n'+named),
            ('config_extra_vhost',one,'Listen 127.0.0.1:80\n'+named+other),
            ('normalized_exact_address',one+'\n127.0.0.1:80 decoy.audit.invalid (/audit/decoy.conf:1)',
             'Listen 127.0.0.1:80\n'+named+other.replace('*:80','127.0.0.01:80')),
            ('main_omits_native_vhost','127.0.0.1:80 decoy.audit.invalid (/audit/decoy.conf:1)',
             'Listen 127.0.0.1:80\nServerName manual-pbx.audit.invalid\nDocumentRoot /var/www/html\n'),
        ]
        for label,native,config in cases:
            with self.subTest(case=label):
                self.assertEqual(self.unnamed_routes(native,config),{'api':[],'media':[]},
                                 'Hostname matching cannot replace native/config address precedence agreement')

    def test_main_server_retains_authority_when_no_native_vhost_owns_the_socket(self):
        result=self.unnamed_routes('', 'Listen 127.0.0.1:80\nServerName manual-pbx.audit.invalid\nDocumentRoot /var/www/html\n')
        self.assertEqual({kind:len(rows) for kind,rows in result.items()},{'api':1,'media':1})

    def test_actual_default_freepbx_dump_keeps_publisher_media_rewrite_route_authorized(self):
        fixture=json.loads((ROOT/'tools/fixtures/freepbx17-default-apache-media-route.json').read_text())
        tree=ast.parse((ROOT/'slsmassnotifyserver/bin/sls_mass_notify/sls_privileged_install.py').read_text())
        apache=next(ast.literal_eval(node.value) for node in tree.body
                    if isinstance(node,ast.Assign) and any(isinstance(target,ast.Name) and target.id=='APACHE'
                                                         for target in node.targets))
        # Reconstructed global SLL block, not a claim of observed pre-rollback
        # bytes. Both the stock native dump and publisher block stay unedited.
        raw=fixture['apache_dump']+'\n# In file: /etc/apache2/conf-enabled/sls-mass-notify.conf\n'+apache
        installer=(ROOT/'tools/install_release.sh').read_text()
        block=installer.split('capture_local_web_probe_authority() {',1)[1].split('\n}\n',1)[0]
        sanitizer=block.split("| /usr/bin/python3 -I -c '\n",1)[1].split("\n')\"",1)[0]
        observed=subprocess.run(['/usr/bin/python3','-I','-c',sanitizer],input=raw,
                                capture_output=True,text=True,timeout=5,check=True)
        authority=json.loads(observed.stdout)
        php=r'''
require $argv[1];
$input=json_decode(stream_get_contents(STDIN),true,32,JSON_THROW_ON_ERROR);
echo json_encode([
  'api'=>\FreePBX\modules\SlsLocalWebProbe::targets($input['host'],$input['vhosts'],$input['config']),
  'media'=>\FreePBX\modules\SlsLocalWebProbe::targets($input['host'],$input['vhosts'],$input['config'],$input['path'])
],JSON_THROW_ON_ERROR);
exit(0);
'''
        def inspect(config,path=fixture['media_path']):
            result=subprocess.run(['/usr/bin/php','-r',php,str(ROOT/'slsmassnotifyserver/LocalWebProbe.php')],
                input=json.dumps({**authority,'config':config,'host':fixture['public_host'],'path':path}),
                capture_output=True,text=True,timeout=5,check=True)
            return json.loads(result.stdout)
        source_block='<FilesMatch ".+\\.phps$">\nSetHandler application/x-httpd-php-source\nrequire all denied\n</FilesMatch>'
        self.assertIn(source_block,authority['config'],'The native Debian source-view handler must remain in this regression input')
        control=inspect(authority['config'].replace(source_block,''))
        self.assertTrue(control['api'] and control['media'],'Removing only the irrelevant native source-view block must isolate the authority failure')
        # A PHP-matching remote handler must still block both direct PHP APIs
        # and media that internally rewrites to the PHP policy handler.
        remote='<FilesMatch ".+\\.php$">\nSetHandler proxy:fcgi://remote.audit.invalid:9000\n</FilesMatch>'
        blocked=inspect(authority['config'].replace(source_block,remote))
        self.assertEqual(blocked,{'api':[],'media':[]})
        for path in ('/api/sls-mass-notify/index.phps','/api/sls-mass-notify/index.phps/extra','/unqualified-extensionless'):
            with self.subTest(path=path):
                matching=inspect(authority['config'],path)
                self.assertEqual(matching['media'],[],'Matching, PATH_INFO or unknown extensionless source-handler routes must never gain credential authority')
        for destination in ('/unreviewed-handler.php?file=$1 [END,QSA]',
                            'https://remote.audit.invalid/media [R,L]'):
            with self.subTest(destination=destination):
                unsafe=authority['config'].replace('/api/sls-mass-notify/media.php?file=$1 [END,QSA]',destination)
                altered=inspect(unsafe)
                self.assertTrue(altered['api'],'An unrelated generated-media override must not erase API route scope')
                self.assertEqual(altered['media'],[],'Only the exact publisher policy rewrite may authorize generated-media routes')
        routes=inspect(authority['config'])
        self.assertTrue(routes['api'],'The actual native baseline must first qualify the ordinary PBX API route')
        self.assertTrue(routes['media'],'The exact publisher media rewrite must retain local route authority on the default native PBX')
        self.assertTrue(all(row['route_authorized'] and row['host_matched'] for row in routes['media']))
        self.assertTrue(all(row['connect_url'].split('://',1)[1].split(':',1)[0] in ('127.0.0.1','[')
                            for row in routes['media']))

    def observe(self, override='', expected_targets=True):
        with tempfile.TemporaryDirectory(dir='/run',prefix='sls-route-capture-') as name:
            root=Path(name);root.chmod(0o755)
            include=root/'root-private.conf'
            include.write_text('Listen 18080\n<VirtualHost *:18080>\nServerName pbx.audit.invalid\n'
                'DocumentRoot /var/www/html\nSetEnv SLS_TEST_PRIVATE_VALUE inert-must-not-cross-boundary\n'+override+'</VirtualHost>\n')
            include.chmod(0o600)
            config=root/'apache2.conf'
            config.write_text('ServerRoot '+str(root)+'\nServerName audit.invalid\nErrorLog /dev/null\n'
                'PidFile '+str(root/'pid')+'\nLoadModule mpm_prefork_module /usr/lib/apache2/modules/mod_mpm_prefork.so\n'
                'LoadModule env_module /usr/lib/apache2/modules/mod_env.so\nUser asterisk\nGroup asterisk\nInclude '+str(include)+'\n')
            config.write_text(config.read_text().replace('LoadModule env_module ',
                'LoadModule alias_module /usr/lib/apache2/modules/mod_alias.so\n'
                'LoadModule proxy_module /usr/lib/apache2/modules/mod_proxy.so\nLoadModule env_module '))
            config.chmod(0o644)
            for relative in ('LocalWebProbe.php','api/sls-mass-notify/security.php'):
                target=root/'module'/relative;target.parent.mkdir(parents=True,exist_ok=True)
                shutil.copyfile(ROOT/'slsmassnotifyserver'/relative,target);target.chmod(0o644)
            for directory in (root/'module').rglob('*'):
                if directory.is_dir():directory.chmod(0o755)
            (root/'module').chmod(0o755)
            php=root/'capture.php'
            php.write_text('''<?php
require $argv[1];
$config=getenv('SLS_LOCAL_WEB_CONFIG_DUMP');$vhosts=getenv('SLS_LOCAL_WEB_VHOST_DUMP');
try{$targets=\\FreePBX\\modules\\SlsLocalWebProbe::targets('pbx.audit.invalid');}
catch(RuntimeException $error){$targets=[];}
echo json_encode(['uid'=>posix_geteuid(),'config'=>$config,'vhosts'=>$vhosts,'targets'=>$targets]);
''');php.chmod(0o644)
            shell='''source "$1"
LOG_FILE="$2/log"
capture_local_web_probe_authority
sls_as_asterisk /usr/bin/php "$2/capture.php" "$2/module/LocalWebProbe.php"
'''
            env={**os.environ,'APACHE_CONFDIR':str(root),'APACHE_ENVVARS':str(root/'none'),
                 'APACHE_RUN_DIR':str(root),'APACHE_LOCK_DIR':str(root),
                 'APACHE_RUN_USER':'asterisk','APACHE_RUN_GROUP':'asterisk','APACHE_PID_FILE':str(root/'pid')}
            result=subprocess.run(['/bin/bash','-c',shell,'fixture',str(ROOT/'tools/install_release.sh'),str(root)],
                capture_output=True,text=True,timeout=15,env=env)
            self.assertEqual(result.returncode,0,result.stderr)
            observed=json.loads(result.stdout)
            self.assertEqual(observed['uid'],pwd.getpwnam('asterisk').pw_uid)
            self.assertIn('DocumentRoot /var/www/html',observed['config'])
            self.assertNotIn('inert-must-not-cross-boundary',observed['config'])
            self.assertNotIn('SLS_TEST_PRIVATE_VALUE',observed['config'])
            self.assertNotIn('root-private.conf',observed['config'])
            self.assertNotIn('never-expose-proxy-credential',observed['config'])
            targets=observed['targets']
            self.assertEqual(bool(targets),expected_targets)
            self.assertTrue(all(t['host_matched'] for t in targets))
            self.assertTrue(all(':18080' in t['connect_url'] for t in targets))
            self.assertFalse((root/'pid').exists())

    def test_private_include_is_qualified_without_exposing_other_configuration(self):
        self.observe()

    def test_root_sanitizer_preserves_each_native_route_override_as_blocking(self):
        for directive in ('ScriptAlias /admin /srv/unrelated/\n',
                          'Redirect /admin https://unrelated.audit.invalid/\n',
                          'RedirectMatch "^/admin" https://unrelated.audit.invalid/\n'):
            with self.subTest(directive=directive.split()[0]):
                self.observe(directive,False)

    def test_sanitized_remote_override_keeps_its_literal_local_scope_without_credentials(self):
        self.observe('ProxyPass /unrelated http://user:never-expose-proxy-credential@unrelated.audit.invalid/\n',True)


if __name__=='__main__': unittest.main()
