<?php
/** General Settings desktop deletion through the actual encrypted pending and active files. */
declare(strict_types=1);

// Refuse to seed a configuration unless the harness replaced the actual Asterisk
// state filesystem and masked the host FreePBX bootstrap in this namespace.
$mounts = file_get_contents('/proc/self/mountinfo');
if (getenv('SLS_TEST_NAMESPACE') !== 'entered'
    || !preg_match('~^[^\n]* /var/lib/asterisk [^\n]* - tmpfs ~m', $mounts)
    || filetype('/etc/freepbx.conf') !== 'char'
    || stat('/etc/freepbx.conf')['rdev'] !== stat('/dev/null')['rdev']) {
    throw new RuntimeException('Use the isolated fixture runner.');
}
interface BMO {}
require dirname(__DIR__).'/slsmassnotifyserver/Slsmassnotifyserver.class.php';
class DesktopDeleteFixture extends FreePBX\modules\Slsmassnotifyserver
{
    public function getConfiguredPjsipExtensionNumbers() { return ['1000']; }
    public function getAllPjsipExtensions() { return [['extension'=>'1000','name'=>'Fixture']]; }
    public function getAvailableTones() { return []; }
    public function getAvailablePiperVoices() { return []; }
    public function getOutboundVoiceTrunks() { return []; }
}
function instance(): DesktopDeleteFixture
{
    return (new ReflectionClass(DesktopDeleteFixture::class))->newInstanceWithoutConstructor();
}
function readSettings(DesktopDeleteFixture $module, string $method): ?array
{
    return (new ReflectionMethod(FreePBX\modules\Slsmassnotifyserver::class,$method))->invoke($module);
}
function desktopStatus(string $api, string $user, string $password): int
{
    $probe = <<<'PROBE'
$_SERVER = ['REMOTE_ADDR'=>'127.0.0.1', 'HTTPS'=>'on', 'HTTP_ACCEPT'=>'application/json',
    'REQUEST_METHOD'=>'GET', 'REQUEST_URI'=>'/api/sipnotify/desktop',
    'PHP_AUTH_USER'=>$argv[2], 'PHP_AUTH_PW'=>$argv[3]];
register_shutdown_function(static function(){fwrite(STDERR,(string)http_response_code());});
require $argv[1];
PROBE;
    $proc = proc_open(['/usr/sbin/runuser', '-u', 'asterisk', '--', PHP_BINARY, '-r', $probe, $api, $user, $password], [
        0=>['file','/dev/null','r'], 1=>['pipe','w'], 2=>['pipe','w'],
    ], $pipes);
    if (!is_resource($proc)) throw new RuntimeException('Could not execute the private desktop API.');
    $response = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    $status = stream_get_contents($pipes[2]);
    fclose($pipes[2]);
    if (proc_close($proc) !== 0 || !preg_match('/^[1-5][0-9]{2}$/D',$status)) {
        throw new RuntimeException('Invalid desktop endpoint result: '.$status);
    }
    $payload = json_decode($response, true);
    if ($status !== '200' && $status !== '401') throw new RuntimeException('Private desktop API returned '.$status.' '.($payload['error'] ?? 'unknown'));
    return (int)$status;
}
// The repository may live under a 0700 home directory. Expose only public
// desktop endpoint code beneath the private namespace's temporary filesystem.
$apiRoot = sys_get_temp_dir().'/desktop-delete-'.bin2hex(random_bytes(8));
foreach (['','/sipnotify','/sls-mass-notify'] as $directory) {
    mkdir($apiRoot.$directory,0755);
    chmod($apiRoot.$directory,0755);
}
foreach (['sipnotify/index.php','sls-mass-notify/security.php','sls-mass-notify/config-crypto.php',
    'sls-mass-notify/desktop-feed-cache.php'] as $file) {
    copy(dirname(__DIR__).'/slsmassnotifyserver/api/'.$file, $apiRoot.'/'.$file);
    chmod($apiRoot.'/'.$file,0644);
}
$api = $apiRoot.'/sipnotify/index.php';
$_SERVER['HTTP_HOST'] = 'pbx.example.test';
$module = instance();
$settings = readSettings($module, 'getDefaultSettings');
$settings['setup'] = ['completed'=>'1','beta_accepted'=>'1','eula_accepted'=>'1','agpl_accepted'=>'1'];
$settings['desktop_auth_key'] = base64_encode(random_bytes(32));
$settings['desktop_clients'] = [
    ['id'=>'desk_first','client_id'=>'cli_first','username'=>'desk-first','password'=>'fixture-one','enabled'=>'1'],
    ['id'=>'desk_lobby','client_id'=>'cli_lobby','username'=>'lobby','password'=>'fixture-two','enabled'=>'1'],
];
$settings['opening_tone'] = $settings['closing_tone'] = '';
$settings['announcement_groups'] = [];
$settings['public_pbx_host'] = $settings['sipnotify']['pbx_host'] = 'pbx.example.test';
$settings['mail_from_domain'] = 'pbx.example.test';
$settings['desktop_clients'] = $module->getDesktopClients($settings);
mkdir('/var/lib/asterisk/sounds',0755);
mkdir($module::PLUGIN_DATA_DIR.'/sipnotify',0750);
chown($module::PLUGIN_DATA_DIR.'/sipnotify','asterisk');
chgrp($module::PLUGIN_DATA_DIR.'/sipnotify','asterisk');
$activePath = $module::SETTINGS_JSON;
file_put_contents($activePath,FreePBX\modules\SlsConfigCrypto::encode($settings));
chown($activePath,'asterisk');
chgrp($activePath,'asterisk');
chmod($activePath,0640);
$kept = $settings['desktop_clients'][1];
$post = ['desktop_clients_present'=>'1','desktop_clients_complete'=>'1',
    'sls_general_form_present'=>'1','sls_general_form_complete'=>'1',
    'desktop_clients_json'=>json_encode([['id'=>'desk_lobby','username'=>'lobby','enabled'=>'1','name'=>$kept['name']]]),
    'desktop_clients_deleted'=>'["desk_first"]'];
$result = $module->saveOtherSettings($post);
if (!$result['success']) throw new RuntimeException('Save failed: '.json_encode($result));
if (readSettings(instance(),'getPendingSettings')['desktop_clients'] !== [$kept]
    || readSettings(instance(),'getActiveSettings')['desktop_clients'] !== $settings['desktop_clients']) {
    throw new RuntimeException('Fresh reader did not see exactly the staged deletion.');
}
if (desktopStatus($api,'desk-first','fixture-one') !== 200 || desktopStatus($api,'lobby','fixture-two') !== 200) {
    throw new RuntimeException('Saving pending settings prematurely revoked desktop access.');
}
$result = instance()->applySettings();
if (!$result['success']) throw new RuntimeException('Apply failed: '.json_encode($result));
if (readSettings(instance(),'getActiveSettings')['desktop_clients'] !== [$kept]
    || readSettings(instance(),'getPendingSettings') !== null) {
    throw new RuntimeException('Apply did not activate exactly the staged roster.');
}
if (desktopStatus($api,'desk-first','fixture-one') !== 401 || desktopStatus($api,'lobby','fixture-two') !== 200) {
    throw new RuntimeException('Apply did not revoke exactly the deleted credential.');
}
$post['desktop_clients_json'] = '[]';
$post['desktop_clients_deleted'] = '["desk_lobby"]';
$result = instance()->saveOtherSettings($post);
if (!$result['success'] || readSettings(instance(),'getPendingSettings')['desktop_clients'] !== []) {
    throw new RuntimeException('Deleting the last client did not stage an empty roster.');
}
$result = instance()->applySettings();
if (!$result['success'] || readSettings(instance(),'getActiveSettings')['desktop_clients'] !== []
    || desktopStatus($api,'lobby','fixture-two') !== 401) {
    throw new RuntimeException('Apply Config restored the last client or failed to revoke the credential.');
}
echo "Save, fresh read and Apply Config passed. The desktop API denied the deleted credential and accepted the surviving credential.\n";
