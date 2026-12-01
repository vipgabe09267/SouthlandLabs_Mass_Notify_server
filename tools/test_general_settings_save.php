<?php
$_SERVER['HTTP_HOST'] = 'pbx.example.test';
$fixture = require __DIR__.'/fixtures/general_settings_save.php';
$settings = $fixture->settings;
$input=['sls_address_change'=>'1','advertised_pbx_host'=>'new.example.test','advertised_api_port'=>'8443',
 'advertised_control_port'=>'9443','advertised_media_port'=>'7443','sipnotify_media_scheme'=>'https',
 'mail_from_domain'=>'mail.example.test','mail_from_local_part'=>'notify'];
if(isset($argv[1])){$pairs=json_decode(file_get_contents($argv[1]),true,32,JSON_THROW_ON_ERROR);$encoded=http_build_query([]);$parts=[];foreach($pairs as [$key,$value]){$parts[]=urlencode($key).'='.urlencode($value);}parse_str(implode('&',$parts),$input);}
$result=$fixture->saveOtherSettings($input);
if(!$result['success'])throw new RuntimeException('Full General Settings save failed: '.json_encode($result));
$expected=\FreePBX\modules\SlsAdvertisedAddress::migrate($settings,$input);
foreach(['public_pbx_host'] as $key){if($fixture->pending[$key]!==$expected[$key])throw new RuntimeException('Advertised hostname lost.');}
foreach(['base_url','media_base_url','media_scheme'] as $key){if($fixture->pending['sipnotify'][$key]!==$expected['sipnotify'][$key])throw new RuntimeException('Advertised desktop/image field lost: '.$key);}
if($fixture->pending['control_api']['base_url']!==$expected['control_api']['base_url'])throw new RuntimeException('Advertised Control API port lost.');
if($fixture->settings!==$settings || $fixture->pending['control_api']['api_key']!==$settings['control_api']['api_key'])throw new RuntimeException('Address save modified active settings or credentials.');
if(!isset($argv[1])) {
 $before=$fixture->pending;$writes=$fixture->writes;$input['advertised_media_port']='65536';$bad=$fixture->saveOtherSettings($input);
 if($bad['success']||$fixture->writes!==$writes||$fixture->pending!==$before)throw new RuntimeException('Invalid advertised address partially saved settings.');
}
if (!isset($argv[1])) {
    $clients = $fixture->normalizeDesktopClients([
        ['id'=>'desk_a','username'=>'office','name'=>'Office','password'=>'test-a','enabled'=>'1'],
        ['id'=>'desk_b','username'=>'lobby','name'=>'Lobby','password'=>'test-b','enabled'=>'1'],
    ], $settings);
    $fixture->settings['desktop_clients'] = $clients;
    $fixture->pending = null;
    $base = ['sls_general_form_present'=>'1','sls_general_form_complete'=>'1',
        'desktop_clients_present'=>'1','desktop_clients_complete'=>'1'];
    $survivor = ['id'=>'desk_b','username'=>'lobby','name'=>'Lobby','enabled'=>'1','password'=>''];
    $cases = [
        [$base + ['desktop_clients_json'=>'[]','desktop_clients_deleted'=>'[]'], null],
        [$base + ['desktop_clients_json'=>'{}','desktop_clients_deleted'=>'["desk_a","desk_b"]'], null],
        [$base + ['desktop_clients_json'=>'0','desktop_clients_deleted'=>'["desk_a","desk_b"]'], null],
        [$base + ['desktop_clients_json'=>'[null]','desktop_clients_deleted'=>'["desk_a","desk_b"]'], null],
        [array_diff_key($base,['desktop_clients_present'=>true]) + ['desktop_clients_json'=>'[]'], null],
        [$base + ['desktop_clients_json'=>json_encode([$survivor]),'desktop_clients_deleted'=>'["desk_b"]'], null],
        [$base + ['desktop_clients_json'=>json_encode([$survivor]),'desktop_clients_deleted'=>'["desk_a","desk_a"]'], null],
        [$base + ['desktop_clients_json'=>json_encode([$survivor]),'desktop_clients_deleted'=>'["desk_a"]'], [$clients[1]]],
        [$base + ['desktop_clients_deleted'=>'["desk_b"]'], []],
    ];
    foreach ($cases as $index=>[$post,$expectedRoster]) {
        $before = $fixture->pending;
        $writes = $fixture->writes;
        $expectSuccess = $expectedRoster !== null;
        $res = $fixture->saveOtherSettings($post);
        if ($res['success'] !== $expectSuccess || $fixture->writes !== $writes + (int)$expectSuccess
            || (!$expectSuccess && $fixture->pending !== $before)) {
            throw new RuntimeException('Desktop delete case '.$index.' failed: '.json_encode($res));
        }
        if ($expectSuccess && $fixture->pending['desktop_clients'] !== $expectedRoster) {
            throw new RuntimeException('Saving a desktop removal changed the wrong client or its credential.');
        }
    }
    if ($fixture->settings['desktop_clients'] !== $clients) throw new RuntimeException('Save changed active clients before Apply Config.');
}
echo "Actual General Settings save preserves advertised HTTPS host/ports and credentials; invalid addresses do not partially save.\n";
