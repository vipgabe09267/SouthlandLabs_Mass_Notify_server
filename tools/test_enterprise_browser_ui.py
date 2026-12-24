#!/usr/bin/env python3
"""Optional isolated Chromium audit; browser/driver paths are explicit local test dependencies."""
import base64
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
import unittest
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / 'slsmassnotifyserver'
MOBILE_WIDTH = int(os.environ.get('SLS_UI_MOBILE_WIDTH', '390'))
if MOBILE_WIDTH not in (320, 360, 390, 768):
    raise SystemExit('Choose a supported private UI fixture width: 320, 360, 390 or 768.')
if os.environ.get('SLS_TEST_NAMESPACE') != 'entered' or os.environ.get('SLS_TEST_PARENT_NET_NS') in (None, '', os.readlink('/proc/self/ns/net')):
    raise SystemExit('Use the isolated fixture runner; no browser was started.')
driver = os.environ.get('SLS_UI_PYTHON_PATH')
browser_path = os.environ.get('SLS_UI_CHROMIUM')
if not driver or not browser_path or not Path(browser_path).is_file():
    print('SKIPPED optional browser audit: set SLS_UI_PYTHON_PATH and SLS_UI_CHROMIUM to preinstalled local dependencies. No browser checks ran; this fixture downloads nothing.')
    raise SystemExit(1 if os.environ.get('SLS_UI_REQUIRED') == '1' else 0)
sys.path.insert(0, driver)
try:
    from playwright.sync_api import expect, sync_playwright
except ImportError:
    print('SKIPPED optional browser audit: the configured local Python driver is unavailable. No browser checks ran.')
    raise SystemExit(1 if os.environ.get('SLS_UI_REQUIRED') == '1' else 0)
spec = importlib.util.spec_from_file_location('enterprise_portal_browser_helper', ROOT / 'tools/test_operator_portal_http.py')
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)

def unnamed_editable_controls(page):
    return page.locator('input:not([type="hidden"]):not([type="submit"]):not([type="button"]):not([type="reset"]),select,textarea').evaluate_all('''nodes=>nodes.filter(node=>{
        if(!node.getClientRects().length||node.disabled||node.getAttribute('aria-hidden')==='true')return false;
        if(node.closest('label'))return false;
        if(node.id&&document.querySelector('label[for="'+CSS.escape(node.id)+'"]'))return false;
        if((node.getAttribute('aria-label')||'').trim())return false;
        const ids=(node.getAttribute('aria-labelledby')||'').trim().split(/\\s+/).filter(Boolean);
        return !ids.some(id=>{const label=document.getElementById(id);return label&&(label.textContent||'').trim();});
    }).map(node=>({tag:node.tagName.toLowerCase(),id:node.id,name:node.name,html:node.outerHTML.slice(0,240)}))''')


class EnterpriseBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = helper.PortalHttpTests
        cls.fixture.setUpClass()
        cls.root = cls.fixture.root
        # Optional exact PBX presentation assets, copied into the private web
        # fixture. Never load a production route or an external font service.
        cls.theme_assets = []
        for variable, name, limit in [('SLS_UI_BOOTSTRAP_CSS','bootstrap.css',1048576),
                                      ('SLS_UI_FONT_CSS','font-awesome.css',1048576),
                                      ('SLS_UI_THEME_CSS','pbx-theme.css',1048576),
                                      ('SLS_UI_FONT_WOFF2','fontawesome-webfont.woff2',1048576)]:
            configured = os.environ.get(variable)
            if not configured: continue
            path = Path(configured)
            if path.is_symlink() or not path.is_file() or not 1 <= path.stat().st_size <= limit:
                raise RuntimeError('The supplied public PBX presentation fixture is unsafe or missing: '+variable)
            body = path.read_bytes()
            if name == 'font-awesome.css': body = body.replace(b'../fonts/', b'/pbx-ui/')
            (cls.root/name).write_bytes(body)
            if name.endswith('.css'): cls.theme_assets.append(name)
        settings = {**cls.fixture.original, 'enterprise_labs': {'enabled': True}, 'enterprise_identity': {}, 'directory_sync': {}, 'subscriber_browser': {}}
        cls.fixture.write_settings(settings)
        php = '''<?php
declare(strict_types=1);
require_once MODULE.'/EnterpriseIdentityManagement.php';require_once MODULE.'/EnterpriseAdministration.php';
require_once MODULE.'/Operators.php';require_once MODULE.'/EnterpriseClusterConfig.php';require_once MODULE.'/EnterpriseOperationsConfig.php';require_once MODULE.'/EnterpriseIntegrations.php';require_once MODULE.'/ConfigCrypto.php';
use SLS\\MassNotify\\{EnterpriseIdentityConfig,DirectoryConfig,SubscriberConfig,IncidentConfig,IncidentStore,EnterpriseOperationsConfig,EnterpriseClusterConfig,EnterpriseIntegrationsConfig,LabsSafety};
use FreePBX\\modules\\SlsConfigCrypto;
define('SLS_IDENTITY_FIXTURE',FIXTURE);define('FREEPBX_IS_AUTH',true);
function load_view($path,$variables=[]){extract($variables);ob_start();include $path;return ob_get_clean();}
if(!function_exists('_')){function _($v){return $v;}}
'''
        management = (ROOT / 'tools/test_enterprise_identity_management.php').read_text()
        start = management.index('class EnterpriseIdentityFixture\n')
        end = management.index('$module=new EnterpriseIdentityFixture()', start)
        model = management[start:end].replace('class EnterpriseIdentityFixture', 'class EnterpriseBrowserCentral')
        model = model.replace('use \\FreePBX\\modules\\SlsEnterpriseLabs;', '''use \\FreePBX\\modules\\SlsEnterpriseLabs;
 use \\FreePBX\\modules\\SlsEnterpriseAdministration {enterpriseAdministratorAction as private actualAdministratorAction;}
 use \\FreePBX\\modules\\SlsEnterpriseIntegrations;
 use \\FreePBX\\modules\\SlsOperators;''')
        model = re.sub(r' protected function assertEnterpriseAdministrator\(\):void\{[^\n]+\}\n', '', model)
        model = model[:model.rfind('}')] + '''
 public function currentOperator():array{return ['id'=>'recovery_admin','username'=>'fixture-admin','operator_role'=>'administrator'];}
 public function getCsrfToken():string{return $_SESSION['central_csrf']??=bin2hex(random_bytes(32));}
 public function validateCsrfToken($value):bool{return is_string($value)&&hash_equals($this->getCsrfToken(),$value);}
 private function configurationPathMetadata($path){return file_exists($path)?lstat($path):null;}
 private function getDefaultSettings():array{return ['enterprise_operations'=>EnterpriseOperationsConfig::defaults()];}
 public function enterpriseAdministratorAction(string $action,array $input):array{file_put_contents(FIXTURE.'/central-actions.jsonl',json_encode(['action'=>$action,'input'=>$input])."\\n",FILE_APPEND|LOCK_EX);if($action==='integrations_labs_send'){return ['success'=>true,'message'=>'Inert browser fixture: no delivery.'];}return $this->actualAdministratorAction($action,$input);}
 public function enforceOperatorPageAccess(string $page):void{}
 public function operatorAccessState():array{return ['access'=>['enabled'=>false,'portal_enabled'=>false,'accounts'=>[]],'directory'=>['accounts'=>[],'warnings'=>[]],'sites'=>[],'locations'=>[],'devices'=>[],'audiences'=>[],'revision'=>str_repeat('a',64),'security_activity'=>['events'=>[],'notices'=>[]]];}
 public function getConfiguredPjsipExtensionNumbers():array{return ['1000'];}
 public function getEnterpriseClusterConfiguration():array{return EnterpriseClusterConfig::defaults();}
 public function renderClusterPage(string $endpoint,string $csrf):string{return load_view(MODULE.'/views/cluster.php',['config'=>$this->getEnterpriseClusterConfiguration(),'endpoint'=>$endpoint,'csrf'=>$csrf,'revision'=>str_repeat('a',64)]);}
 public function configureEnterpriseCluster(array $input):array{$settings=$this->getActiveSettings();$settings['enterprise_cluster']=$input;$this->assertEnterpriseActivationSafe($settings);return ['success'=>true,'revision'=>str_repeat('b',64),'message'=>'Inert browser fixture: no cluster activation.'];}
 public function getEnterpriseIntegrationState():array{$cfg=EnterpriseIntegrationsConfig::normalize($this->getActiveSettings()['enterprise_integrations']??[]);return ['config'=>EnterpriseIntegrationsConfig::redacted($cfg),'revision'=>hash('sha256',json_encode($cfg,JSON_THROW_ON_ERROR)),'catalog'=>EnterpriseIntegrationsConfig::catalog(),'radio_catalog'=>\SLS\MassNotify\RadioGateway::catalog(),'history'=>[['request_id'=>str_repeat('a',32),'kind'=>'meeting','state'=>'uncertain','created_at'=>time()-600,'finished_at'=>time()-590,'detail'=>'Fixture uncertainty']],'sensor_health'=>[],'storage_error'=>'','journal_usage'=>[],'browser_people'=>[],'runtime_dependencies'=>['curl'=>true,'openssl'=>true,'dom'=>true],'extensions'=>['1000'],'sms_recipients'=>[],'voice_recipients'=>[],'people'=>[],'incidents'=>[]];}
 public function enterpriseOperationsPeople():array{return $this->enterpriseOperationsState()['people'];}
 public function enterpriseOperationsState():array{$cfg=EnterpriseOperationsConfig::normalize($this->getActiveSettings()['enterprise_operations']??[]);return ['config'=>$cfg,'revision'=>hash('sha256',json_encode($cfg,JSON_THROW_ON_ERROR)),'sites'=>[['id'=>'site_a','name'=>'Fixture Site']],'people'=>[['id'=>'pbx:fixture-admin','name'=>'Fixture administrator'],['id'=>'pbx:reviewer','name'=>'Fixture reviewer']],'templates'=>[['id'=>'tpl_'.str_repeat('a',24),'name'=>'Browser template','title'=>'Office update','message'=>'Meet at the south exit.','fields'=>[]]],'audiences'=>[['id'=>'grp_'.str_repeat('a',24),'name'=>'Saved fixture audience']],'marker_choices'=>[['kind'=>'location','id'=>'room_a','name'=>'Fixture room']],'tones'=>[],'timezone'=>'UTC','timezones'=>['UTC','America/Chicago'],'reviews'=>[],'drill_report'=>[
 ['id'=>'drill_'.str_repeat('b',24),'name'=>'Assigned practice','enabled'=>true,'owner_id'=>'pbx:fixture-admin','status'=>'assigned','template_id'=>'tpl_'.str_repeat('a',24),'due_at'=>'2027-02-18T12:01:10Z','runs'=>[
 ['id'=>'run_'.str_repeat('a',64),'state'=>'queued','archived'=>true,'assignment'=>['objectives'=>['Past exercise']],'created_at'=>'2026-10-01T12:00:00Z','reviews'=>[]]]],
 ['id'=>'drill_'.str_repeat('c',24),'name'=>'Paused practice','enabled'=>false,'owner_id'=>'pbx:reviewer','status'=>'disabled','template_id'=>'tpl_'.str_repeat('a',24),'due_at'=>'2027-02-18T12:01:10Z','runs'=>[]]],
 'incident_choices'=>[['id'=>'inc_'.str_repeat('a',32),'name'=>'Assigned browser incident']]];}
 public function getEnterpriseFloorplanImage(string $id):array{if($id!=='img_'.str_repeat('a',64)){throw new DomainException('Unknown private fixture image.');}return ['type'=>'image/png','bytes'=>base64_decode(substr(file_get_contents(FIXTURE.'/browser-image.txt'),22),true)];}
 public function enterpriseOperationsAction(string $action,array $input):array{if($action==='floorplan_overlay'){if($input!==['plan_id'=>'plan_'.str_repeat('a',24),'incident_id'=>'inc_'.str_repeat('a',32)]){throw new DomainException('Unexpected private overlay selection.');}return ['success'=>true,'plan'=>['image_id'=>'img_'.str_repeat('a',64),'markers'=>[['label'=>'Fixture room','x'=>50,'y'=>50,'status'=>'unconfirmed']]],'observed_at'=>gmdate('c'),'meaning'=>'Human responses remain separate from transport receipts.'];}if($action==='drill_report'){return ['success'=>true,'assignments'=>[]];}if($action!=='operations_save'){throw new DomainException('Only editor saves are inert in this fixture.');}$cfg=EnterpriseOperationsConfig::normalize($input['config']);$this->saveEnterpriseNamespace('enterprise_operations',$cfg,$input['revision']);return ['success'=>true,'message'=>'Fixture coordination settings saved.'];}
}
class FreePBX{public static function create(){return (object)['Slsmassnotifyserver'=>new EnterpriseBrowserCentral()];}}
session_name('SLSCENTRALFIXTURE');session_start();
require_once MODULE.((($_GET['display']??'')==='slsmassnotifyserver_operators')?'/page.slsmassnotifyserver_operators.php':'/page.slsmassnotifyserver_enterprise.php');
'''
        # The canonical writer remains under test; fixture configuration and
        # operational storage are private temporary files, never host PBX data.
        model = model.replace("'incident_workflows'=>IncidentConfig::class", "'incident_workflows'=>IncidentConfig::class,'enterprise_operations'=>EnterpriseOperationsConfig::class,'enterprise_integrations'=>EnterpriseIntegrationsConfig::class,'labs_safety'=>LabsSafety::class")
        model = model.replace('protected function assertEnterpriseActivationSafe(array $s):void{}', '')
        source = re.sub(r'\bFIXTURE\b',lambda _:json.dumps(str(cls.root)),(php + model).replace('MODULE', json.dumps(str(MODULE))))
        # Browser renderings use the same layout foundation as the PBX, while
        # JSON actions and private image downloads keep their exact responses.
        shell = '<?php if(($_SERVER["REQUEST_METHOD"]??"GET")==="GET"&&!isset($_GET["image_id"])) { echo \'<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1">\';'
        if 'bootstrap.css' not in cls.theme_assets:
            # FreePBX supplies this layout reset. Keep its box model when the
            # disposable runner has no optional exact Bootstrap asset.
            shell += 'echo \'<style>*,*::before,*::after{box-sizing:border-box}body{margin:0}</style>\';'
        for name in cls.theme_assets:
            shell += 'echo '+json.dumps('<link rel="stylesheet" href="/pbx-ui/'+name+'">')+';'
        shell += 'echo \'</head><body>\'; } ?>'
        source = source.replace("session_name('SLSCENTRALFIXTURE');session_start();", "session_name('SLSCENTRALFIXTURE');session_start();\n?>"+shell+"<?php\n")
        (cls.root / 'central.php').write_text(source)
        # Render the actual account view in FreePBX's table-width shell with
        # populated protected activity, including long and escaped actor text.
        activity=[]
        for action, actor, ok in [('operator_sign_in_completed','operator:'+'a'*140,True),
                                  ('operator_login_failed_password','operator:<script>window.auditInjected=true</script>',False),
                                  ('operator_reset_link_issued','operator:fixture-administrator',True),
                                  ('config_export_encrypted','web:'+'b'*140,True)]:
            activity.append({'created_at':'2026-10-04T00:00:00+00:00','ip':'2001:db8:ffff:ffff:ffff:ffff:ffff:ffff',
                             'method':'POST','action':action,'actor':actor,'status':200 if ok else 401,'ok':ok,
                             'operator_id':'api_'+'a'*24,'operator_username':'saved-'+'c'*134})
        (cls.root/'browser-security.json').write_text(json.dumps(activity))
        operator_view='''<?php
require_once MODULE.'/SecurityAudit.php';
if(!function_exists('_')){function _($v){return $v;}}
$rows=json_decode(file_get_contents(__DIR__.'/browser-security.json'),true,16,JSON_THROW_ON_ERROR);
$state=['access'=>['enabled'=>false,'portal_enabled'=>false,'accounts'=>[]],
 'directory'=>['accounts'=>[],'warnings'=>[]],'sites'=>[],'locations'=>[],'devices'=>[],'audiences'=>[],
 'revision'=>str_repeat('a',64),'security_activity'=>['events'=>array_map([\\SLS\\MassNotify\\SecurityAudit::class,'project'],$rows),'notices'=>[]]];
$csrf_token=str_repeat('b',64);$endpoint='/operator-config.php';$identity_settings='';
?><!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><style>
*{box-sizing:border-box}body{margin:0;font:14px Arial,sans-serif}#page_body{display:table;width:100%}.container-fluid{padding:0 15px}.btn{display:inline-block;padding:6px 12px}.table{margin-bottom:20px}th{font-weight:700}
</style></head><body><div id="page_body"><?php include MODULE.'/views/operators.php';?></div></body></html>
'''.replace('MODULE',json.dumps(str(MODULE)))
        (cls.root/'operator-config.php').write_text(operator_view)
        jquery=os.environ.get('SLS_UI_JQUERY')
        cls.dashboard_available=bool(jquery and Path(jquery).is_file())
        if cls.dashboard_available:
            (cls.root/'widget-jquery.js').write_bytes(Path(jquery).read_bytes())
            widget=r'''<?php
if(!function_exists('_')){function _($v){return $v;}}
$setup_complete=true;$csrf_token=str_repeat('b',64);
$announcement_targets=[['extension'=>'1000','name'=>'Private fixture handset','registered'=>true]];
?><!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1">
<style>*{box-sizing:border-box}body{margin:0;padding:8px;font:14px Arial,sans-serif}.form-control{display:block;width:100%}.btn{padding:7px 12px}.modal{display:none}pre{white-space:pre-wrap}</style>
<script src="/widget-jquery.js"></script></head><body><?php include MODULE.'/dashboard/views/sections/sls-mass-notify-announcement.php';?></body></html>
'''.replace('MODULE',json.dumps(str(MODULE)))
            (cls.root/'widget.php').write_text(widget)
        # The real page, input decoder, save handler and normalizers. Only PBX
        # lookups, settings persistence and the script inspector are stand-ins.
        automation_view=r'''<?php
require_once MODULE.'/Automations.php';
if(!function_exists('_')){function _($v){return $v;}}
function load_view($path,$variables=[]){extract($variables);ob_start();include $path;return ob_get_clean();}
class FreePBX {
    static function create(){return (object)['Slsmassnotifyserver'=>new BrowserAutomations];}
}
class BrowserAutomations {
    use \FreePBX\modules\SlsAutomations;
    const PLUGIN_DATA_DIR=__DIR__, HERO_IMAGE='', FILE=__DIR__.'/pending-automations.json';
    public $FreePBX;
    function __construct(){$this->FreePBX=(object)['Extensions'=>$this];}
    function currentOperator(){return ['operator_role'=>'administrator'];}
    function enforceOperatorPageAccess($page){if($page!=='slsmassnotifyserver_automations'){throw new Exception;}}
    function getCsrfToken(){return str_repeat('b',64);}
    function validateCsrfToken($token){return hash_equals($this->getCsrfToken(),$token);}
    protected function automationStoreDirectory():string{return __DIR__.'/fixture-automations';}
    function getActiveSettings(){
        $template=\SLS\MassNotify\IncidentConfig::template(['id'=>'tpl_'.str_repeat('a',24),'name'=>'Building notice',
            'title'=>'Update','message'=>'Follow instructions in {{area}}','fields'=>[['key'=>'area','label'=>'Area']],
            'delivery'=>['desktop_clients'=>['fixture']]]);
        return ['enabled'=>'1','incident_workflows'=>['templates'=>[$template]],
            'location_directory'=>['nodes'=>[['id'=>'loc_'.str_repeat('b',24),'name'=>'North building','type'=>'site']]]];
    }
    function getPendingSettings(){return is_file(self::FILE)?json_decode(file_get_contents(self::FILE),true):null;}
    function persistPendingSettings($s){file_put_contents(self::FILE,json_encode($s,JSON_THROW_ON_ERROR));}
    function isSetupComplete($s){return true;}
    function freezeIncidentDelivery($delivery){return $delivery;}
    function getAllPjsipExtensions(){return [['extension'=>'1000']];}
    function getConfiguredPjsipExtensionNumbers(){return ['1000'];}
    function checkUsage($numbers,$ignore){return [];}
    function queryLivePagingDialplan($number){return [];}
    static function livePagingDialplanHasConflict($usage,$type){return false;}
    function inspectAutomationScript(string $path):array{return ['ok'=>true,'sha256'=>hash('sha256',$path)];}
}
require MODULE.'/page.slsmassnotifyserver_automations.php';
'''.replace('MODULE',json.dumps(str(MODULE)))
        (cls.root/'automation-view.php').write_text(shell+automation_view)
        incident_view=r'''<?php
require_once MODULE.'/IncidentService.php';require_once MODULE.'/IncidentLanguages.php';
if(!function_exists('_')){function _($v){return $v;}}
function load_view($path,$variables=[]){extract($variables);ob_start();include $path;return ob_get_clean();}
if($_SERVER['REQUEST_METHOD']==='POST'){
 if(($_POST['slsmassnotifyserver_csrf']??'')!==str_repeat('b',64)){http_response_code(403);echo '{}';return;}
 $payload=json_decode($_POST['payload']??'{}',true,24,JSON_THROW_ON_ERROR);
 if($_POST['slsmassnotifyserver_action']==='save_languages'){\SLS\MassNotify\IncidentConfig::recipientLanguages($payload['recipient_languages']);}
 file_put_contents(__DIR__.'/browser-incident-action.json',json_encode(['action'=>$_POST['slsmassnotifyserver_action'],'input'=>$payload]));
 header('Content-Type: application/json');echo json_encode(['success'=>true]);return;
}
$template=\SLS\MassNotify\IncidentConfig::template(['id'=>'tpl_'.str_repeat('d',24),'name'=>'Browser language fixture','title'=>'Initial fixture','message'=>'Initial fixture message',
 'delivery'=>['desktop_clients'=>['desktop0','desktop1']], 'language_variants'=>[
 ['locale'=>'es','label'=>'Spanish','title'=>'Mensaje de prueba','message'=>'Mensaje inicial de prueba','review_note'=>'Fixture only','reviewed'=>true],
 ['locale'=>'fr','label'=>'French','title'=>'Message de test','message'=>'Message initial de test','review_note'=>'Fixture only','reviewed'=>true]]]);
$preferences=[];$choices=['desktop_clients'=>[]];for($n=0;$n<160;$n++){
 $preferences[]=['channel'=>'desktop_clients','recipient_id'=>'desktop'.$n,'locale'=>$n%2 ? 'fr' : 'es'];$choices['desktop_clients'][]=['id'=>'desktop'.$n,'name'=>'Desktop '.$n];}
$choices['extensions']=[['id'=>'1000','name'=>'Desk phone']];
$choices['browser_recipient_ids']=[['id'=>'sub_'.str_repeat('a',24),'name'=>'Private browser fixture']];
$choices['connector_ids']=[['id'=>'conn_'.str_repeat('b',24),'name'=>'Private connector fixture']];
$service=new \SLS\MassNotify\IncidentService(new \SLS\MassNotify\IncidentStore(__DIR__.'/browser-incidents'),fn()=>$template,fn($d)=>$d,
 fn($d,$m,$t,$c)=>['success'=>true,'job_id'=>'job_'.md5(json_encode($c))],fn($j)=>['success'=>true,'job_id'=>$j,'receipts'=>[['channel'=>'desktop','target'=>'Fixture desktop','state'=>'received','detail'=>'Received by desktop app']]],null,
 fn($t,$d,$f,$l,$test)=>\SLS\MassNotify\IncidentLanguages::plan($t,$d,$preferences,$f,$l,$test,fn($targets)=>$targets));
$incident=$service->start(['template_id'=>$template['id'],'request_id'=>str_repeat('d',32),'fields'=>[],'is_test'=>false],['identity'=>'Browser fixture','source'=>'test']);$incident=$service->get($incident['id']);
if (isset($_GET['busy_phone'])) {
 $first=array_key_first($incident['operations']);
 $result=&$incident['operations'][$first]['language_jobs'][0]['delivery_result'];
 $result['receipts'][]=['channel'=>'audio','target'=>'1000','state'=>'queued','detail'=>'Submitted to Asterisk'];
 $result['phone_outcomes']=['available'=>true,'truncated'=>false,'targets'=>[
    ['recipient_id'=>'1000','attempt'=>1,'contact_index'=>1,'dial_status'=>'BUSY','ended'=>true,'answered'=>false,'joined'=>false,'uncertain'=>false]]];
 unset($result);
}
?><!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><style>*{box-sizing:border-box}body{margin:0;font:14px Arial}.container-fluid{padding:0 15px}.btn{display:inline-block;padding:6px 12px}</style></head><body><?php
if (isset($_GET['templates'])) {
 $incident=null;
 $template['delivery']['audio_mode']='tts';
 $template['delivery']['opening_tone']='Fixture_Tone';
 if(isset($_GET['launch'])){
    $template['title']='Notice for {{area}}';
    $template['message']='Meet in {{area}}. Check {{area}}.';
    $template['fields']=[['key'=>'area','label'=>'Area']];
 }
}
echo load_view(MODULE.'/views/incidents.php',['templates'=>[$template],'active_templates'=>[$template],'choices'=>$choices,'tones'=>['Fixture_Tone'],
 'recipient_languages'=>$preferences,'active_recipient_languages'=>$preferences,'incident'=>$incident,'listing'=>['success'=>true,'incidents'=>[]],'csrf_token'=>str_repeat('b',64)]);
?></body></html>
'''.replace('MODULE',json.dumps(str(MODULE)))
        (cls.root/'incident-view.php').write_text(incident_view)
        seed = '''require_once MODULE.'/ConfigCrypto.php';require_once MODULE.'/IncidentConfig.php';require_once MODULE.'/EnterpriseOperationsConfig.php';
$s=['enterprise_labs'=>['enabled'=>true],'control_api'=>['base_url'=>'https://pbx.example.test/api/sls-mass-notify'],'incident_workflows'=>['schema'=>1,'templates'=>[\\SLS\\MassNotify\\IncidentConfig::template(['id'=>'tpl_'.str_repeat('a',24),'name'=>'Browser template','title'=>'Fixture','message'=>'Fixture','delivery'=>['extensions'=>['1000']]])]],'operator_access'=>['accounts'=>[]]];
$s['enterprise_operations']=\\SLS\\MassNotify\\EnterpriseOperationsConfig::normalize(['enabled'=>true,'floorplans'=>['enabled'=>true,'plans'=>[['id'=>'plan_'.str_repeat('a',24),'name'=>'Private assigned plan','enabled'=>true,'site_id'=>'site_a','image_id'=>'img_'.str_repeat('a',64),'markers'=>[]]]]]);
file_put_contents(FIXTURE.'/active.config',\\FreePBX\\modules\\SlsConfigCrypto::encode($s));chmod(FIXTURE.'/active.config',0640);'''
        import subprocess
        subprocess.run(['php', '-r', seed.replace('MODULE', json.dumps(str(MODULE))).replace('FIXTURE', json.dumps(str(cls.root)))], check=True, capture_output=True)
        diagnostic_view=r'''<?php
require_once MODULE.'/api/sls-mass-notify/security.php';require_once MODULE.'/api/sls-mass-notify/sms/Service.php';require_once MODULE.'/DeviceAcceptance.php';
function load_view($path,$variables=[]){extract($variables);ob_start();include $path;return ob_get_clean();}
if(isset($_GET['desktop_delete'])){
    $fixture = require dirname(MODULE).'/tools/fixtures/general_settings_save.php';
    $settings = $fixture->settings;
    $settings['desktop_clients'] = $fixture->normalizeDesktopClients([['id'=>'desk_fixture',
        'username'=>'office','name'=>'Front Office','client_id'=>'cli_fixture','password'=>'fixture-only','enabled'=>'1']], $settings);
    $settings['sipnotify']['device_format_overrides']=[str_repeat('a',32)=>['extension'=>'1000','label'=>'Office phone','format'=>'yealink']];
    $fixture->settings = $settings;
    $pendingPath = __DIR__.'/desktop-deletion-pending.json';
    if(is_file($pendingPath)) $fixture->pending = json_decode(file_get_contents($pendingPath),true,64,JSON_THROW_ON_ERROR);
    if($_SERVER['REQUEST_METHOD']==='POST' && ($_POST['slsmassnotifyserver_action']??'') === 'save_other_settings') {
        if (($_POST['slsmassnotifyserver_csrf']??'') !== 'fixture-csrf') {http_response_code(403); return;}
        $result = $fixture->saveOtherSettings($_POST);
        if(!$result['success']) {http_response_code(422); echo htmlspecialchars(json_encode($result)); return;}
        file_put_contents($pendingPath,json_encode($fixture->pending,JSON_THROW_ON_ERROR));
        file_put_contents(__DIR__.'/general-post.json',json_encode($_POST,JSON_THROW_ON_ERROR));
        header('Location: /diagnostics.php?settings=1&desktop_delete=1#settings-desktops',true,303); return;
    }
}
if($_SERVER['REQUEST_METHOD']==='POST'){file_put_contents(__DIR__.'/general-post.json',json_encode($_POST));header('Content-Type: text/plain');echo 'Inert UI fixture: request captured; no update or notification.';return;}
?><!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><style>*{box-sizing:border-box}body{margin:0;font:14px Arial;color:#334155}.container-fluid{padding:0 15px}table{width:100%;border-collapse:collapse}td,th{padding:8px;text-align:left}.label{padding:3px 6px;border-radius:4px}.label-info{background:#dbeafe}.label-warning{background:#fef3c7}.label-danger{color:#b91c1c}.panel{border:1px solid #ddd;border-radius:6px;margin:12px 0}.panel-heading,.panel-body{padding:12px}.btn{padding:9px 12px;border:1px solid #aaa;border-radius:4px;display:inline-block}.row{display:flex;flex-wrap:wrap}.col-md-4{width:33.333%;padding:12px}.col-md-12{width:100%;padding:12px}.form-control{display:block;width:100%;padding:8px;min-height:36px;border:1px solid #ccc;border-radius:4px}.help-block{font-size:13px;line-height:1.5;color:#64748b}label{display:block}@media(max-width:600px){.col-md-4{width:100%}}</style></head><body><?php
$minimum=($_GET['minimum']??'')==='higher' ? '1.2.3' : '1.0.16-beta';
if(isset($_GET['settings'])){
 $settings=['desktop_minimum_version'=>$minimum,'log_retention_days'=>90,'phone_device_limit'=>25,'desktop_client_limit'=>25,'updates'=>['github_enabled'=>'0','channel'=>'beta']];$csrf_token='fixture-csrf';$package_version='0.1.9-beta';$package_update_status=['state'=>'update','label'=>'Fixture update available','message'=>'Synthetic release; no installation.'];
 if(isset($_GET['desktop_delete'])){
    $settings = $fixture->pending ?? $fixture->settings;
    $has_pending_changes = $fixture->pending !== null;
    $desktop_clients = $settings['desktop_clients'];
 }
 if(isset($_GET['workspace'])){
    require_once MODULE.'/AdminWorkspace.php';
    $settings['public_pbx_host']='delivery.example.test';
    $package_version='0.2.3-beta';
    $admin_workspace=\SLS\MassNotify\AdminWorkspace::status();
    $admin_workspace['mode']='both';
    $admin_workspace['state']='available';
    $admin_workspace+=['start'=>'general','access'=>'open','revision'=>'0'];
    $admin_workspace['can_manage']=true;
    $admin_workspace['framework']='17.0.35';
    $admin_workspace['dashboard']='17.0.5';
    if($_GET['workspace']==='freepbx'){
        $admin_workspace['mode']='freepbx';
        $admin_workspace['state']='not_installed';
    } elseif($_GET['workspace']==='paused'){
        $admin_workspace['mode']='dedicated';
        $admin_workspace['state']=$admin_workspace['access']='paused';
        $admin_workspace['framework']='17.0.36';
    } elseif($_GET['workspace']==='readonly'){
        $admin_workspace['can_manage']=false;
    }
 }
 include MODULE.'/views/other_settings.php';
}else{
 $settings=['desktop_minimum_version'=>$minimum];
 $diagnostics=['checks'=>[['label'=>'Postfix service and queue','ok'=>true,'detail'=>'Postfix running. Zero queued messages.'],['label'=>'Phone collector','ok'=>false,'detail'=>'Fixture error: authenticated heartbeat missing. Check the collector service journal.']],
 'endpoints'=>[['extension'=>'1000','devices'=>[['format'=>'yealink','transport'=>'tls','user_agent'=>'Yealink T48G'],['format'=>'grandstream','transport'=>'udp','user_agent'=>'Grandstream GRP'],['format'=>'polycom','transport'=>'tcp','user_agent'=>'Polycom VVX']]]],
 'desktop_clients'=>array_map(static fn($i)=>['name'=>'Desktop '.$i,'client_id'=>'cli_'.$i,'client_version'=>'','compatibility'=>'not_reported','upgrade_required'=>true,'connection'=>'recent'],range(1,70))];
 include MODULE.'/views/help.php';
}
?></body></html>
'''.replace('MODULE',json.dumps(str(MODULE)))
        (cls.root/'diagnostic-view.php').write_text(diagnostic_view)
        router = '''<?php
$_SERVER['HTTPS']='on';$path=parse_url($_SERVER['REQUEST_URI'],PHP_URL_PATH);
if(preg_match('~^/pbx-ui/(bootstrap\.css|font-awesome\.css|pbx-theme\.css|fontawesome-webfont\.woff2)$~D',$path,$asset)){
 header('Content-Type: '.(str_ends_with($asset[1],'.woff2')?'font/woff2':'text/css'));readfile(__DIR__.'/'.$asset[1]);return;
}
if($path==='/diagnostics.php'){require __DIR__.'/diagnostic-view.php';return;}
if($path==='/widget.php'){require __DIR__.'/widget.php';return;}
if($path==='/widget-jquery.js'){header('Content-Type: application/javascript');readfile(__DIR__.'/widget-jquery.js');return;}
if($path==='/config.php'&&($_GET['display']??'')==='slsmassnotifyserver_automations'){require __DIR__.'/automation-view.php';return;}
if($path==='/config.php'){require __DIR__. (($_GET['display']??'')==='slsmassnotifyserver_incidents' ? '/incident-view.php' : '/central.php');return;}
if($path==='/operator-config.php'&&$_SERVER['REQUEST_METHOD']==='GET'){require __DIR__.'/operator-config.php';return;}
if(preg_match('~^/modules/slsmassnotifyserver/views/([a-z_]+\\.(?:js|css))$~D',$path,$m)){header('Content-Type: '.(str_ends_with($m[1],'.js')?'text/javascript':'text/css'));readfile(MODULE.'/views/'.$m[1]);return;}
if($path==='/mass-notify/display.php'){require __DIR__.'/mass-notify/display.php';return;}
if($path==='/mass-notify/display.js'){header('Content-Type: application/javascript');readfile(MODULE.'/portal/display.js');return;}
if($path==='/mass-notify/'){require __DIR__.'/mass-notify/index.php';return;}http_response_code(404);
'''.replace('MODULE', json.dumps(str(MODULE)))
        display_source=(MODULE/'portal/display.php').read_text().replace("'/var/www/html/admin/modules/slsmassnotifyserver'",json.dumps(str(MODULE))).replace("'/var/lib/asterisk/SLS_Mass_Notifications_Plugin/mass-notifications.config'",json.dumps(str(cls.root/'settings.json')))
        (cls.root/'mass-notify/display.php').write_text(display_source)
        (cls.root / 'router.php').write_text(router)
        # Real local password+MFA sessions feed the production portal view and
        # script. The fixture's submission adapter records payloads only.
        cls.template_id='tpl_'+'a'*24;cls.incident_id='inc_'+'a'*32;cls.review_id='review_'+'a'*32;cls.drill_id='drill_'+'a'*24;cls.run_id='run_'+'a'*64
        incident={'id':cls.incident_id,'title':'Assigned browser incident','severity':'warning','state':'open','is_test':True,'created_at':'2026-10-03T00:00:00Z',
                  'roster':[{'id':'assigned-person','name':'Assigned person','location':'Fixture room'}],'responses':{},
                  'response_counts':{'expected':1,'safe':0,'received':0,'needs_assistance':0,'missing':0,'no_response':1},'can_update':True,'submission_states':['awaiting_approval']}
        review={'id':cls.review_id,'state':'awaiting_approval','requested_by':'fixture-owner','expires_at':'2099-01-01T00:00:00Z','message':'Frozen fixture wording','title':'Assigned approval',
                'is_test':True,'recipients':{'phones':['1000']},'approvals':{},'history':[]}
        expired={**review,'id':'review_'+'b'*32,'title':'Expired fixture approval','expires_at':'2000-01-01T00:00:00Z'}
        run={'id':cls.run_id,'state':'queued','created_at':'2026-10-03T00:00:00Z','incident_id':cls.incident_id,'reviews':[],
             'assignment':{'id':cls.drill_id,'name':'Assigned exercise','template_id':cls.template_id,'objectives':['Observe the test alert']}}
        drills=[{'id':cls.drill_id,'name':'Assigned exercise','enabled':True,'template_id':cls.template_id,'due_at':'2027-01-01T00:00:00Z',
                 'objectives':['Observe the test alert'],'status':'launched_unreviewed','can_launch':True,'runs':[run]}]
        cls.plan_id='plan_'+'a'*24;cls.image_id='img_'+'a'*64
        view={'can_schedule':True,'templates':[{'id':cls.template_id,'name':'Browser template','title':'Notice · {{room}}','message':'Check {{room}}','fields':[{'key':'room','label':'Room'}],
                            'language_variants':[{'locale':'es','label':'Español','title':'Aviso · {{room}}','message':'Revise {{room}}','reviewed':True,'review_note':'Fixture wording'}]}],
              'incidents':[incident],'enterprise':{'enabled':True,'approvals':[review,expired],'drills':drills,'floorplans':[{'id':cls.plan_id,'name':'Private assigned plan'}],'warnings':[]}}
        (cls.root/'browser-operations.json').write_text(json.dumps(view))
        image=subprocess.check_output(['php','-r','$i=imagecreatetruecolor(2,2);ob_start();imagepng($i);echo base64_encode(ob_get_clean());'],text=True)
        (cls.root/'browser-image.txt').write_text('data:image/png;base64,'+image)
        bootstrap=(cls.root/'bootstrap.php').read_text()
        insertion="if(file_exists("+json.dumps(str(cls.root/'browser-operations.json'))+")){if($p['operator_role']==='administrator'){$state=array_replace($state,json_decode(file_get_contents("+json.dumps(str(cls.root/'browser-operations.json'))+"),true));}}\n"
        bootstrap=bootstrap.replace("  foreach(['1000','2000']",insertion+"  foreach(['1000','2000']")
        adapter='''function operatorAction($action,$input){
 $p=$this->currentOperator();$v=json_decode(file_get_contents(FIXTURE.'/browser-operations.json'),true);
 if($p['operator_role']==='administrator'&&in_array($action,['approval_approve','approval_submit','approval_reject','drill_start','drill_review','drill_report','floorplan_overlay','floorplan_image'],true)){
  file_put_contents(FIXTURE.'/browser-action.json',json_encode([$action,$input]));
  if($action==='drill_report')return ['success'=>true,'assignments'=>$v['enterprise']['drills']];
  if($action==='floorplan_image')return ['success'=>true,'image'=>file_get_contents(FIXTURE.'/browser-image.txt')];
  if($action==='floorplan_overlay')return ['success'=>true,'plan'=>['image_id'=>'img_'.str_repeat('a',64),'markers'=>[['label'=>'Fixture room','x'=>50,'y'=>50,'status'=>'unconfirmed','response_counts'=>['no_response'=>1]]]],'observed_at'=>gmdate('c'),'meaning'=>'Human responses remain separate from transport receipts.'];
  return ['success'=>true,'message'=>'Inert UI fixture: no submission.'];
 }
'''.replace('FIXTURE',json.dumps(str(cls.root)))
        bootstrap=bootstrap.replace('function operatorAction($action,$input){',adapter)
        (cls.root/'bootstrap.php').write_text(bootstrap)
        # Browser security checks use real HTTPS on an ephemeral loopback
        # proxy. Only this fixture certificate is trusted by its context.
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=127.0.0.1',
                        '-keyout',str(cls.root/'browser-key.pem'),'-out',str(cls.root/'browser-cert.pem')],check=True,capture_output=True)
        class Proxy(BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def forward(self):
                connection=HTTPConnection('127.0.0.1',cls.fixture.port,timeout=15)
                data=self.rfile.read(int(self.headers.get('Content-Length','0')))
                headers={key:value for key,value in self.headers.items() if key.lower() not in ['connection','content-length']}
                connection.request(self.command,self.path,body=data or None,headers=headers)
                response=connection.getresponse();body=response.read();self.send_response(response.status)
                for key,value in response.getheaders():
                    if key.lower() not in ['connection','content-length','transfer-encoding']:self.send_header(key,value)
                self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body);connection.close()
            do_GET=forward
            do_POST=forward
        cls.proxy=ThreadingHTTPServer(('127.0.0.1',0),Proxy)
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(str(cls.root/'browser-cert.pem'),str(cls.root/'browser-key.pem'))
        cls.proxy.socket=tls.wrap_socket(cls.proxy.socket,server_side=True)
        cls.proxy_thread=threading.Thread(target=cls.proxy.serve_forever,daemon=True);cls.proxy_thread.start()
        cls.browser_url='https://127.0.0.1:'+str(cls.proxy.server_port)
        cls.playwright = sync_playwright().start()
        cls.browser = cls.playwright.chromium.launch(executable_path=browser_path, headless=True,
                                                   args=['--no-sandbox', '--disable-dev-shm-usage', '--disable-background-networking'])
        cls.context = cls.browser.new_context(viewport={'width': 1440, 'height': 1000},ignore_https_errors=True)
        def fixture_route(route):
            url = route.request.url
            if not url.startswith(cls.browser_url + '/'):
                route.abort();return
            route.continue_()
        cls.context.route('**/*', fixture_route)
        cls.page = cls.context.new_page()
        cls.errors = []
        cls.page.on('pageerror', lambda error: cls.errors.append(str(error)))

    @classmethod
    def tearDownClass(cls):
        errors=[line for line in (cls.root/'server.log').read_text().splitlines() if any(term in line for term in ['Fatal error','Parse error','Warning:'])]
        if errors:print('\n'.join(errors[-10:]),flush=True)
        cls.context.close();cls.browser.close();cls.playwright.stop();cls.proxy.shutdown();cls.proxy.server_close();cls.proxy_thread.join();cls.fixture.tearDownClass()

    def test_audience_search_paging_ownership_and_config_budget(self):
        html=subprocess.check_output(['php','-r',
            '$escape=static fn($v)=>htmlspecialchars((string)$v,ENT_QUOTES|ENT_SUBSTITUTE,"UTF-8");include $argv[1];',
            str(MODULE/'views/audiences.php')],text=True,timeout=10)
        state={'audiences':[{'id':'grp_'+format(i,'024x'),'name':'Person '+str(i).zfill(3),
            'members':{'extensions':[]},'identities_current':True} for i in range(200)],
            'catalog':{'extensions':{'1000':{'id':'1000','label':'Private handset','available':True}}},'people':[],
            'configuration_budget':{'used_bytes':102400,'maximum_bytes':2097152,'audience_bytes':51200,
                'remaining_bytes':1994752,'within_limit':True}}
        bootstrap='''const state=STATE;
        document.getElementById('sls-audiences').hidden=false;
        new SlsAudienceEditor({state:()=>state,channels:{extensions:['Phones','phone']},canEdit:()=>true,
            request:async(action,input)=>{window.audienceSaved={action,input};return {state};},
            onSaved:()=>{},announce:message=>{window.audienceMessage=message;}});'''.replace('STATE',json.dumps(state).replace('<','\\u003c'))
        page=self.context.new_page();errors=[];page.on('pageerror',lambda error:errors.append(str(error)))
        try:
            page.set_content('<style>body{margin:8px;font-family:Arial,sans-serif}'+(MODULE/'views/locations.css').read_text()+'</style><main id="sls-locations">'+html+'</main><script>'+(MODULE/'views/audiences.js').read_text()+'\n'+bootstrap+'</script>')
            cards=page.locator('#sls-audience-list article')
            self.assertEqual(cards.count(),25)
            self.assertTrue(page.get_by_role('button',name='Add audience',exact=True).is_disabled())
            self.assertIn('100.0 / 2048 KiB',page.locator('#sls-audience-budget').inner_text())
            page.get_by_role('button',name='Show more audiences',exact=True).click()
            self.assertEqual(cards.count(),50)
            page.get_by_label('Find an audience',exact=True).fill('Person 199')
            self.assertEqual(cards.count(),1)
            page.get_by_role('button',name='Edit',exact=True).click()
            page.locator('#sls-audience-form details > summary').filter(has_text='Person profile').click()
            page.get_by_label('This audience contains one person’s devices',exact=True).check()
            self.assertFalse(page.locator('#sls-audience-ownership').is_checked())
            page.get_by_label('Preferred language',exact=True).select_option('es')
            page.locator('#sls-audience-ownership').check()
            page.set_viewport_size({'width':MOBILE_WIDTH,'height':844})
            self.assertLessEqual(page.evaluate('document.documentElement.scrollWidth'),MOBILE_WIDTH)
            page.get_by_role('button',name='Save audience',exact=True).click()
            self.assertEqual(page.evaluate('window.audienceSaved.input.person_profile'),
                {'directory_person_id':'','language':'es','ownership_reviewed':True})
            self.assertEqual(errors,[])
        finally:page.close()
        print('Audience Chromium: 200 saved entries, 25-row paging, name search, explicit ownership, encoded-config budget and mobile layout passed.',flush=True)

    def test_beta_notice_blocks_labs_warning_until_acknowledgment(self):
        page = self.context.new_page()
        try:
            # Model the pending global warning lifecycle before the real Labs
            # script runs. No timeout or missing response may release Labs.
            page.add_init_script('window.SlsBetaNoticeReady = new Promise(resolve => { window.finishBetaFixture = resolve; });')
            actions = self.root / 'central-actions.jsonl'
            before = actions.read_bytes() if actions.exists() else b''
            page.goto(self.browser_url + '/config.php?display=slsmassnotifyserver_enterprise')
            page.wait_for_function('Boolean(window.SlsLabsSafety)')
            page.wait_for_timeout(300)
            self.assertEqual(page.locator('#sls-labs-danger[open]').count(), 0)
            self.assertTrue(page.locator('[data-labs-panel]').evaluate_all('(panels) => panels.every(panel => panel.inert)'))
            self.assertEqual(actions.read_bytes() if actions.exists() else b'', before)
            page.evaluate('window.finishBetaFixture()')
            page.locator('#sls-labs-danger[open]').wait_for()
            self.assertTrue(page.locator('#sls-labs-danger-agree').is_disabled())
            self.assertEqual(json.loads(actions.read_text().splitlines()[-1])['action'], 'danger_begin')
            page.locator('#sls-labs-danger-cancel').click()
            page.wait_for_url('**/config.php?display=index')
        finally:
            page.close()

    def test_central_tabs_identity_revisions_typed_editors_and_warning_delay(self):
        page = self.page
        url = self.browser_url + '/config.php?display=slsmassnotifyserver_enterprise'
        page.goto(url)
        self.assertEqual(page.locator('#sls-enterprise-locked').count(), 1, page.content()[:2000])
        self.assertEqual(page.locator('#sls-cluster-config').count(),0,'Unacknowledged settings were included in the response')
        page.locator('#sls-labs-danger[open]').wait_for()
        self.assertEqual(page.locator('[data-danger-review]').count(), 0)
        self.assertIn('Keep Enterprise Labs off production systems', page.locator('#sls-labs-danger-title').inner_text())
        self.assertTrue(page.locator('#sls-labs-danger-agree').is_disabled())
        page.locator('#sls-labs-danger-cancel').click()
        page.wait_for_url('**/config.php?display=index')
        page.goto(url)
        page.locator('#sls-labs-danger[open]').wait_for()
        page.keyboard.press('Escape')
        page.wait_for_url('**/config.php?display=index')
        page.goto(url)
        page.locator('#sls-labs-danger[open]').wait_for()
        started = time.monotonic()
        self.assertTrue(page.locator('#sls-labs-danger-agree').is_disabled())
        self.assertTrue(page.locator('#sls-labs-danger-accept').is_disabled())
        page.wait_for_timeout(4100)
        self.assertTrue(page.locator('#sls-labs-danger-agree').is_disabled())
        page.wait_for_function('!document.getElementById("sls-labs-danger-agree").disabled')
        self.assertGreaterEqual(time.monotonic() - started, 4.8)
        page.locator('#sls-labs-danger-agree').check()
        page.locator('#sls-labs-danger-accept').click()
        page.locator('#sls-enterprise').wait_for()
        page.wait_for_function('()=>typeof window.SlsLabsActivation==="function"')
        # This editor fixture explicitly enables its sample floor plan.
        self.assertEqual(page.locator('#sls-labs-activation .label').inner_text(),'Active')
        page.reload()
        page.wait_for_timeout(300)
        self.assertEqual(page.locator('#sls-labs-danger[open]').count(), 0)
        self.assertFalse(page.locator('#sls-cluster-config input[name=enabled]').is_checked())
        self.assertFalse(page.locator('#sls-cluster-config input[name=mirroring_enabled]').is_checked())
        self.assertLess(page.locator('#sls-cluster-config .sls-field-help').first.bounding_box()['height'],30)
        self.assertGreaterEqual(page.locator('#sls-cluster-config select[name=mode]').bounding_box()['height'],36)
        help_icon = page.locator('#sls-cluster-config .sls-field-help').first
        help_icon.hover()
        tooltip = page.locator('#sls-labs-field-tooltip')
        self.assertTrue(tooltip.is_visible())
        self.assertEqual(tooltip.inner_text(), help_icon.get_attribute('data-help'))
        self.assertIn('Standalone is local only.', tooltip.inner_text())
        bounds = tooltip.bounding_box()
        self.assertGreaterEqual(bounds['x'], 0)
        self.assertLessEqual(bounds['x'] + bounds['width'], page.viewport_size['width'])
        help_icon.focus(); page.keyboard.press('Escape')
        self.assertFalse(tooltip.is_visible())
        if os.environ.get('SLS_REVIEW_SCREENSHOTS')=='1':print('SLS_UI_SCREENSHOT '+json.dumps({'name':'continuity','data':base64.b64encode(page.screenshot()).decode()}),flush=True)
        page.locator('[data-labs-tab="identity"]').click()
        self.assertEqual(page.locator('[data-save-config="identity"]').count(), 0)
        page.goto(self.browser_url + '/config.php?display=slsmassnotifyserver_operators')
        page.locator('[data-save-config="identity"]').click()
        page.locator('[data-identity-status]').get_by_text('Enterprise identity saved.', exact=False).wait_for()
        self.assertEqual(page.locator('#sls-labs-danger[open]').count(), 0)
        page.locator('[data-add-provider]').click()
        provider = json.loads(page.locator('[data-config="identity"]').input_value())['providers'][0]
        self.assertEqual(provider['vendor'], 'entra');self.assertFalse(provider['enabled'])
        page.goto(url)
        page.locator('[data-labs-tab="operations"]').click()
        if os.environ.get('SLS_REVIEW_SCREENSHOTS')=='1':print('SLS_UI_SCREENSHOT '+json.dumps({'name':'incident-coordination','data':base64.b64encode(page.screenshot(full_page=True)).decode()}),flush=True)
        drills=page.locator('#sls-enterprise-drills')
        self.assertEqual(drills.get_by_role('button',name='Launch drill').count(),1)
        self.assertEqual(drills.get_by_role('button',name='Record review').count(),0)
        self.assertIn('Archived',drills.inner_text())
        drills.get_by_role('button',name='Launch drill').click()
        editor=page.locator('#sls-enterprise-editor')
        self.assertIn('DRILL / TEST. Meet at the south exit.',editor.inner_text())
        editor.get_by_role('button',name='Close',exact=True).click()
        history=page.locator('details').filter(has=page.locator('#sls-operations-archive')).last
        history.locator('summary').first.click()
        archive=page.locator('#sls-operations-archive')
        with page.expect_response(lambda r:r.url==url and r.request.method=='POST'):
            archive.click()
        page.wait_for_function('!document.querySelector("#sls-operations-archive").disabled',timeout=3000)
        history.locator('summary').first.click()
        for section, fields in [('dual_approval', {'Name':'Fixture approval','Review lifetime (seconds)':'300'}),
                                ('drills', {'Name':'Fixture drill','Completion deadline':'2027-01-01T12:00'}),
                                ('shift_routing', {'Name':'Fixture shift','Start time':'08:00','End time':'17:00'})]:
            page.locator('[data-add-operation="' + section + '"]').click()
            dialog = page.locator('#sls-enterprise-editor')
            for label, value in fields.items():
                dialog.get_by_label(label, exact=True).fill(value)
            if section == 'dual_approval':
                dialog.get_by_label('Channels requiring review', exact=False).select_option(['phones'])
                dialog.get_by_label('Authorized people', exact=False).select_option(['pbx:fixture-admin','pbx:reviewer'])
            if section == 'drills':
                dialog.get_by_label('Completion deadline').fill('2027-01-01T12:00:10')
                dialog.get_by_label('Drill owner').select_option('pbx:reviewer')
                dialog.get_by_label('Review objectives', exact=False).fill('Observe the test\nRecord an observation')
            if section == 'shift_routing':
                dialog.get_by_label('Incident templates', exact=False).select_option(['tpl_' + 'a'*24])
                dialog.get_by_label('Start weekdays', exact=False).select_option(['1','2'])
                dialog.get_by_label('On-duty saved audiences', exact=False).select_option(['grp_' + 'a'*24])
            dialog.locator('[type="submit"]').click()
            self.assertEqual(page.locator('[data-operation-list="'+section+'"] .sls-ent-row').count(),1)
            if section == 'drills':
                edit=page.locator('[data-operation-list="drills"]').get_by_role('button',name='Edit')
                edit.click()
                deadline=dialog.get_by_label('Completion deadline')
                self.assertEqual(deadline.input_value(),'2027-01-01T12:00:10')
                deadline.fill('2027-01-01T12:00')
                dialog.locator('[type="submit"]').click()
                page.route(url,lambda r:r.fulfill(json={'success':True,'people':[{'id':'pbx:fixture-admin','name':'Remaining user'}]}))
                try:
                    edit.click()
                    dialog.wait_for(state='visible')
                    self.assertEqual(deadline.input_value(),'2027-01-01T12:00')
                    owner=dialog.get_by_label('Drill owner')
                    self.assertIn('Unavailable',owner.locator('option:checked').inner_text())
                    self.assertFalse(owner.evaluate('el=>el.checkValidity()'))
                    owner.select_option('pbx:fixture-admin')
                    self.assertTrue(owner.evaluate('el=>el.checkValidity()'))
                    dialog.get_by_role('button',name='Close',exact=True).click()
                finally:page.unroute(url)
        page.get_by_role('button',name='View incident overlay',exact=True).click()
        page.locator('#sls-enterprise-editor [type=submit]').click()
        page.locator('#sls-enterprise-editor .sls-ent-map img').wait_for()
        page.wait_for_function('document.querySelector("#sls-enterprise-editor .sls-ent-map img").naturalWidth===2')
        self.assertTrue(page.locator('#sls-enterprise-editor').evaluate('(n)=>n.open'))
        self.assertEqual(page.locator('#sls-enterprise-editor .sls-ent-marker').get_attribute('data-status'),'unconfirmed')
        page.locator('#sls-enterprise-editor [type=submit]').click()
        self.assertTrue(page.locator('#sls-enterprise-editor').evaluate('(n)=>n.open'))
        page.locator('#sls-enterprise-editor [data-close-enterprise]').first.click()
        page.locator('[data-add-operation="floorplans"]').click()
        self.assertEqual(page.locator('#sls-enterprise-editor input[type=file]').count(),1)
        page.locator('#sls-enterprise-editor [data-close-enterprise]').first.click()
        with page.expect_navigation():page.locator('#sls-operations-save').click()
        self.assertEqual(page.locator('[data-operation-list="drills"] .sls-ent-row').count(),1)
        page.locator('[data-labs-tab="integrations"]').click()
        page.locator('[data-provider-kind="speakers"] > summary').click()
        page.locator('[data-add="speaker"]').click()
        self.assertEqual(page.locator('#sls-integration-speakers .sls-integration-row').count(),1)
        page.get_by_text('Record reviewed provider evidence',exact=True).click()
        self.assertEqual(page.get_by_label('Reviewed outcome',exact=True).count(),1)
        self.assertEqual(page.get_by_label('Evidence reference',exact=True).count(),1)
        page.locator('#sls-provider-operations > summary').click()
        labs_submit=page.locator('#sls-integration-labs-send [type="submit"]')
        page.locator('#sls-integration-labs-message').fill('Isolated browser fixture')
        labs_submit.click()
        page.locator('#sls-integration-status').get_by_text('Inert browser fixture',exact=False).wait_for()
        self.assertTrue(labs_submit.is_enabled(),'Successful integration request left its submit control disabled')
        page.locator('[data-labs-tab="continuity"]').click()
        page.locator('#sls-cluster-config input[name=enabled]').check()
        page.locator('#sls-cluster-config input[name=mirroring_enabled]').check()
        page.wait_for_timeout(200)
        self.assertEqual(page.locator('#sls-labs-danger[open]').count(),0)
        page.locator('#sls-cluster-config input[name=mirroring_enabled]').uncheck()
        page.locator('#sls-cluster-config input[name=mirroring_enabled]').check()
        self.assertEqual(page.locator('#sls-labs-danger[open]').count(),0)
        self.assertEqual(self.errors,[])
        # Inspect responsiveness using actual rendered central widgets.
        page.set_viewport_size({'width':MOBILE_WIDTH,'height':844})
        page.locator('[data-labs-tab="identity"]').click()
        self.assertLessEqual(page.evaluate('document.documentElement.scrollWidth'), MOBILE_WIDTH)
        page.set_viewport_size({'width':1440,'height':1000})
        print('Central Chromium: tabs, revisioned identity POST, typed approval/drill/shift/floorplan editors, private overlay refresh, speaker row, five-second warning and mobile width passed.',flush=True)

    def test_coordination_removal_marks_editor_dirty_and_protects_navigation(self):
        page = self.page
        page.goto(self.browser_url + '/config.php?display=slsmassnotifyserver_enterprise')
        if page.locator('#sls-labs-danger[open]').count():
            page.wait_for_function('!document.getElementById("sls-labs-danger-agree").disabled')
            page.locator('#sls-labs-danger-agree').check()
            page.locator('#sls-labs-danger-accept').click()
        page.locator('[data-labs-tab="operations"]').click()
        plans = page.locator('[data-operation-list="floorplans"] .sls-ent-row')
        self.assertEqual(plans.count(), 1)
        try:
            plans.get_by_role('button', name='Remove', exact=True).click()
            self.assertEqual(plans.count(), 0)
            self.assertEqual(page.locator('#sls-enterprise').get_attribute('data-save-state'), 'editor')
            protected = page.evaluate('''() => {
                const event = new Event('beforeunload', {cancelable:true});
                window.dispatchEvent(event);
                return event.defaultPrevented;
            }''')
            self.assertTrue(protected, 'Unsaved coordination removal did not protect navigation')
        finally:
            # Discard this private editor change without persisting settings.
            page.evaluate("window.SlsSaveState.set(document.getElementById('sls-enterprise'), 'saved')")
            page.reload()
        self.assertEqual(plans.count(), 1, 'Removing in the editor unexpectedly persisted settings')

    def test_cluster_field_accessible_names_keep_help_as_description(self):
        page=self.page
        page.goto(self.browser_url+'/config.php?display=slsmassnotifyserver_enterprise')
        if page.locator('#sls-labs-danger[open]').count():
            page.wait_for_function('!document.getElementById("sls-labs-danger-agree").disabled')
            page.locator('#sls-labs-danger-agree').check()
            page.locator('#sls-labs-danger-accept').click()
        page.locator('#sls-enterprise').wait_for()
        form=page.locator('#sls-cluster-config')
        for name,label,role in [('cluster_id','Cluster ID','textbox'),
                                ('node_id','Local node ID','textbox'),
                                ('lease_seconds','Witness lease seconds','spinbutton')]:
            if name=='lease_seconds':
                form.locator('details').filter(has=page.locator('input[name="lease_seconds"]')).evaluate('(element)=>element.open=true')
            control=form.get_by_role(role,name=label,exact=True)
            self.assertEqual(control.count(),1,'Field help became part of the accessible name: '+name)
            description=control.get_attribute('aria-describedby')
            self.assertTrue(description,'Missing separately associated field help: '+name)
            help_text=form.locator('#'+description)
            self.assertEqual(help_text.count(),1)
            self.assertGreater(len(help_text.inner_text()),20)
            control.focus()
            self.assertTrue(control.evaluate('(element)=>element===document.activeElement'))

    def test_lite_blocks_enterprise_controls_and_explains_upgrade(self):
        path=self.root/'active.config';before=path.read_bytes();page=self.context.new_page();errors=[]
        page.on('pageerror',lambda error:errors.append(str(error)))
        try:
            code='require '+json.dumps(str(MODULE/'ConfigCrypto.php'))+';$p=$argv[1];$s=\\FreePBX\\modules\\SlsConfigCrypto::readFile($p);$s["deployment_profile"]="lite";$s["enterprise_labs"]=["enabled"=>true];file_put_contents($p,\\FreePBX\\modules\\SlsConfigCrypto::encode($s));'
            subprocess.run(['php','-r',code,str(path)],check=True,capture_output=True)
            page.goto(self.browser_url+'/config.php?display=slsmassnotifyserver_enterprise')
            warning=page.locator('#sls-enterprise-lite');warning.wait_for()
            self.assertIn('unavailable in Lite',warning.inner_text())
            self.assertIn('enterprise SSO',warning.inner_text())
            self.assertIn('--standard',warning.inner_text())
            self.assertEqual(page.locator('#sls-labs-master, #sls-labs-feature-save').count(),0)
            self.assertIn('slsmassnotifyserver_other',warning.get_by_role('link').get_attribute('href'))
            for width in (1440,MOBILE_WIDTH):
                page.set_viewport_size({'width':width,'height':900})
                self.assertTrue(warning.is_visible())
                self.assertTrue(page.locator('body').evaluate('(body)=>body.scrollWidth<=innerWidth'))
            self.assertEqual(errors,[])
        finally:path.write_bytes(before);page.close()

    def test_disabled_labs_badge(self):
        path=self.root/'active.config';before=path.read_bytes();page=self.context.new_page()
        try:
            code='require '+json.dumps(str(MODULE/'ConfigCrypto.php'))+';$p=$argv[1];$s=\\FreePBX\\modules\\SlsConfigCrypto::readFile($p);$s["enterprise_labs"]=["enabled"=>false];foreach(["enterprise_cluster","directory_sync","subscriber_browser","enterprise_integrations","enterprise_operations"] as $key){if(isset($s[$key]))$s[$key]["enabled"]=false;}file_put_contents($p,\\FreePBX\\modules\\SlsConfigCrypto::encode($s));'
            subprocess.run(['php','-r',code,str(path)],check=True,capture_output=True)
            page.goto(self.browser_url+'/config.php?display=slsmassnotifyserver_enterprise')
            page.locator('#sls-enterprise').wait_for()
            page.wait_for_function('()=>typeof window.SlsLabsActivation==="function"')
            self.assertEqual(page.locator('#sls-labs-activation .label').inner_text(),'Inactive')
            self.assertEqual(page.locator('#sls-labs-activation .label').evaluate('(n)=>getComputedStyle(n).backgroundColor'),'rgb(185, 28, 28)')
            self.assertIn('label-danger',page.locator('#sls-labs-activation .label').get_attribute('class'))
            self.assertIn('Risk warning acknowledged', page.locator('.sls-labs-risk-receipt').inner_text())
            self.assertTrue(page.locator('#sls-integration-form [data-setting="enabled"]').is_disabled())
            page.locator('#sls-labs-configure').click()
            dialog=page.locator('#sls-labs-feature-manager[open]')
            page.wait_for_function('!document.getElementById("sls-labs-master").disabled')
            self.assertEqual(dialog.locator('[data-labs-feature]').count(),22)
            self.assertTrue(dialog.locator('[data-labs-feature="floorplans"]').is_disabled())
            self.assertTrue(dialog.locator('#sls-labs-feature-save').is_disabled())
            self.assertIn('Keep Enterprise Labs off production systems',dialog.locator('footer').inner_text())
            dialog.locator('#sls-labs-master').check()
            self.assertTrue(dialog.locator('[data-labs-feature="floorplans"]').is_enabled())
            if os.environ.get('SLS_REVIEW_SCREENSHOTS')=='1':
                page.set_viewport_size({'width':320,'height':1000})
                dialog.evaluate('(n)=>n.scrollTop=0')
                print('SLS_UI_SCREENSHOT '+json.dumps({'name':'feature-manager-mobile','data':base64.b64encode(page.screenshot()).decode()}),flush=True)
                page.set_viewport_size({'width':1440,'height':1000})
            dialog.locator('#sls-labs-feature-agree').check()
            with page.expect_navigation(wait_until='load'):
                dialog.locator('#sls-labs-feature-save').click()
            page.wait_for_function('document.getElementById("sls-labs-activation").querySelector("span").textContent==="Active" && !document.getElementById("sls-labs-feature-manager").open')
            self.assertTrue(page.locator('[data-labs-tab-status]').evaluate_all('(rows)=>rows.every(row=>row.textContent==="Off")'))
            page.locator('#sls-labs-configure').click()
            page.wait_for_function('!document.getElementById("sls-labs-master").disabled')
            dialog=page.locator('#sls-labs-feature-manager[open]')
            self.assertFalse(dialog.locator('#sls-labs-feature-agree').is_checked())
            dialog.locator('[data-labs-feature="floorplans"]').check()
            for width in [320,1440]:
                page.set_viewport_size({'width':width,'height':1000})
                self.assertTrue(dialog.evaluate('(n)=>n.scrollWidth<=n.clientWidth+2'))
            if os.environ.get('SLS_REVIEW_SCREENSHOTS')=='1':print('SLS_UI_SCREENSHOT '+json.dumps({'name':'feature-manager','data':base64.b64encode(page.screenshot()).decode()}),flush=True)
            dialog.locator('#sls-labs-feature-agree').check()
            with page.expect_navigation(wait_until='load'):
                dialog.locator('#sls-labs-feature-save').click()
            page.wait_for_function('!document.getElementById("sls-labs-feature-manager").open && document.querySelector("[data-labs-tab=operations] [data-labs-tab-status]").textContent==="On"')
            self.assertEqual(page.locator('#sls-labs-activation .label').inner_text(),'Active')
            page.locator('#sls-labs-configure').click()
            page.wait_for_function('!document.getElementById("sls-labs-master").disabled')
            dialog=page.locator('#sls-labs-feature-manager[open]')
            dialog.locator('#sls-labs-master').uncheck()
            self.assertTrue(dialog.locator('[data-labs-feature]').evaluate_all('(rows)=>rows.every(row=>!row.checked && row.matches(":disabled"))'))
            dialog.locator('#sls-labs-feature-agree').check()
            with page.expect_navigation(wait_until='load'):
                dialog.locator('#sls-labs-feature-save').click()
            page.wait_for_function('!document.getElementById("sls-labs-feature-manager").open && document.getElementById("sls-labs-activation").querySelector("span").textContent==="Inactive"')
            self.assertEqual(page.locator('#sls-labs-activation .label').inner_text(),'Inactive')
            self.assertEqual(page.locator('.sls-save-state').inner_text(),'Saved')
        finally:
            page.close();path.write_bytes(before)

    def test_desktop_policy_in_settings_and_help(self):
        page = self.context.new_page()
        try:
            for saved, expected in [('inherited', '1.0.17-beta'), ('higher', '1.2.3')]:
                page.goto(self.browser_url + '/diagnostics.php?settings=1&minimum=' + saved + '#settings-desktops')
                field = page.get_by_label('Minimum desktop app version')
                self.assertEqual(field.get_attribute('placeholder'), '1.0.17-beta')
                self.assertEqual(field.input_value(), expected)
                page.goto(self.browser_url + '/diagnostics.php?minimum=' + saved)
                self.assertTrue(page.get_by_text('The minimum desktop app version for this PBX is ' + expected + '.', exact=False).is_visible())
        finally:
            page.close()

    def test_desktop_delete_confirmation_and_saved_phone_override(self):
        page = self.context.new_page()
        errors, prompts = [], []
        decisions = iter([False, True, True])
        page.on('pageerror', lambda error: errors.append(str(error)))
        def answer(dialog):
            prompts.append(dialog.message)
            if next(decisions, False):
                dialog.accept()
            else:
                dialog.dismiss()
        page.on('dialog', answer)
        try:
            page.goto(self.browser_url + '/diagnostics.php?settings=1&desktop_delete=1#settings-desktops')
            table = page.locator('#desktop-client-table tbody')
            button = table.get_by_role('button', name='Delete')
            badge = page.locator('#sls-general-settings')
            button.click()
            self.assertEqual(errors, [])
            self.assertEqual(len(prompts), 1)
            self.assertIn('office', prompts[0].lower())
            self.assertEqual(table.locator('tr').count(), 1)
            self.assertEqual(badge.get_attribute('data-save-state'), 'active')
            page.get_by_role('button', name='Add Desktop Client').click()
            table.locator('tr').last.locator('[name$="[name]"]').fill('Temporary workstation')
            table.locator('tr').last.get_by_role('button', name='Delete').click()
            self.assertIn('Temporary workstation', prompts[1])
            self.assertEqual(table.locator('tr').count(), 1)
            button.click()
            self.assertEqual(table.locator('tr').count(), 0)
            self.assertEqual(badge.get_attribute('data-save-state'), 'unsaved')
            page.get_by_role('button', name='Save General Settings').click()
            page.wait_for_load_state('domcontentloaded')
            self.assertEqual(badge.get_attribute('data-save-state', timeout=2000), 'pending', page.locator('body').inner_text()[:600])
            page.reload()
            self.assertEqual(table.locator('tr').count(), 0)
            self.assertEqual(badge.get_attribute('data-save-state'), 'pending')
            posted = json.loads((self.root / 'general-post.json').read_text())
            self.assertEqual(posted['slsmassnotifyserver_action'], 'save_other_settings')
            self.assertEqual(posted['slsmassnotifyserver_csrf'], 'fixture-csrf')
            self.assertEqual(json.loads(posted['desktop_clients_json']), [])
            self.assertEqual(json.loads(posted['desktop_clients_deleted']), ['desk_fixture'])
            self.assertEqual(errors, [])
        finally:
            page.close()

    def test_optional_shell_keeps_sign_in_and_uses_native_sign_out_for_sll_only(self):
        page=self.context.new_page()
        page.set_default_timeout(4000)
        errors=[]
        page.on('pageerror',lambda error:errors.append(str(error)))
        decisions=[]
        page.on('dialog',lambda dialog:dialog.accept() if decisions and decisions.pop(0) else dialog.dismiss())
        view=(ROOT/'tools/sll-admin.html').read_text()
        view=view.replace('@@NONCE@@','fixture').replace('@@LABEL@@','Locations and audiences')
        view=view.replace('@@SECTIONS@@','<a href="/sll-admin" aria-current="page">General settings</a>')
        def ui(route):
            route.fulfill(status=200,content_type='text/html',body=view.replace('@@URL@@','/admin/config.php?display='+display))
        def panel(route):
            route.fulfill(status=200,content_type='text/html',body=
                '<nav class="freepbx-navbar"><button id="user_logout" onclick="document.title=\'signed out\'">Logout</button></nav>'
                '<div id="fpbxsearch">Search</div><div id="footer">Footer</div>'+content)
        page.route(self.browser_url+'/sll-admin',ui)
        page.route(self.browser_url+'/admin/config.php?*',panel)
        try:
            for display,content,active in [
                ('slsmassnotifyserver_other','<form id="loginform"></form>',False),
                ('index','<div class="sls-hero"></div>',False),
                ('slsmassnotifyserver_operators','<main id="sls-operator-access"></main>',True),
                ('slsmassnotifyserver_enterprise','<main id="sls-enterprise"></main>',True),
                ('slsmassnotifyserver_enterprise','<main id="sls-enterprise-locked"></main>',True),
                ('slsmassnotifyserver_enterprise','<main id="sls-enterprise-lite"></main>',True),
                ('slsmassnotifyserver_other','<main class="sls-hero"></main>',True),
            ]:
                page.goto(self.browser_url+'/sll-admin')
                frame=page.frame_locator('#sll-admin-panel')
                self.assertEqual(frame.locator('.freepbx-navbar').is_hidden(),active)
                self.assertEqual(frame.locator('#fpbxsearch').is_hidden(),active)
                self.assertEqual(page.locator('#sll-sign-out').is_visible(),active)
                if not active:
                    continue
                for width in (1440,768,390,320):
                    page.set_viewport_size(dict(width=width,height=880))
                    self.assertTrue(page.evaluate('document.documentElement.scrollWidth<=innerWidth'),width)
                    self.assertTrue(page.locator('header').evaluate('n=>n.scrollWidth<=n.clientWidth'),width)
                    self.assertTrue(page.locator('.brand img').is_visible(),width)
                    self.assertEqual(page.locator('.brand img').get_attribute('src'),page.locator('link[rel=icon]').get_attribute('href'))
                sign_out=page.get_by_role('button',name='Sign out of FreePBX')
                decisions.extend([False,True])
                sign_out.click()
                self.assertNotEqual(page.frames[1].title(),'signed out')
                sign_out.click()
                self.assertEqual(page.frames[1].title(),'signed out',display)
                self.assertFalse(decisions)
            self.assertFalse(errors,errors)
        finally:
            page.close()

    def test_optional_announcements_restores_compose_once_after_freepbx_sign_in(self):
        page = self.context.new_page()
        page.set_default_timeout(5000)
        view = (ROOT/'tools/sll-admin.html').read_text()
        view = view.replace('@@NONCE@@','fixture').replace('@@LABEL@@','Announcements')
        view = view.replace('@@SECTIONS@@','<a href="/sll-admin" aria-current="page">Announcements</a>')
        log = '/admin/config.php?display=slsmassnotifyserver'
        composer = log+'&view=compose'
        requests = []
        def panel(route):
            requests.append(route.request.url.removeprefix(self.browser_url))
            if len(requests) == 1:
                body = f'<form id="loginform"><a href="{log}">Sign in</a></form>'
            elif requests[-1] == composer:
                body = '<main class="sls-hero">Compose</main>'
            else:
                body = '<main class="sls-hero">Notification Logs</main>'
            route.fulfill(status=200,content_type='text/html',body=body)
        page.route(self.browser_url+'/sll-admin', lambda route: route.fulfill(status=200,
            content_type='text/html',body=view.replace('@@URL@@',composer.replace('&','&amp;'))))
        page.route(self.browser_url+'/admin/config.php?*',panel)
        try:
            page.goto(self.browser_url+'/sll-admin')
            frame = page.frame_locator('#sll-admin-panel')
            frame.get_by_text('Sign in').click()
            frame.get_by_text('Compose', exact=True).wait_for()
            self.assertEqual(requests,[composer,log,composer])
            page.frames[1].goto(self.browser_url+log)
            self.assertEqual(frame.locator('main').inner_text(),'Notification Logs')
            self.assertEqual(requests,[composer,log,composer,log])
        finally:
            page.close()

    def test_help_wraps_the_full_signed_build_digest_on_phones(self):
        page=self.context.new_page()
        try:
            page.goto(self.browser_url+'/diagnostics.php')
            page.locator('.sls-help-page h2').first.evaluate(
                """node=>{const line=document.createElement('p');line.className='help-block';
                line.textContent='Signed build: 0.2.3-beta · '+'d'.repeat(64);node.after(line);}""")
            for width in (390,320):
                page.set_viewport_size(dict(width=width,height=900))
                self.assertTrue(page.locator('.sls-help-page h2 + p').first.evaluate('n=>n.scrollWidth<=n.clientWidth+1'),width)
        finally:
            page.close()

    def test_check_admin_page_verifies_current_https_site_and_pause_without_saving(self):
        page=self.context.new_page()
        page.set_default_timeout(4000)
        errors=[]
        page.on('pageerror',lambda error:errors.append(str(error)))
        calls=[]
        replies=[(200,'ready'),(200,''),(403,''),(403,'paused'),(200,'ready'),(502,'')]
        def probe(route):
            calls.append((route.request.method,route.request.url))
            status,marker=replies.pop(0)
            route.fulfill(status=status,headers={'X-SLL-Admin':marker},body='')
        page.route(self.browser_url+'/sll-admin',probe)
        try:
            for mode,expected in [
                ('both',['Page reachable','Could not verify','Could not verify']),
                ('paused',['Pause confirmed','Could not verify','Could not verify']),
                ('freepbx',[]),
            ]:
                page.goto(self.browser_url+'/diagnostics.php?settings=1&workspace='+mode+'#settings-administration')
                button=page.locator('#sls-admin-check')
                self.assertEqual(button.count(),int(bool(expected)))
                for text in expected:
                    with page.expect_response(self.browser_url+'/sll-admin'):
                        button.click()
                    page.wait_for_function("() => !document.getElementById('sls-admin-check').disabled")
                    status=page.locator('#sls-admin-check-result')
                    self.assertEqual(status.get_attribute('role'),'status')
                    self.assertIn(text,status.inner_text())
                    self.assertNotEqual(page.locator('#sls-general-settings').get_attribute('data-save-state'),'unsaved')
            self.assertEqual(calls,[('HEAD',self.browser_url+'/sll-admin')]*6)
            self.assertFalse(errors,errors)
        finally:
            page.close()

    def test_administration_modes_addresses_and_independent_save(self):
        page=self.context.new_page()
        errors=[]
        page.on('pageerror',lambda error:errors.append(str(error)))
        page.set_default_timeout(4000)
        url=self.browser_url+'/diagnostics.php?settings=1&workspace='
        try:
            page.goto(url+'both')
            self.assertEqual(page.locator('label[for="sls-advertised-host"]').inner_text().strip(),'Desktop app and API hostname')
            self.assertIn('SIP registration',page.locator('#sls-settings-phones').inner_text())
            self.assertEqual(page.locator('#sls-advertised-host').input_value(),'delivery.example.test')
            self.assertIn(self.browser_url,page.locator('#sls-settings-phones [data-admin-origin]').inner_text())
            page.locator('#sls-settings-phones a[href="#settings-administration"]').click()
            panel=page.locator('#sls-settings-administration')
            panel.wait_for(state='visible')
            self.assertEqual(page.locator('#sls-settings-tab-administration').get_attribute('aria-selected'),'true')
            self.assertTrue(page.locator('#sls-other-settings-form').is_hidden())
            self.assertIn('Both',panel.inner_text())
            self.assertNotIn('delivery.example.test',panel.inner_text())
            self.assertIn(self.browser_url+'/sll-admin',panel.inner_text())
            self.assertEqual(panel.locator('a[href="/sll-admin"]').get_attribute('target'),'_blank')
            panel.locator('details').evaluate('(node)=>{node.open=true}')
            for mode in ['both','dedicated','freepbx']:
                panel.locator('#sls-admin-install-mode').select_option(mode)
                self.assertIn('--upgrade --admin-ui '+mode,panel.locator('#sls-admin-command').inner_text())
            for width in [1280,768,390,320]:
                page.set_viewport_size(dict(width=width,height=900))
                self.assertTrue(panel.evaluate('(n)=>n.scrollWidth<=n.clientWidth+1'),width)
                self.assertTrue(page.locator('#sls-settings-navigation').evaluate('(n)=>n.scrollWidth<=n.clientWidth+1'),width)
                if os.environ.get('SLS_REVIEW_SCREENSHOTS')=='1':
                    print('SLS_UI_SCREENSHOT '+json.dumps({'name':'administration-'+str(width),'data':base64.b64encode(panel.screenshot()).decode()}),flush=True)
            page.locator('#sls-settings-tab-administration').press('ArrowRight')
            self.assertTrue(page.locator('#sls-settings-channels').is_visible())
            page.locator('#sls-settings-tab-channels').press('ArrowLeft')
            self.assertTrue(panel.is_visible())
            panel.locator('[name="workspace_start"]').select_option('logs')
            panel.locator('[name="workspace_access"]').select_option('paused')
            self.assertNotEqual(page.locator('#sls-general-settings').get_attribute('data-save-state'),'unsaved')
            with page.expect_navigation():
                panel.locator('button[type="submit"]').click()
            submitted=json.loads((self.root/'general-post.json').read_text())
            self.assertEqual(submitted,dict(slsmassnotifyserver_action='manage_admin_workspace',
                slsmassnotifyserver_csrf='fixture-csrf',workspace_access='paused',workspace_start='logs',workspace_revision='0'))
            for mode in ['freepbx','paused','readonly']:
                page.goto(url+mode+'#settings-administration')
                panel.wait_for(state='visible')
                self.assertEqual(panel.locator('a[href="/sll-admin"]').count(),int(mode=='readonly'))
                self.assertEqual(panel.locator('button[type="submit"]').count(),int(mode=='paused'))
                if mode=='paused':
                    self.assertIn('Paused',panel.inner_text())
                    self.assertTrue(panel.locator('#sls-admin-install-mode option[value="both"]').is_disabled())
                if mode=='freepbx':
                    self.assertIn('Not installed',panel.inner_text())
            self.assertFalse(errors,errors)
        finally:
            page.close()

    def test_health_and_update_controls(self):
        page=self.context.new_page();errors=[];page.on('pageerror',lambda error:errors.append(str(error)))
        prompts=[];dialog_decisions=[]
        def handle_prompt(dialog):
            prompts.append(dialog.message)
            if dialog_decisions and not dialog_decisions.pop(0):dialog.dismiss()
            else:dialog.accept()
        page.on('dialog',handle_prompt)
        try:
            page.goto(self.browser_url+'/diagnostics.php')
            self.assertEqual(page.locator('.sls-help-endpoint-table tbody tr').count(),1,page.content()[:2800]+(self.root/'server.log').read_text()[-1800:])
            self.assertEqual(page.locator('.sls-help-endpoint-table td:nth-child(3) .sls-phone-contact').all_text_contents(),['TLS1','UDP2','TCP3'])
            self.assertEqual(page.locator('.sls-help-endpoint-table td:nth-child(4) .sls-phone-contact').all_text_contents(),['Yealink T48G1','Grandstream GRP2','Polycom VVX3'])
            self.assertEqual(page.locator('.sls-help-checks th:nth-child(2)').evaluate('(n)=>getComputedStyle(n).whiteSpace'),'nowrap')
            desktops=page.locator('.panel').filter(has=page.locator('h4',has_text='Desktop Clients')).locator('.sls-help-scroll-table')
            self.assertTrue(desktops.evaluate('(n)=>n.scrollHeight>n.clientHeight && getComputedStyle(n).overflowY==="auto"'))
            if os.environ.get('SLS_REVIEW_SCREENSHOTS')=='1':print('SLS_UI_SCREENSHOT '+json.dumps({'name':'help-contacts','data':base64.b64encode(page.screenshot(full_page=True)).decode()}),flush=True)
            post_record=self.root/'general-post.json'
            for action,decisions in [('check_updates',[False]),('manual_update',[True,False])]:
                page.goto(self.browser_url+'/diagnostics.php?settings=1&fixture_action='+action+'#settings-maintenance')
                page.locator('[data-settings-section="maintenance"]').wait_for(state='visible')
                page.locator('[name="updates[channel]"]').select_option('stable')
                self.assertEqual(page.locator('#sls-general-settings').get_attribute('data-save-state'),'unsaved')
                post_record.unlink(missing_ok=True);dialog_decisions.extend(decisions)
                button=page.locator('[value="'+action+'"]')
                button.click();page.wait_for_timeout(150)
                self.assertEqual(dialog_decisions,[])
                self.assertFalse(post_record.exists(),'A cancelled update action reached the server fixture.')
                self.assertFalse(button.is_disabled(),'A cancelled update action left its control disabled.')
                self.assertEqual(page.locator('#sls-general-settings').get_attribute('data-save-state'),'unsaved')
            for action in ['check_updates','manual_update']:
                page.goto(self.browser_url+'/diagnostics.php?settings=1&fixture_action='+action+'#settings-maintenance')
                page.locator('[data-settings-section="maintenance"]').wait_for(state='visible')
                prompt_start=len(prompts)
                self.assertEqual(unnamed_editable_controls(page),[])
                self.assertEqual(page.locator('#sls-automatic-updates').input_value(),'0')
                page.locator('[name="updates[channel]"]').select_option('stable')
                if action=='check_updates' and os.environ.get('SLS_REVIEW_SCREENSHOTS')=='1':print('SLS_UI_SCREENSHOT '+json.dumps({'name':'updates','data':base64.b64encode(page.screenshot(full_page=True)).decode()}),flush=True)
                page.locator('[value="'+action+'"]').click()
                page.get_by_text('Inert UI fixture: request captured',exact=False).wait_for()
                posted=json.loads((self.root/'general-post.json').read_text())
                self.assertEqual(posted['slsmassnotifyserver_action'],action)
                self.assertEqual(posted['slsmassnotifyserver_csrf'],'fixture-csrf')
                current=prompts[prompt_start:]
                self.assertIn('Discard unsaved General Settings and continue?',current)
                if action=='manual_update':self.assertIn('Install the selected signed release now? FreePBX services and dialplan may reload during installation.',current)
                else:self.assertEqual(len(current),1)
            self.assertEqual(errors,[])
        finally:page.close()

    def test_models_and_independent_meeting_accounts(self):
        page=self.context.new_page();before=(self.root/'active.config').read_bytes()
        errors=[];page.on('pageerror',lambda error:errors.append(str(error)))
        try:
            page.goto(self.browser_url+'/config.php?display=slsmassnotifyserver_enterprise#labs-integrations')
            self.assertEqual(page.locator('[data-provider-section]:visible').count(), 2)
            page.locator('[data-provider-category="all"]').click()
            self.assertEqual(page.locator('[data-provider-section]:visible').count(), 10)
            self.assertEqual(page.locator('.sls-provider-editor[open]').count(),0,'Provider settings should start collapsed')
            self.assertEqual(page.locator('[data-provider-status]').all_text_contents(),['Off']*10)
            if os.environ.get('SLS_REVIEW_SCREENSHOTS')=='1':print('SLS_UI_SCREENSHOT '+json.dumps({'name':'devices-default','data':base64.b64encode(page.screenshot(full_page=True)).decode()}),flush=True)
            page.locator('[data-provider-kind="speakers"] > summary').click()
            page.locator('[data-add="speaker"]').click()
            speaker=page.locator('#sls-integration-speakers .sls-integration-row').last
            self.assertTrue(speaker.evaluate('(n)=>n.open'))
            page.locator('[data-provider-kind="meetings"] > summary').click()
            zoom=page.locator('.sls-meeting-account').filter(has=page.locator('[data-meeting-account-status="zoom"]'))
            zoom.locator(':scope > summary').click()
            zoom.locator('[data-oauth-action="refresh"]').click()
            page.locator('#sls-integration-status').get_by_text('Save integration settings before renewing or removing an account.',exact=True).wait_for()
            self.assertEqual(page.locator('#sls-integration-speakers .sls-integration-row').count(),1)
            zoom.locator(':scope > summary').click()
            speaker.get_by_label('Name',exact=True).fill('Fixture speaker')
            speaker.get_by_label('Brand',exact=True).select_option('axis')
            speaker=page.locator('#sls-integration-speakers .sls-integration-row').last
            self.assertTrue(speaker.evaluate('(n)=>n.open'),'Changing a brand collapsed the editor')
            model=speaker.get_by_role('combobox',name='Speaker model',exact=True)
            self.assertEqual(model.evaluate('(n)=>n.tagName'),'SELECT')
            self.assertIn('C1410 Mk II',model.locator('option').all_text_contents())
            tip = speaker.locator('.sls-field-help').first
            self.assertEqual(speaker.get_by_role('button', name='Help for Speaker model', exact=True).count(), 1)
            self.assertEqual(speaker.locator(':scope > summary button').count(), 0)
            tip.hover()
            self.assertEqual(page.locator('#sls-labs-field-tooltip').inner_text(), tip.get_attribute('data-help'))
            page.locator('[data-provider-kind="radios"] > summary').click()
            page.locator('[data-add="radio"]').click()
            radio=page.locator('#sls-integration-radios .sls-integration-row').last
            choices=radio.get_by_role('combobox',name='Gateway model / SIP profile',exact=True)
            self.assertEqual(choices.evaluate('(n)=>n.tagName'),'SELECT')
            self.assertIn('Omnitronics IPR110+',choices.locator('option').all_text_contents())
            radio.get_by_role('button',name='Remove New radio gateway',exact=True).click()
            page.locator('#sls-integration-speakers .sls-integration-row').last.get_by_role('button',name='Remove Fixture speaker',exact=True).click()
            for provider in ['zoom','google_meet','webex']:
                account=page.locator('.sls-meeting-account').filter(has=page.locator('[data-meeting-account-status="'+provider+'"]'))
                account.locator(':scope > summary').click()
                token='google_access_token' if provider=='google_meet' else provider+'_access_token'
                account.locator('[data-setting="meetings.'+token+'"]').fill('fixture-'+provider+'-token')
            page.locator('#sls-integration-form [type="submit"]').click()
            page.locator('#sls-integration-status').get_by_text('Integration settings saved',exact=False).wait_for()
            page.locator('#sls-provider-operations > summary').click()
            provider=page.locator('#sls-integration-meeting-provider')
            self.assertEqual(provider.locator('option').all_text_contents(),['Select a saved provider account','Zoom','Google Meet','Webex'])
            for item in ['zoom','google_meet','webex']:provider.select_option(item);self.assertEqual(provider.input_value(),item)
            self.assertTrue(page.locator('[data-setting="meetings.zoom_access_token"]').input_value()=='')
            self.assertEqual(errors,[])
            if os.environ.get('SLS_REVIEW_SCREENSHOTS')=='1':print('SLS_UI_SCREENSHOT '+json.dumps({'name':'devices-and-meetings','data':base64.b64encode(page.screenshot(full_page=True)).decode()}),flush=True)
            for width in [320,390,1440]:
                page.set_viewport_size({'width':width,'height':1000})
                self.assertLessEqual(page.evaluate('document.documentElement.scrollWidth'),width)
            page.locator('.sls-provider-editor[open] > summary').evaluate_all('(rows)=>rows.forEach(n=>n.click())')
            page.locator('#sls-provider-operations > summary').click()
            page.set_viewport_size({'width':320,'height':1000})
            if os.environ.get('SLS_REVIEW_SCREENSHOTS')=='1':print('SLS_UI_SCREENSHOT '+json.dumps({'name':'devices-mobile','data':base64.b64encode(page.screenshot(full_page=True)).decode()}),flush=True)
        finally:
            page.close();(self.root/'active.config').write_bytes(before)

    def test_operator_sso_administration_and_nag_copy(self):
        page=self.page
        operator_url=self.browser_url+'/config.php?display=slsmassnotifyserver_operators'
        page.goto(operator_url)
        self.assertEqual(page.locator('#sls-operator-access').count(),1,page.content()[:1000])
        self.assertIn('does not change FreePBX or UCP sign-in',page.locator('#enterprise-identity-labs').inner_text())
        page.locator('[data-save-config="identity"]').click()
        page.locator('[data-identity-status]').get_by_text('Enterprise identity saved.',exact=False).wait_for()
        self.assertEqual(page.locator('#sls-labs-danger[open]').count(),0)
        self.assertFalse(json.loads(page.locator('[data-config="identity"]').input_value())['enabled'])
        page.locator('[data-provider-vendor]').select_option('keycloak')
        page.locator('[data-add-provider]').click()
        section=page.locator('[data-identity-providers] .sls-identity-card').last
        for label,value in [('Display name','Fixture SSO'),('Exact issuer','https://identity.example.test/realm'),
                            ('Discovery URL','https://identity.example.test/realm/.well-known/openid-configuration'),
                            ('Client ID','fixture-client'),('Client secret','fixture-secret'),
                            ('Allowed endpoint hostnames (one per line)','identity.example.test')]:
            section.get_by_label(label,exact=True).fill(value)
        callback=section.get_by_label('Registered HTTPS callback',exact=True)
        self.assertFalse(callback.is_editable())
        self.assertEqual(callback.input_value(),'https://pbx.example.test/mass-notify/sso.php')
        page.locator('[data-save-config="identity"]').click()
        page.locator('[data-identity-status]').get_by_text('Enterprise identity saved.',exact=False).wait_for()
        page.reload()
        self.assertEqual(page.locator('[data-identity-providers] .sls-identity-card').count(),1)
        self.assertEqual(page.get_by_label('Client secret',exact=True).input_value(),'')
        saved=json.loads(page.locator('[data-config="identity"]').input_value())
        self.assertFalse(saved['enabled']);self.assertFalse(saved['providers'][0]['enabled'])
        for width in [MOBILE_WIDTH,1440]:
            page.set_viewport_size({'width':width,'height':1000})
            self.assertLessEqual(page.evaluate('document.documentElement.scrollWidth'),width)
        self.assertEqual(page.locator('#sls-labs-danger em').inner_text(),'Accepting this warning leaves your feature settings unchanged.')
        self.assertEqual(self.errors,[])
        print('Operator SSO: actual administrator page, revisioned save, disabled provider persistence, blank saved secret, warning copy and responsive layout passed.',flush=True)

    def test_operator_sso_warning_normal_flow(self):
        before=(self.root/'active.config').read_bytes()
        try:
            # A different test may have already accepted the Labs page notice,
            # which legitimately covers SSO. Reset only this private fixture's
            # acknowledgment so this case exercises a first-time SSO review.
            import subprocess
            script="require "+json.dumps(str(MODULE/'ConfigCrypto.php'))+"; $path="+json.dumps(str(self.root/'active.config'))+";"
            script+="$settings=\\FreePBX\\modules\\SlsConfigCrypto::readFile($path);unset($settings['labs_safety']['receipts']['enterprise_labs'],$settings['labs_safety']['receipts']['enterprise_identity']);file_put_contents($path,\\FreePBX\\modules\\SlsConfigCrypto::encode($settings));"
            subprocess.run(['php','-r',script],check=True,capture_output=True,timeout=5)
            page=self.page
            page.goto(self.browser_url+'/config.php?display=slsmassnotifyserver_operators')
            page.wait_for_function('Boolean(window.SlsLabsSafety)')
            page.evaluate('void window.SlsLabsSafety.acknowledge().then(result => { window.normalWarningResult=result; });')
            page.locator('#sls-labs-danger[open]').wait_for()
            self.assertTrue(page.locator('#sls-labs-danger-agree').is_disabled())
            self.assertEqual(page.locator('#sls-labs-danger em').inner_text(),'Accepting this warning leaves your feature settings unchanged.')
            page.wait_for_function('!document.getElementById("sls-labs-danger-agree").disabled')
            page.locator('#sls-labs-danger-agree').check()
            page.locator('#sls-labs-danger-accept').click()
            page.wait_for_function('window.normalWarningResult===true')
            self.assertEqual(page.locator('#sls-labs-danger[open]').count(),0)
            page.reload()
            page.wait_for_function('Boolean(window.SlsLabsSafety)')
            self.assertTrue(page.evaluate('window.SlsLabsSafety.acknowledge()'))
            self.assertEqual(page.locator('#sls-labs-danger[open]').count(),0)
            self.assertFalse(json.loads(page.locator('[data-config="identity"]').input_value())['enabled'])
            self.assertEqual(self.errors,[])
            print('Operator SSO warning: five-second review, explicit acceptance, persisted one-time receipt and disabled feature passed.',flush=True)
        finally:
            (self.root/'active.config').write_bytes(before)

    def test_structured_directory_review_and_browser_key_controls(self):
        page=self.page
        page.goto(self.browser_url+'/config.php?display=slsmassnotifyserver_enterprise')
        page.locator('[data-labs-tab="identity"]').click()
        directory=page.locator('details').filter(has=page.locator('[data-directory-sources]')).first
        directory.locator('summary').first.click()
        page.locator('[data-source-type]').select_option('csv')
        page.locator('[data-add-source]').click()
        source=page.locator('[data-directory-sources] .sls-identity-card').last
        source.get_by_label('Name',exact=True).fill('Browser CSV fixture')
        source.get_by_label('Enabled',exact=True).check()
        page.locator('[data-directory-sources]').get_by_label('Enable directory synchronization',exact=True).check()
        page.locator('[data-save-config="directory"]').click()
        page.locator('[data-identity-status]').get_by_text('Directory settings saved',exact=False).wait_for()
        config=json.loads(page.locator('[data-config="directory"]').input_value())
        page.locator('[data-preview-source]').select_option(config['sources'][-1]['id'])
        page.locator('[data-csv-file]').set_input_files({'name':'people.csv','mimeType':'text/csv','buffer':b'external_id,name\nfixture-person,Fixture Person\n'})
        page.locator('[data-preview-directory]').click()
        page.wait_for_function('!document.querySelector("[data-apply-directory]").disabled')
        with page.expect_navigation():page.locator('[data-apply-directory]').click()
        page.locator('[data-labs-tab="identity"]').click()
        directory=page.locator('details').filter(has=page.locator('[data-directory-sources]')).first
        directory.locator('summary').first.click()
        page.locator('[data-preview-source]').select_option(config['sources'][-1]['id'])
        page.locator('[data-preview-deprovision]').click()
        page.locator('[data-deactivation-warning]').wait_for(state='visible')
        self.assertTrue(page.locator('[data-apply-directory]').is_disabled())
        page.locator('[data-confirm-deactivation]').check()
        self.assertFalse(page.locator('[data-apply-directory]').is_disabled())
        subscriber=page.locator('details').filter(has=page.locator('[data-subscriber-settings]')).first
        subscriber.locator('summary').first.click()
        page.locator('[data-browser-key]').click()
        page.locator('[data-identity-status]').get_by_text('VAPID key generated',exact=False).wait_for()
        self.assertTrue(page.locator('[data-browser-key]').is_disabled())
        config=json.loads(page.locator('[data-config="subscriber"]').input_value())
        self.assertTrue(config['push']['private_key_configured'])
        self.assertFalse(config['push']['enabled'])
        self.assertNotIn('private_key_pem',config['push'])
        page.set_viewport_size({'width':MOBILE_WIDTH,'height':844})
        self.assertLessEqual(page.evaluate('document.documentElement.scrollWidth'),MOBILE_WIDTH)
        page.set_viewport_size({'width':1440,'height':1000})
        self.assertEqual(self.errors,[])
        print('Structured Labs Chromium: saved CSV source selection, real dry-run/apply, mandatory deactivation review and redacted disabled VAPID generation passed.',flush=True)

    def test_trigger_action_editors_and_one_time_enrollment(self):
        page=self.context.new_page()
        page.set_default_timeout(4500)
        errors=[]
        page.on('pageerror',lambda error:errors.append(str(error)))
        url=self.browser_url+'/config.php?display=slsmassnotifyserver_automations'
        pending=self.root/'pending-automations.json'
        pending.unlink(missing_ok=True)
        by_id=lambda name:page.locator('#sls-auto-'+name)
        field=lambda name:by_id('input-'+name)
        def add(key,kind,name):
            page.locator('[data-auto-add="'+key+'"]').click()
            field('name').fill(name)
            field('kind').select_option(kind)
            self.assertEqual(field('name').input_value(),name)
            self.assertFalse(field('enabled').is_checked())
        def save():
            with page.expect_response(lambda r:r.url==url and r.request.method=='POST') as response:
                by_id('editor').locator('[type=submit]').click()
            result=response.value.json()
            self.assertTrue(result.get('success'),result.get('message'))
            by_id('editor').wait_for(state='hidden')
            self.assertTrue(by_id('pending').is_visible())
            return result['id']
        try:
            page.goto(url)
            add('actions','brightsign_udp','Lobby display')
            field('host').fill('192.168.10.12')
            field('message').fill('site.notice')
            field('enabled').check()
            screen=save()
            add('actions','patlite_nhv','Tower')
            field('host').fill('10.24.12.4')
            field('led').fill('20100')
            field('enabled').check()
            save()
            add('actions','script','Audit script')
            self.assertEqual(field('execution_mode').input_value(),'restricted')
            field('path').fill('/opt/sll/site.sh')
            field('approve_script').check()
            save()
            for source,name in [('panic','East desk'),('sensor','Door input'),('cap','Public notices'),('emergency_call','Office phone')]:
                add('rules',source,name)
                field('location_id').select_option(label='North building')
                field('template_id').select_option(label='Building notice')
                field('binding_area').fill('@location')
                by_id('fields').get_by_label('Lobby display',exact=True).check()
                if source=='panic':
                    self.assertTrue(field('confirmation_prompt').evaluate('el=>el.tagName==="TEXTAREA" && el.rows>=3'))
                    field('binding_area').fill('@caller')
                    self.assertFalse(field('binding_area').evaluate('el=>el.checkValidity()'))
                    field('dial_extension').fill('8897')
                    self.assertTrue(field('binding_area').evaluate('el=>el.checkValidity()'))
                    field('binding_area').fill('@location')
                    field('callers_text').fill('1000')
                if source=='emergency_call':
                    field('callers_text').fill('1000')
                    field('numbers_text').fill('77777')
                if source in ('cap','sensor'):field('event').fill('Advisory')
                if source=='cap':
                    field('sender').fill('office@example.org')
                    field('feed_url').fill('https://alerts.example.org/feed')
                    self.assertEqual(field('max_age_seconds').get_attribute('min'),'300')
                field('enabled').check()
                trigger_id=save()
                if source in ('panic','sensor'):
                    by_id('enrollment').wait_for()
                    self.assertEqual(by_id('secret').get_attribute('type'),'password')
                    self.assertEqual(len(by_id('secret').input_value()),64)
                    self.assertEqual(by_id('endpoint').input_value(),'/api/sls-mass-notify/trigger.php?rule_id='+trigger_id)
                    by_id('reveal').click()
                    self.assertEqual(by_id('secret').get_attribute('type'),'text')
                    by_id('dismiss').click()
                    self.assertFalse(by_id('secret').input_value())
                else:self.assertTrue(by_id('enrollment').is_hidden())
            page.reload()
            self.assertNotIn('"secret"',by_id('data').text_content())
            cfg=json.loads(pending.read_text())['automations']
            self.assertEqual(len(cfg['rules']),4)
            self.assertEqual(len(cfg['actions']),3)
            for rule in cfg['rules']:
                self.assertTrue(rule['enabled'])
                self.assertEqual(rule['fields'],{'area':'@location'})
                self.assertEqual(rule['action_ids'],[screen])
            self.assertIn('8897',by_id('rules').inner_text())
            self.assertIn('Building notice',by_id('rules').inner_text())
            for width in [1440,MOBILE_WIDTH]:
                page.set_viewport_size({'width':width,'height':940})
                self.assertTrue(page.evaluate('document.documentElement.scrollWidth<=innerWidth+1'))
                if os.environ.get('SLS_REVIEW_SCREENSHOTS')=='1':
                    print('SLS_UI_SCREENSHOT '+json.dumps({'name':'triggers-'+str(width),'data':base64.b64encode(page.screenshot()).decode()}),flush=True)
            by_id('rules').locator('.sls-auto-item').first.get_by_role('button').first.click()
            self.assertEqual(field('binding_area').input_value(),'@location')
            self.assertEqual(field('callers_text').input_value(),'1000')
            self.assertTrue(page.evaluate('document.documentElement.scrollWidth<=innerWidth+1'))
            if os.environ.get('SLS_REVIEW_SCREENSHOTS')=='1':
                print('SLS_UI_SCREENSHOT '+json.dumps({'name':'trigger-editor','data':base64.b64encode(by_id('editor').screenshot()).decode()}),flush=True)
            before=pending.read_bytes()
            page.route(url,lambda r:r.fulfill(status=200,content_type='text/html',body='<title>Private login page</title>'))
            by_id('editor').locator('[type=submit]').click()
            by_id('status').wait_for()
            self.assertRegex(by_id('status').inner_text(),r'[Ss]ign in|[Rr]eload')
            self.assertNotIn('Private login',by_id('status').inner_text())
            self.assertTrue(by_id('editor').is_visible())
            self.assertEqual(pending.read_bytes(),before)
            self.assertEqual(errors,[])
        finally:
            page.close()
            pending.unlink(missing_ok=True)

    def test_drill_launch_preview_and_timezone(self):
        page=self.context.new_page()
        page.set_default_timeout(4500)
        errors=[]
        page.on('pageerror',lambda error:errors.append(str(error)))
        try:
            url=self.browser_url+'/config.php?display=slsmassnotifyserver_incidents'
            page.goto(url+'&templates=1&launch=1')
            page.locator('[data-start-template]').first.click()
            dialog=page.locator('#sls-inc-modal')
            preview=dialog.locator('.sls-inc-preview')
            submit=dialog.locator('#sls-inc-submit')
            self.assertEqual(submit.inner_text(),'Send drill now')
            area=dialog.get_by_label('Area',exact=True)
            area.fill('  $& <North>  ')
            self.assertEqual(preview.text_content(),'DRILL: Notice for $& <North>\n\nDRILL / TEST. Meet in $& <North>. Check $& <North>.')
            self.assertIn('2 desktops',dialog.inner_text())
            self.assertIn('Fixture_Tone',dialog.inner_text())
            area.fill('{{other}}')
            self.assertFalse(area.evaluate('el=>el.checkValidity()'))
            area.fill('A'*70)
            self.assertIn('80',dialog.locator('[data-launch-note]').inner_text())
            self.assertFalse(dialog.locator('form').evaluate('el=>el.checkValidity()'))
            area.fill('North')
            drill=dialog.get_by_label('Mark this incident',exact=False)
            schedule=dialog.get_by_label('Schedule this drill',exact=False)
            schedule.check()
            when=dialog.locator('input[type=datetime-local]')
            when.fill('2001-01-01T05:00')
            self.assertFalse(when.evaluate('el=>el.checkValidity()'))
            drill.uncheck()
            self.assertTrue(schedule.is_disabled() and not schedule.is_checked() and when.is_hidden())
            self.assertEqual(submit.inner_text(),'Send live alert')
            self.assertTrue(dialog.locator('form').evaluate('el=>el.checkValidity()'))
            self.assertNotIn('DRILL',preview.inner_text())
            drill.check()
            schedule.check()
            self.assertEqual(submit.inner_text(),'Schedule drill')
            instant=page.evaluate('''() => {
              const date=new Date(Date.now()+86400000);
              date.setSeconds(0,0);
              return [new Date(+date-date.getTimezoneOffset()*60000).toISOString().slice(0,16),date.toISOString().replace('.000Z','Z')];
            }''')
            when.fill(instant[0])
            self.assertIn(instant[1],dialog.inner_text())
            page.set_viewport_size({'width':MOBILE_WIDTH,'height':830})
            self.assertTrue(dialog.evaluate('el=>el.scrollWidth<=el.clientWidth+1 && el.getBoundingClientRect().right<=innerWidth+1'))
            if os.environ.get('SLS_REVIEW_SCREENSHOTS')=='1':
                print('SLS_UI_SCREENSHOT '+json.dumps({'name':'drill-preview','data':base64.b64encode(dialog.screenshot()).decode()}),flush=True)
            with page.expect_response(lambda r:r.url==url and r.request.method=='POST'):
                submit.click()
            result=json.loads((self.root/'browser-incident-action.json').read_text())
            self.assertEqual(result['action'],'start_incident')
            self.assertTrue(result['input']['is_test'])
            self.assertEqual(result['input']['planned_at'],instant[1])
            self.assertEqual(errors,[])
        finally:page.close()

    def test_incident_tone_selection_and_speech(self):
        page = self.context.new_page()
        try:
            page.goto(self.browser_url+'/config.php?display=slsmassnotifyserver_incidents&templates=1')
            page.locator('[data-edit-template]').first.click()
            dialog = page.locator('#sls-inc-modal')
            mode = dialog.get_by_label('Phone and desktop audio', exact=True).first
            opening = dialog.get_by_label('Opening tone', exact=True).first
            closing = dialog.get_by_label('Closing tone', exact=True).first
            self.assertEqual((mode.input_value(),opening.input_value(),closing.input_value()),
                             ('tones_tts','Fixture_Tone',''))
            mode.select_option('tts')
            opening.select_option('Fixture_Tone')
            self.assertEqual(mode.input_value(), 'tones_tts')
            closing.select_option('Fixture_Tone')
            mode.select_option('tts')
            self.assertEqual((opening.input_value(),closing.input_value()), ('',''))
            closing.select_option('Fixture_Tone')
            self.assertEqual(mode.input_value(), 'tones_tts')
            mode.select_option('none')
            self.assertEqual((opening.input_value(),closing.input_value()), ('',''))
            mode.select_option('tones')
            self.assertTrue(mode.evaluate('el => el.checkValidity()'), 'Desktop cue requires no PBX recording')
            phones = dialog.locator('select[aria-label="Phone extensions"]').first
            phones.select_option('1000')
            self.assertFalse(mode.evaluate('el => el.checkValidity()'))
            closing.select_option('Fixture_Tone')
            self.assertTrue(mode.evaluate('el => el.checkValidity()'))
            self.assertEqual(mode.input_value(), 'tones')
            phones.select_option([])
            mode.select_option('tts')
            self.assertTrue(mode.evaluate('el => el.checkValidity()'))
            opening.select_option('Fixture_Tone')
            with page.expect_navigation():
                dialog.get_by_role('button',name='Save template',exact=True).click()
            saved = json.loads((self.root/'browser-incident-action.json').read_text())
            self.assertEqual(saved['action'], 'save_template')
            delivery = saved['input']['delivery']
            self.assertEqual((delivery['audio_mode'],delivery['opening_tone'],delivery['closing_tone']),
                             ('tones_tts','Fixture_Tone',''))
        finally:
            page.close()

    def test_incident_distinguishes_busy_return_page_from_submission(self):
        page = self.page
        try:
            for width in (MOBILE_WIDTH, 1440):
                page.set_viewport_size({'width':width,'height':900})
                page.goto(self.browser_url+'/config.php?display=slsmassnotifyserver_incidents&busy_phone=1')
                busy = page.get_by_text('Busy · no answer', exact=True)
                self.assertEqual(busy.count(), 1)
                page.locator('details').filter(has=busy).locator('summary').first.click()
                expect(busy).to_be_visible()
                row = page.locator('tr').filter(has=busy).last
                expect(row).to_contain_text('1000')
                expect(row).to_contain_text('queued')
                row.get_by_text('Original receipt', exact=True).click()
                self.assertIn('Submitted to Asterisk', row.inner_text())
                self.assertTrue(page.evaluate('document.documentElement.scrollWidth <= window.innerWidth + 1'))
        finally:
            page.set_viewport_size({'width':1440,'height':1000})

    def test_recipient_language_preferences_review_and_receipt_ui(self):
        page=self.page;page.goto(self.browser_url+'/config.php?display=slsmassnotifyserver_incidents')
        self.assertEqual(page.get_by_text('Received by desktop app',exact=True).count(),2)
        page.get_by_role('button',name='Recipient languages',exact=True).click()
        dialog=page.locator('.sls-inc-dialog');self.assertEqual(dialog.locator('tbody tr').count(),40)
        dialog.get_by_role('button',name='Next',exact=True).click()
        self.assertEqual(dialog.locator('tbody tr').count(),40)
        dialog.get_by_label('Find saved preferences',exact=True).fill('Desktop 149')
        self.assertEqual(dialog.locator('tbody tr').count(),1)
        dialog.get_by_role('button',name='Edit',exact=True).click()
        dialog.get_by_label('Preferred reviewed language',exact=True).select_option('es')
        dialog.get_by_role('button',name='Add preference',exact=True).click()
        self.assertEqual(dialog.locator('tbody td').nth(1).inner_text(),'es')
        for channel,recipient,locale in (
                ('browser_recipient_ids','sub_'+'a'*24,'fr'),
                ('connector_ids','conn_'+'b'*24,'es')):
            dialog.get_by_label('Destination type',exact=True).select_option(channel)
            dialog.get_by_label('Destination',exact=True).select_option(recipient)
            dialog.get_by_label('Preferred reviewed language',exact=True).select_option(locale)
            dialog.get_by_role('button',name='Add preference',exact=True).click()
        page.set_viewport_size({'width':MOBILE_WIDTH,'height':844})
        self.assertLessEqual(dialog.bounding_box()['width'],MOBILE_WIDTH)
        with page.expect_navigation():dialog.get_by_role('button',name='Save preferences',exact=True).click()
        result=json.loads((self.root/'browser-incident-action.json').read_text())
        self.assertEqual(result['action'],'save_languages');self.assertEqual(len(result['input']['recipient_languages']),162)
        self.assertEqual(next(row for row in result['input']['recipient_languages'] if row['recipient_id']=='desktop149')['locale'],'es')
        self.assertEqual(next(row for row in result['input']['recipient_languages'] if row['channel']=='browser_recipient_ids')['locale'],'fr')
        self.assertEqual(next(row for row in result['input']['recipient_languages'] if row['channel']=='connector_ids')['locale'],'es')
        page.get_by_role('button',name='Send separate update',exact=True).click()
        dialog=page.locator('.sls-inc-dialog');dialog.get_by_label('New announcement text',exact=True).fill('Updated base wording')
        dialog.locator('details').filter(has=page.get_by_label('Reviewed es update',exact=True)).locator('summary').click()
        dialog.get_by_label('Reviewed es update',exact=True).fill('Nuevo mensaje revisado')
        dialog.get_by_label('Reviewer and revision',exact=True).first.fill('Fixture reviewer')
        dialog.get_by_label('A competent reviewer approved this update',exact=True).first.check()
        with page.expect_navigation():dialog.get_by_role('button',name='Send update',exact=True).click()
        result=json.loads((self.root/'browser-incident-action.json').read_text())
        self.assertEqual(result['action'],'send_update');self.assertEqual(result['input']['language_messages'],[{'locale':'es','message':'Nuevo mensaje revisado','review_note':'Fixture reviewer','reviewed':True}])
        self.assertEqual(result['input']['message'],'Updated base wording')
        self.assertEqual(self.errors,[]);page.set_viewport_size({'width':1440,'height':1000})
        print('Incident language Chromium: paginated preference edit/save, immutable cohort receipts, explicit reviewed update and mobile dialog width passed.',flush=True)

    def test_incident_editor_draft_requires_explicit_discard(self):
        page=self.context.new_page()
        try:
            page.goto(self.browser_url+'/config.php?display=slsmassnotifyserver_incidents')
            page.get_by_role('button',name='New template',exact=True).click()
            dialog=page.locator('#sls-inc-modal');name=dialog.get_by_label('Template name',exact=True);name.fill('Unsubmitted incident draft')
            prompts=[]
            page.once('dialog',lambda prompt:(prompts.append(prompt.message),prompt.dismiss()))
            dialog.locator('.sls-inc-cancel').click()
            self.assertEqual(prompts,['Discard the changes in this incident editor?'])
            self.assertFalse(dialog.is_hidden());self.assertEqual(name.input_value(),'Unsubmitted incident draft')
            page.once('dialog',lambda prompt:prompt.accept())
            dialog.press('Escape')
            self.assertTrue(dialog.is_hidden())
        finally:page.close()

    def test_portal_approval_drill_review_and_private_overlay(self):
        page=self.page;helper_instance=helper.PortalHttpTests()
        cookie=helper_instance.login();name,value=cookie.split('=',1)
        self.context.add_cookies([{'name':name,'value':value,'domain':'127.0.0.1','path':'/mass-notify/','secure':True,'httpOnly':True,'sameSite':'Strict'}])
        url=self.browser_url+'/mass-notify/'
        page.goto(url)
        self.assertEqual(page.locator('#sls-operations').count(),1,page.content()[:1500])
        page.locator('[data-template]').click()
        page.get_by_label('Room',exact=True).fill('  Lab $&  ')
        with self.subTest(flow='incident preview preserves literal field text'):
            self.assertEqual(page.locator('#ops-modal .ops-preview').inner_text(),'Notice · Lab $&\n\nCheck Lab $&')
        language=page.get_by_label('Reviewed language')
        with self.subTest(flow='saved language label is visible'):
            self.assertEqual(language.locator('option[value="es"]').inner_text(),'Español')
        language.select_option('es')
        with self.subTest(flow='translated incident preview'):
            self.assertEqual(page.locator('#ops-modal .ops-preview').inner_text(),'Aviso · Lab $&\n\nRevise Lab $&')
        page.locator('#ops-modal [data-close]').first.click()
        # Hold a legitimate preview while the operator edits the message.
        preview_requests=[]
        preview_url=url+'?view=operations'
        preview_receipt={'success':True,'preview':True,'delivery_started':False}
        approval_receipt={'success':True,'awaiting_approval':True,'delivery_started':False,
                          'state':'awaiting_approval','review_id':'review_'+'c'*32,
                          'expires_at':'2099-02-01T08:05:00Z',
                          'message':'Awaiting approval from two distinct authorized people. No delivery has started.'}
        page.route(preview_url,lambda route:preview_requests.append(route))
        # A disabled button can paint before Playwright delivers the network callback.
        def next_request():
            deadline=time.monotonic()+4
            while not preview_requests and time.monotonic()<deadline:
                page.wait_for_timeout(15)
            self.assertEqual(len(preview_requests),1)
            return preview_requests.pop()
        try:
            page.get_by_label('Title',exact=True).fill('Private fixture')
            message=page.locator('#ops-compose [name="message"]')
            message.fill('Original wording')
            page.locator('#ops-compose summary').filter(has_text='Phone extensions').click()
            page.locator('[data-channel="extensions"]').first.check()
            review_button=page.get_by_role('button',name='Review recipients')
            review_button.click()
            message.fill('Revised wording')
            next_request().fulfill(json=preview_receipt)
            expect(review_button).to_be_enabled()
            expect(message).to_be_focused()
            with self.subTest(flow='obsolete preview cannot enable submission'):
                self.assertTrue(page.locator('#ops-preview').is_hidden())
                self.assertTrue(page.locator('#ops-submit').is_disabled())
            review_button.focus()
            page.keyboard.press('Enter')
            expect(review_button).to_be_disabled()
            page.keyboard.press('Enter')
            next_request().fulfill(json=preview_receipt)
            page.locator('#ops-preview').filter(has_text='Revised wording').wait_for()
            with self.subTest(flow='keyboard focus stays on Review'):
                expect(review_button).to_be_focused(timeout=1000)
            with self.subTest(flow='polite status includes selected count'):
                status=page.locator('#ops-compose-status[role="status"][aria-live="polite"]')
                self.assertIn('1 destination selected',status.inner_text())
            self.assertTrue(page.locator('#ops-submit').is_enabled())
            review_button.click()
            expect(review_button).to_be_disabled()
            message.focus()
            next_request().fulfill(json=preview_receipt)
            expect(review_button).to_be_enabled()
            expect(message).to_be_focused()
            # The fixture intercepts every submit before it can reach PHP.
            from urllib.parse import parse_qs
            submit_button=page.locator('#ops-submit')
            for mode, action in [('send','send'),('schedule','save_schedule')]:
                with self.subTest(pending_submission=mode):
                    if mode=='schedule':
                        page.get_by_label('Delivery timing').select_option('schedule')
                        page.get_by_label('Schedule name').fill('Evening exercise')
                        page.locator('[name=run_at]').fill('2099-02-01T08:00')
                    original='Approved '+mode+' wording'
                    message.fill(original)
                    review_button.click()
                    expect(review_button).to_be_disabled()
                    next_request().fulfill(json=preview_receipt)
                    expect(submit_button).to_be_enabled()
                    submit_button.click()
                    expect(submit_button).to_be_disabled()
                    pending=next_request()
                    post=parse_qs(pending.request.post_data)
                    self.assertEqual(post['slsmassnotifyserver_action'],[action])
                    self.assertEqual(json.loads(post['payload'][0])['message'],original)
                    message.fill('Next '+mode+' draft')
                    expect(review_button).to_be_disabled()
                    expect(submit_button).to_be_disabled()
                    self.assertEqual(preview_requests,[])
                    confirmed=approval_receipt if mode=='send' else {'success':True,'message':'Schedule saved.'}
                    pending.fulfill(json=confirmed)
                    expect(status).to_contain_text(confirmed['message'])
                    expect(review_button).to_be_enabled(timeout=1000)
                    expect(submit_button).to_be_disabled()
                    expect(status).to_contain_text('Earlier')
                    expect(status).to_contain_text('edited draft')
                    review_button.click()
                    expect(review_button).to_be_disabled()
                    revised=next_request()
                    self.assertEqual(json.loads(parse_qs(revised.request.post_data)['payload'][0])['message'],'Next '+mode+' draft')
                    revised.fulfill(json=preview_receipt)
                    expect(submit_button).to_be_enabled()
            page.get_by_label('Delivery timing').select_option('send')
            message.fill('Verify this same synthetic draft')
            for kind in ['known rejection','missing confirmation']:
                with self.subTest(send_response=kind):
                    review_button.click()
                    expect(review_button).to_be_disabled()
                    pending=next_request()
                    self.assertEqual(parse_qs(pending.request.post_data)['slsmassnotifyserver_action'],['preview'])
                    pending.fulfill(json=preview_receipt)
                    expect(submit_button).to_be_enabled()
                    submit_button.click()
                    expect(submit_button).to_be_disabled()
                    pending=next_request()
                    self.assertEqual(parse_qs(pending.request.post_data)['slsmassnotifyserver_action'],['send'])
                    if kind=='known rejection':
                        pending.fulfill(status=422,json={'success':False,'delivery_started':False,
                                                        'message':'Fixture dispatcher rejected the recipients.'})
                        expect(status).to_contain_text('Fixture dispatcher rejected the recipients.')
                        expect(review_button).to_be_enabled()
                    else:
                        pending.fulfill(json={'success':True})
                        expect(status).to_contain_text(re.compile('history',re.I))
                        expect(review_button).to_be_disabled()
                        expect(submit_button).to_be_disabled()
                        review_button.evaluate('button => button.click()')
                        self.assertEqual(preview_requests,[])
                    expect(message).to_have_value('Verify this same synthetic draft')
        finally:
            page.unroute(preview_url)
        expired='review_'+'b'*32
        for action in ['approve','submit']:
            self.assertTrue(page.locator('[data-approval="'+expired+'"][data-approval-action="'+action+'"]').is_disabled())
        self.assertFalse(page.locator('[data-approval="'+expired+'"][data-approval-action="reject"]').is_disabled())
        page.get_by_text('Assigned approval',exact=False).first.click()
        page.locator('[data-approval="'+self.review_id+'"][data-approval-action="approve"]').click()
        self.assertIn('Frozen fixture wording',page.locator('#ops-modal-body').inner_text())
        try:
            with page.expect_navigation(timeout=5000):page.locator('#ops-modal-submit').click()
        except Exception as error:
            raise AssertionError('Portal approval UI failed: '+page.locator('#ops-modal-status').inner_text()+'; browser errors: '+json.dumps(self.errors)) from error
        self.assertEqual(json.loads((self.root/'browser-action.json').read_text()),['approval_approve',{'review_id':self.review_id}])
        page.get_by_text('Assigned exercise',exact=False).first.click()
        page.locator('[data-drill-review]').click()
        page.locator('#ops-modal input[type=checkbox]').check()
        page.locator('#ops-modal textarea').fill('Browser fixture observation')
        with page.expect_navigation():page.locator('#ops-modal-submit').click()
        action,input_=json.loads((self.root/'browser-action.json').read_text());self.assertEqual(action,'drill_review')
        self.assertEqual(input_,{'run_id':self.run_id,'completed':[True],'note':'Browser fixture observation'})
        page.get_by_text('Assigned exercise',exact=False).first.click()
        page.locator('[data-drill-start]').click()
        page.get_by_label('Room',exact=True).fill('  Lab $&  ')
        with self.subTest(flow='drill preview preserves literal field text'):
            self.assertEqual(page.locator('#ops-modal .ops-preview').inner_text(),'DRILL: Notice · Lab $&\n\nDRILL / TEST. Check Lab $&')
        with page.expect_navigation():page.locator('#ops-modal-submit').click()
        action,input_=json.loads((self.root/'browser-action.json').read_text());self.assertEqual(action,'drill_start')
        self.assertEqual(input_['assignment_id'],self.drill_id);self.assertRegex(input_['request_id'],r'^[a-f0-9]{32}$')
        page.locator('[data-floorplan]').click()
        page.locator('#ops-modal-submit').click()
        page.locator('.ops-floorplan img').wait_for()
        self.assertEqual(page.locator('.ops-floorplan-marker').get_attribute('data-status'),'unconfirmed')
        self.assertEqual(page.locator('.ops-floorplan-marker').evaluate('(n)=>n.style.left'),'50%')
        self.assertIn('no response: 1',page.locator('#ops-modal-body').inner_text())
        self.assertEqual(page.locator('.ops-floorplan img').evaluate('(n)=>n.naturalWidth'),2)
        self.assertEqual(self.errors,[])
        page.locator('#ops-modal [data-close]').first.click()
        page.set_viewport_size({'width':MOBILE_WIDTH,'height':844})
        self.assertLessEqual(page.evaluate('document.documentElement.scrollWidth'),MOBILE_WIDTH)
        print('Portal Chromium: actual local password/MFA session, expired approval controls, frozen review POST, drill launch/review POST, private response overlay and mobile width passed.',flush=True)

    def test_dashboard_review_and_rehearsal_preserve_serialized_recipients(self):
        if not self.dashboard_available:
            if os.environ.get('SLS_UI_REQUIRED')=='1':self.fail('Set SLS_UI_JQUERY to a preinstalled public jQuery asset for dashboard qualification.')
            self.skipTest('A preinstalled jQuery fixture was not supplied.')
        from email.parser import BytesParser
        page=self.context.new_page();page.set_default_timeout(5000);errors=[];requests=[]
        page.on('pageerror',lambda error:errors.append(str(error)))
        def response(route):
            request=route.request
            if request.method!='POST':route.continue_();return
            message=BytesParser().parsebytes(('Content-Type: '+request.headers['content-type']+'\r\n\r\n').encode()+request.post_data_buffer)
            fields={part.get_param('name',header='content-disposition'):part.get_payload(decode=True).decode() for part in message.get_payload()}
            requests.append(fields)
            if fields.get('announcement_rehearsal'):
                result={'success':True,'rehearsal':{'simulated':True,'delivery_started':False,'counts':{'audio':1},'simulated_receipts':[{'channel':'audio','target':'1000','outcome':fields['announcement_rehearsal'],'detail':'Synthetic fixture only.'}],'message':'Rehearsal only. No delivery job was created.'}}
            elif fields.get('announcement_preview')=='1':
                result={'success':True,'review':{'token':'private-review-token','expires_at':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime(time.time()+300)),
                    'counts':{'phones':1},'recipients':{'phones':['1000']},'unavailable_phones':[],
                    'speech':{'mode':'tts','maximum_seconds':30,'revision':'fixture','external_revision':'fixture'}}}
            else:result={'success':True,'message':'Inert send fixture.','receipts':[],'cooldown_remaining':0}
            route.fulfill(status=200,content_type='application/json',body=json.dumps(result))
        page.route('**/config.php?display=slsmassnotifyserver',response)
        try:
            page.goto(self.browser_url+'/widget.php')
            audio=page.locator('#dashboard_announcement_audio_mode')
            for mode,cue in [('none','silently'),('tones','without speech'),('tts','without a tone'),('tones_tts','then read')]:
                audio.select_option(mode)
                self.assertIn(cue,page.locator('#sls-desktop-sound').inner_text())
                help_text=page.locator('#sls-desktop-audio-help').inner_text()
                self.assertIn('1.0.17-beta',help_text)
                self.assertIn('Older apps may still read the message',help_text)
            page.locator('details.sls-destination-panel').first.locator('summary').click()
            phone=page.locator('input[name="announcement_extensions[]"]');phone.check()
            page.locator('#dashboard_announcement_body').fill('Private review <script>window.reviewInjected=true</script>')
            submit=page.locator('#dashboard-sls-mass-notify-announcement-submit')
            submit.click();page.locator('#sls-delivery-review').wait_for(state='visible')
            page.wait_for_function('!document.querySelector("input[name=\\"announcement_extensions[]\\"]").disabled')
            self.assertIn('Send Announcement',submit.inner_text())
            self.assertEqual(len(requests),1)
            self.assertEqual(requests[0]['sls_recipient_selection_complete'],'1')
            self.assertEqual(json.loads(requests[0]['sls_recipient_selection_json'])['announcement_extensions'],['1000'])
            self.assertNotIn('announcement_extensions[]',requests[0])
            submit.click();page.wait_for_function('!document.getElementById("dashboard-sls-mass-notify-announcement-submit").disabled')
            self.assertEqual(requests[-1]['announcement_review_token'],'private-review-token')
            self.assertNotIn('announcement_preview',requests[-1])
            page.locator('summary').filter(has_text='Delivery rehearsal').click()
            page.locator('#sls-rehearsal-outcome').select_option('uncertain')
            page.locator('#sls-rehearsal-run').click()
            page.wait_for_function('document.getElementById("sls-rehearsal-result").textContent.includes("uncertain")')
            self.assertEqual(requests[-1]['announcement_preview'],'1')
            self.assertEqual(json.loads(requests[-1]['sls_recipient_selection_json'])['announcement_extensions'],['1000'])
            self.assertEqual(sum('announcement_preview' not in row for row in requests),1)
            self.assertFalse(page.evaluate('!!window.reviewInjected'))
            for width,zoom in [(320,'1'),(640,'2'),(1280,'4')]:
                page.set_viewport_size({'width':width,'height':1000});page.evaluate('z=>document.documentElement.style.zoom=z',zoom)
                self.assertTrue(page.evaluate('document.documentElement.scrollWidth<=document.documentElement.clientWidth+2'),page.evaluate('({width:innerWidth,zoom:document.documentElement.style.zoom,scroll:document.documentElement.scrollWidth,client:document.documentElement.clientWidth,overflow:[...document.querySelectorAll("body *")].filter(e=>e.getBoundingClientRect().right>innerWidth+2).slice(0,6).map(e=>[e.tagName,e.id,e.className,e.getBoundingClientRect().right])})'))
            self.assertEqual(errors,[])
            if os.environ.get('SLS_UI_EXPORT_SCREENSHOTS')=='1':
                for width,name in [(1440,'dashboard-desktop.png'),(320,'dashboard-mobile.png')]:
                    page.evaluate('document.documentElement.style.zoom="1"');page.set_viewport_size({'width':width,'height':1000})
                    print('SLS_UI_SCREENSHOT '+json.dumps({'name':name,'data':base64.b64encode(page.screenshot(full_page=True)).decode()}),flush=True)
        finally:page.close()

    def test_export_reviewed_cap_and_invalidate_on_edit(self):
        from xml.etree import ElementTree
        page=self.context.new_page()
        page.set_default_timeout(5000)
        path=self.root/'active.config'
        before=path.read_bytes()
        url=self.browser_url+'/config.php?display=slsmassnotifyserver_enterprise'
        try:
            code='require '+json.dumps(str(MODULE/'ConfigCrypto.php'))+';$p=$argv[1];$s=\\FreePBX\\modules\\SlsConfigCrypto::readFile($p);$s["enterprise_labs"]=["enabled"=>true];$s["enterprise_integrations"]=["enabled"=>"1","public_warning"=>["enabled"=>"1","ipaws_enabled"=>"0"]];file_put_contents($p,\\FreePBX\\modules\\SlsConfigCrypto::encode($s));'
            subprocess.run(['php','-r',code,str(path)],check=True,capture_output=True)
            page.goto(url+'#labs-integrations')
            page.locator('[data-labs-tab="integrations"]').click()
            page.locator('#sls-provider-operations > summary').click()
            form=page.locator('#sls-integration-cap')
            preview=page.locator('#sls-integration-cap-preview')
            export=form.locator('button[type=submit]')
            headline=form.locator('[name=headline]')
            for key,value in {'identifier':'mock-123','sender':'fixture@example.org','event':'Exercise',
                    'headline':'Test <East>','description':'Practice only & fixture','area_description':'North office',
                    'polygon':'40,-90 41,-90 40,-89 40,-90'}.items():
                form.locator('[name='+key+']').fill(value)
            with page.expect_response(lambda r:r.url==url and r.request.method=='POST') as response:
                export.click()
            result=response.value.json()
            self.assertTrue(result.get('success'),result.get('message','Export returned no success flag'))
            preview.wait_for()
            download=page.get_by_role('link',name='Download reviewed CAP XML')
            with page.expect_download() as file:download.click()
            xml=file.value.path().read_bytes()
            self.assertEqual(xml.decode(),preview.text_content())
            document=ElementTree.fromstring(xml)
            self.assertEqual(document.findtext('{*}status'),'Test')
            self.assertEqual(document.findtext('{*}info/{*}headline'),'Test <East>')
            self.assertEqual(document.findtext('{*}info/{*}description'),'Practice only & fixture')
            file.value.delete()
            self.assertTrue(page.locator('#sls-integration-ipaws-send').is_disabled())
            envelope=page.locator('#sls-integration-ipaws-envelope')
            envelope.evaluate('(n)=>{n.value="old fixture";n.dispatchEvent(new Event("input",{bubbles:true}));}')
            headline.fill('Revised')
            self.assertTrue(preview.is_hidden() and download.count()==0)
            self.assertEqual(envelope.input_value(),'')
            pending=[]
            page.route(url,lambda route:pending.append(route))
            export.click()
            for _ in range(50):
                if pending:break
                page.wait_for_timeout(20)
            self.assertEqual(len(pending),1)
            headline.evaluate('(n)=>{n.value="Edited during request";n.dispatchEvent(new Event("input",{bubbles:true}));}')
            pending[0].fulfill(json=result)
            page.wait_for_function('!document.querySelector("#sls-integration-cap [type=submit]").disabled')
            self.assertTrue(preview.is_hidden() and download.count()==0,'A stale export became reviewable.')
            self.assertTrue(page.locator('#sls-integration-cap-validate').is_disabled())
        finally:
            page.close()
            path.write_bytes(before)

    def test_door_actuation_requires_contextual_confirmation(self):
        page=self.context.new_page();path=self.root/'active.config';before=path.read_bytes();actions=self.root/'central-actions.jsonl';action_before=actions.read_bytes() if actions.exists() else b''
        try:
            integration={'enabled':'1','access_control':{'enabled':'1','doors':[{'id':'door_'+'d'*24,'name':'South vestibule','token':'1','allow_read':True,'allow_lock':True,'allow_unlock':True,'allow_access':True,'maximum_access_seconds':12}]}}
            code='require '+json.dumps(str(MODULE/'ConfigCrypto.php'))+';$p=$argv[1];$s=\\FreePBX\\modules\\SlsConfigCrypto::readFile($p);$s["enterprise_labs"]=["enabled"=>true];$s["enterprise_integrations"]=json_decode($argv[2],true,32,JSON_THROW_ON_ERROR);file_put_contents($p,\\FreePBX\\modules\\SlsConfigCrypto::encode($s));'
            subprocess.run(['php','-r',code,str(path),json.dumps(integration)],check=True,capture_output=True)
            page.goto(self.browser_url+'/config.php?display=slsmassnotifyserver_enterprise#labs-integrations')
            page.locator('[data-labs-tab="integrations"]').click()
            page.locator('#sls-provider-operations > summary').click()
            access=page.locator('#sls-integration-door-actions').get_by_role('button',name='Access',exact=True)
            access.wait_for();self.assertTrue(access.is_enabled())
            prompts=[]
            page.once('dialog',lambda dialog:(prompts.append(dialog.message),dialog.dismiss()))
            access.click()
            self.assertEqual(len(prompts),1)
            self.assertIn('South vestibule',prompts[0]);self.assertIn('12 seconds',prompts[0]);self.assertIn('access',prompts[0])
            self.assertTrue(access.is_enabled(),'Cancelling door confirmation disabled the control')
            self.assertEqual(actions.read_bytes() if actions.exists() else b'',action_before,'Cancelled door action reached the server')
        finally:
            page.close();path.write_bytes(before)

    def test_browser_display_rotates_overflow_and_clears_on_disconnect(self):
        import datetime, email.utils
        page = self.context.new_page()
        original = (self.root/'settings.json').read_bytes()
        received = set()
        polls = 0
        def route(request):
            nonlocal polls
            if '/ack' in request.request.url:
                event_id = request.request.post_data_json['event_id']
                received.add(event_id)
                result = {'ok': True, 'event_id': event_id}
            else:
                polls += 1
                created = datetime.datetime.now(datetime.timezone.utc).isoformat()
                events = [dict(id=f'card-{i}', title=f'Card {i}', message='Synthetic', is_test=True,
                               created_at=created, display_timeout_seconds=90) for i in range(25)] if polls == 2 else []
                result = dict(ok=True, events=events, last_event_id='baseline' if polls == 1 else 'card-24',
                              has_more=False, cursor_gap=False)
            request.fulfill(status=200, content_type='application/json', headers={'Date':email.utils.formatdate(usegmt=True)}, body=json.dumps(result))
        try:
            self.fixture.write_settings({**self.fixture.original,'enterprise_labs':{'enabled':True},'enterprise_integrations':{'enabled':'1','browser_display':{'enabled':'1'}}})
            page.route('**/api/sipnotify/**',route)
            page.goto(self.browser_url+'/mass-notify/display.php')
            page.bring_to_front()
            page.locator('[name=username]').fill('fixture')
            page.locator('[name=password]').fill('fixture-password')
            page.get_by_role('button',name='Connect display',exact=True).click()
            page.get_by_role('button',name='Pause rotation').click(timeout=12000)
            seen = set()
            cards = page.locator('#display-alerts article h2')
            for size in (10,10,5):
                self.assertEqual(cards.count(), size)
                seen.update(cards.all_text_contents())
                page.get_by_role('button',name='Next group').click()
            self.assertEqual(seen, {f'TEST · Card {i}' for i in range(25)})
            page.get_by_role('button',name='Resume rotation').click()
            page.get_by_text('TEST · Card 14', exact=True).wait_for(state='visible', timeout=12000)
            self.assertEqual(len(received), 25)
            page.get_by_role('button',name='Disconnect',exact=True).click()
            self.assertEqual(cards.count(),0)
            self.assertEqual(page.get_by_role('button',name='Next group').count(),0)
        finally:
            (self.root/'settings.json').write_bytes(original)
            page.close()

    def test_browser_display_images_keep_credentials_on_exact_origin_and_route(self):
        page=self.context.new_page()
        calls=[];polls=0
        png=base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jGxkAAAAASUVORK5CYII=')
        def route(request):
            nonlocal polls
            path=request.request.url.split(self.browser_url,1)[-1]
            calls.append((path,request.request.headers.get('authorization')))
            if path.startswith('/api/sipnotify/desktop/media') or path.startswith('/sls_mass_notify/'):
                request.fulfill(status=200,content_type='image/png',body=png);return
            if path.startswith('/api/sipnotify/desktop/ack'):
                request.fulfill(status=200,content_type='application/json',body=json.dumps({'ok':True,'event_id':request.request.post_data_json['event_id']}),headers={'Date':__import__('email.utils',fromlist=['formatdate']).formatdate(usegmt=True)});return
            polls+=1;events=[]
            if polls==2:
                created=__import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat()
                for event_id,image,authentication in [('auth-image',self.browser_url+'/api/sipnotify/desktop/media?event_id=auth-image','desktop_basic'),('foreign-image','https://foreign.invalid/hidden.png','desktop_basic'),('legacy-image',self.browser_url+'/sls_mass_notify/fixture.png','')]:
                    events.append({'id':event_id,'title':'Browser fixture','message':'Useful plain text','is_test':True,'created_at':created,'display_timeout_seconds':60,'image_url':image,'image_authentication':authentication})
            request.fulfill(status=200,content_type='application/json',headers={'Date':__import__('email.utils',fromlist=['formatdate']).formatdate(usegmt=True)},body=json.dumps({'ok':True,'events':events,'last_event_id':'legacy-image' if polls>1 else 'baseline','has_more':False,'cursor_gap':False}))
        try:
            original_settings=(self.root/'settings.json').read_bytes()
            self.fixture.write_settings({**self.fixture.original,'enterprise_labs':{'enabled':True},'enterprise_integrations':{'enabled':'1','browser_display':{'enabled':'1'}}})
            page.route('**/api/sipnotify/**',route);page.route('**/sls_mass_notify/**',route)
            response=page.goto(self.browser_url+'/mass-notify/display.php')
            self.assertEqual(response.status,200,page.content()[:800])
            self.assertIn("img-src 'self' blob:",response.headers['content-security-policy'])
            page.bring_to_front()
            page.locator('[name=username]').fill('fixture');page.locator('[name=password]').fill('fixture-password');page.get_by_role('button',name='Connect display',exact=True).click()
            page.wait_for_function('()=>document.querySelectorAll("#display-alerts img").length===2',timeout=10000)
            self.assertEqual(page.locator('#display-alerts article').count(),3)
            self.assertTrue(all(value.startswith('blob:') for value in page.locator('#display-alerts img').evaluate_all('(images)=>images.map(n=>n.src)')))
            expected='Basic '+base64.b64encode(b'fixture:fixture-password').decode()
            self.assertIn(('/api/sipnotify/desktop/media?event_id=auth-image',expected),calls)
            self.assertIn(('/sls_mass_notify/fixture.png',None),calls)
            self.assertFalse(any('foreign.invalid' in path for path,_ in calls))
            page.get_by_role('button',name='Disconnect',exact=True).click()
            self.assertEqual(page.locator('#display-alerts article').count(),0)
            self.assertEqual(page.locator('[name=password]').input_value(),'')
        finally:
            if 'original_settings' in locals():(self.root/'settings.json').write_bytes(original_settings)
            page.close()

    def test_browser_display_reconnect_ignores_previous_credentials_inflight(self):
        original_settings=(self.root/'settings.json').read_bytes()
        self.fixture.write_settings({**self.fixture.original,'enterprise_labs':{'enabled':True},'enterprise_integrations':{'enabled':'1','browser_display':{'enabled':'1'}}})
        first='Basic '+base64.b64encode(b'first:fixture-password').decode()
        second='Basic '+base64.b64encode(b'second:fixture-password').decode()
        try:
            for old_status in (200,401):
                with self.subTest(old_status=old_status):
                    page=self.context.new_page();held=[];second_queries=[];page_errors=[]
                    page.on('pageerror',lambda error:page_errors.append(str(error)))
                    def payload(cursor):
                        return json.dumps({'ok':True,'events':[],'last_event_id':cursor,'has_more':False,'cursor_gap':False})
                    def route(request):
                        credential=request.request.headers.get('authorization')
                        if credential==first:held.append(request);return
                        self.assertEqual(credential,second)
                        second_queries.append(request.request.url)
                        request.fulfill(status=200,content_type='application/json',body=payload('second-baseline'),headers={'Date':__import__('email.utils',fromlist=['formatdate']).formatdate(usegmt=True)})
                    try:
                        page.route('**/api/sipnotify/**',route)
                        page.goto(self.browser_url+'/mass-notify/display.php');page.bring_to_front()
                        page.locator('[name=username]').fill('first');page.locator('[name=password]').fill('fixture-password')
                        page.get_by_role('button',name='Connect display',exact=True).click()
                        page.wait_for_function('()=>document.getElementById("display-status").textContent.includes("Connecting")')
                        deadline=time.monotonic()+3
                        while not held and time.monotonic()<deadline:page.wait_for_timeout(20)
                        self.assertEqual(len(held),1)
                        page.get_by_role('button',name='Disconnect',exact=True).click()
                        page.locator('[name=username]').fill('second');page.locator('[name=password]').fill('fixture-password')
                        page.get_by_role('button',name='Connect display',exact=True).click()
                        page.wait_for_function('()=>document.getElementById("display-status").textContent.startsWith("Connected")')
                        try:
                            held[0].fulfill(status=old_status,content_type='application/json',body=payload('first-baseline'),headers={'Date':__import__('email.utils',fromlist=['formatdate']).formatdate(usegmt=True)})
                        except Exception as error:
                            if not any(word in str(error).lower() for word in ('closed','cancel','invalid interception','already handled')):raise
                        page.wait_for_timeout(200)
                        self.assertTrue(page.locator('#display-login').evaluate('(node)=>node.hidden'),'A stale authentication response disconnected the new display login.')
                        deadline=time.monotonic()+7
                        while len(second_queries)<2 and time.monotonic()<deadline:page.wait_for_timeout(40)
                        self.assertGreaterEqual(len(second_queries),2)
                        self.assertIn('last_event_id=second-baseline',second_queries[1],'A previous credential response replaced the new cursor.')
                        self.assertEqual(page_errors,[])
                    finally:
                        for pending in held:
                            try:pending.abort()
                            except Exception:pass
                        page.close()
        finally:(self.root/'settings.json').write_bytes(original_settings)

    def test_populated_operator_security_activity_is_safe_and_bounded(self):
        page=self.page
        for width,height in [(MOBILE_WIDTH,844),(1440,1000)]:
            page.set_viewport_size({'width':width,'height':height})
            page.goto(self.browser_url+'/operator-config.php')
            table=page.locator('.ops-audit-scroll table')
            self.assertEqual(table.locator('tbody tr').count(),4,page.content()[:1500])
            self.assertEqual(table.locator('thead th').count(),7)
            self.assertLessEqual(page.evaluate('document.documentElement.scrollWidth'),width)
            self.assertLessEqual(page.locator('.ops-audit-scroll').evaluate('(n)=>n.getBoundingClientRect().right'),width)
            self.assertFalse(page.evaluate('window.auditInjected===true'))
            self.assertIn('<script>window.auditInjected=true</script>',table.inner_text())
            self.assertNotIn('security_activity',page.locator('#sls-operator-data').text_content())
            self.assertTrue(table.locator('th').evaluate_all('(ns)=>ns.every(n=>n.getBoundingClientRect().width>20)'))
            # Account editing still opens normally; activity remains a read view.
            page.locator('#ops-add').click()
            self.assertTrue(page.locator('#ops-modal').is_visible())
            page.locator('#ops-modal [data-close]').first.click()
        self.assertEqual(self.errors,[])
        print(f'Operator Access Chromium: four attributable security rows, long/escaped actors, seven readable headers, account editor, and exact {MOBILE_WIDTH}/1440 page bounds passed.',flush=True)


if __name__ == '__main__':
    selected=os.environ.get('SLS_ORDINARY_UI_ONLY')=='1'
    if selected:
        suite=unittest.TestSuite([EnterpriseBrowserTests(name) for name in ['test_operator_sso_administration_and_nag_copy','test_operator_sso_warning_normal_flow']])
        result=unittest.TextTestRunner(verbosity=2).run(suite)
        raise SystemExit(0 if result.wasSuccessful() else 1)
    unittest.main()
