#!/usr/bin/php
<?php
declare(strict_types=1);

// Copied into the private Asterisk's AGI directory by test_live_paging_asterisk.py.
require_once __DIR__.'/module/AutomationPhone.php';
require_once __DIR__.'/module/Automations.php';
require_once __DIR__.'/module/Paging.php';
use SLS\MassNotify\{AutomationConfig, AutomationPhone, AutomationStore, IncidentConfig, LivePagingAgi, LivePagingConfig, LivePagingState};

$rule = AutomationConfig::rule([
    'id'=>'trg_'.str_repeat('a',24), 'name'=>'Fixture shortcut', 'kind'=>'panic', 'enabled'=>true,
    'dial_extension'=>'8998', 'callers'=>['1000'], 'secret'=>str_repeat('b',64),
    'location_id'=>'loc_'.str_repeat('c',24), 'template_id'=>'tpl_'.str_repeat('d',24),
]);
$template = IncidentConfig::template([
    'id'=>$rule['template_id'], 'name'=>'Fixture only', 'title'=>'Office', 'message'=>'Private test',
    'delivery'=>['extensions'=>['1000'], 'audio_mode'=>'tts'],
]);
$settings = [
    'runtime_enabled'=>true, 'automations'=>['rules'=>[$rule]],
    'incident_workflows'=>['templates'=>[$template]],
    'location_directory'=>['nodes'=>[['id'=>$rule['location_id'], 'type'=>'site', 'name'=>'Fixture']]],
];

if (($argv[1] ?? '') === '--dialplan') {
    // Stand in for FreePBX's extension writer, retaining the real module's
    // applications, labels and includes as seen by an internal PJSIP caller.
    class extension {
        public function __construct(public string $app) {}
    }
    class ext_setvar extends extension {
        public function __construct($name,$value) { parent::__construct("Set($name=$value)"); }
    }
    class ext_goto extends extension {
        public function __construct($priority,$number,$context) { parent::__construct("Goto($context,$number,$priority)"); }
    }
    class ext_hangup extends extension {
        public function __construct() { parent::__construct('Hangup()'); }
    }
    class FixtureDialplan {
        use \FreePBX\modules\SlsAutomations, \FreePBX\modules\SlsLivePaging;
        const RUNTIME_DIR = __DIR__;
        public $FreePBX;
        public array $lines = ['from-internal'=>['include => from-internal-additional']];
        private array $next = [];
        public function checkUsage() { return []; }
        public function getConfiguredPjsipExtensionNumbers() { return ['1000']; }
        protected function queryLivePagingDialplan($number) { return ''; }
        private function ensureLivePagingPrompts($settings) {}
        public function add($context,$number,$label,$application) {
            $priority = $this->next[$context][$number] ?? '1';
            $this->next[$context][$number] = 'n';
            if ($label !== '') { $priority .= "($label)"; }
            $this->lines[$context][] = "exten => $number,$priority,$application->app";
        }
        public function addInclude($context,$include) { $this->lines[$context][] = "include => $include"; }
        public function generate($settings) {
            $this->FreePBX = (object)['Extensions'=>$this];
            $this->addPanicDialplan($this,$settings,false);
            $text = '';
            foreach ($this->lines as $context=>$entries) { $text .= "[$context]\n".implode("\n",$entries)."\n"; }
            return $text;
        }
    }
    echo json_encode(['plan'=>(new FixtureDialplan())->generate($settings),
        'prompts'=>LivePagingConfig::promptFiles($settings)],JSON_THROW_ON_ERROR);
    exit;
}

$root = dirname(__DIR__);
if (($argv[1] ?? '') === '--private-worker') {
    // Exercise the real claim/revalidation path. Only the isolated Python
    // fixture can originate a call, via its own private Asterisk spool.
    $service = new \SLS\MassNotify\AutomationService(new AutomationStore($root.'/state/events'),
        static fn()=>$settings, static function($resolved,$event) use($root) {
            if ($resolved['template']['delivery']['extensions'] !== [$event['caller']]) {
                throw new RuntimeException('The return page did not select the caller.');
            }
            file_put_contents($root.'/return-ready', microtime(true)."\n", FILE_APPEND|LOCK_EX);
            return ['success'=>true];
        }, static function() { throw new RuntimeException('Unexpected device action.'); });
    $service->process($argv[2]);
    $service->process($argv[2]);
    exit;
}
$agi = new LivePagingAgi(STDIN,STDOUT);
$env = $agi->environment();
$queued = [];
$phone = new AutomationPhone($agi,new LivePagingState($root.'/state'),static fn()=>$settings,
    static fn()=>new AutomationStore($root.'/state/events'),
    static function(string $id) use (&$queued,$root) {
        $queued[]=$id;
        exec('/usr/bin/php '.escapeshellarg(__FILE__).' --private-worker '.escapeshellarg($id)
            .' </dev/null >'.escapeshellarg($root.'/private-worker.log').' 2>&1 &');
    },
    static fn($sound)=>is_file($root.'/data/sounds/'.$sound.'.wav'));
$result = $phone->run($env);
if ($result['state'] !== 'queued') { $agi->finishPanicCall(); }
$events = (new AutomationStore($root.'/state/events'))->read()['events'];
if (array_keys($events) !== $queued) { throw new RuntimeException('Queued IDs differ from the private journal.'); }
file_put_contents($root.'/panic.tmp',json_encode([
    'context'=>$env['agi_context'], 'state'=>$result['state'], 'events'=>count($events),
],JSON_THROW_ON_ERROR));
rename($root.'/panic.tmp',$root.'/panic.json');
