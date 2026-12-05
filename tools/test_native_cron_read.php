<?php
declare(strict_types=1);
namespace FreePBX\modules {
    function proc_open($command,$descriptors,&$pipes,$cwd=null,$environment=null,$options=[]){
        if(!is_array($command)||!in_array('/usr/bin/crontab',$command,true)){
            throw new \RuntimeException('Only the fixed native cron reader is available to this fixture.');
        }
        $mode=end($command);
        if($mode==='-e'){
            if(($environment['VISUAL']??'')!=='/usr/bin/cat'||($environment['EDITOR']??'')!=='/usr/bin/cat'
                ||($environment['LC_ALL']??'')!=='C'||$descriptors[0]!==['file','/dev/null','r']){
                throw new \RuntimeException('Raw inspection did not use the fixed noninteractive reader.');
            }
            $read=!empty($GLOBALS['cron_fixture']['editors'])?array_shift($GLOBALS['cron_fixture']['editors']):($GLOBALS['cron_fixture']['editor']??null);
            if(!is_array($read)){throw new \RuntimeException('Unexpected raw cron inspection.');}
        }elseif($mode==='-l'){
            $read=!empty($GLOBALS['cron_fixture']['reads'])?array_shift($GLOBALS['cron_fixture']['reads']):$GLOBALS['cron_fixture'];
        }else{throw new \RuntimeException('Unexpected native cron mode.');}
        $status=(int)($read['code']??0);
        $raw=$read['stdout']??implode("\n",$read['lines']??[]).(!empty($read['lines'])?"\n":"");
        $diagnostic=$read['stderr']??'';
        if($status===1&&!array_key_exists('stdout',$read)){$diagnostic=$raw;$raw='';}
        $environment['SLS_CRON_READ_FILE']=$read['file']??'';
        $environment['SLS_CRON_READ_BYTES']=base64_encode($raw);
        $environment['SLS_CRON_READ_STATUS']=(string)$status;
        $environment['SLS_CRON_DIAGNOSTIC']=base64_encode($diagnostic);
        $command=array_merge(array_slice($command,0,array_search('/usr/bin/crontab',$command,true)),[PHP_BINARY,$GLOBALS['cron_program']]);
        return \proc_open($command,$descriptors,$pipes,$cwd,$environment,$options);
    }
    function posix_geteuid(): int {return \posix_geteuid();}
    function posix_getpwuid($uid): array {return ['name'=>'private-fixture'];}
}
namespace {
    if (!interface_exists('BMO')) {interface BMO {}}
    require dirname(__DIR__).'/slsmassnotifyserver/Slsmassnotifyserver.class.php';
    $reflection=new ReflectionClass(\FreePBX\modules\Slsmassnotifyserver::class);
    $sourcePath=$reflection->getFileName();
    if(!is_string($sourcePath)||$sourcePath===''){throw new \RuntimeException('Module source path is unavailable.');}
    $source=file($sourcePath);
    if(!is_array($source)){throw new \RuntimeException('Module source is unreadable.');}
    $GLOBALS['cron_program']=$fixtureProgram=tempnam(sys_get_temp_dir(),'sls-cron-read-');
    file_put_contents($fixtureProgram,'<?php $file=getenv("SLS_CRON_READ_FILE");fwrite(STDOUT,$file?file_get_contents($file):base64_decode(getenv("SLS_CRON_READ_BYTES")));fwrite(STDERR,base64_decode(getenv("SLS_CRON_DIAGNOSTIC")?:""));exit((int)getenv("SLS_CRON_READ_STATUS"));');
    register_shutdown_function(static function()use($fixtureProgram){unlink($fixtureProgram);});
    $body='';
    foreach(['unlinkNamedFileIfIdentity','slsCronLine','updateManagedUserCron','removeLegacyNwsCronJob','readNativeUserCrontab','captureNativeUserCrontab','collectBoundedProcessOutput','installNativeUserCrontab']as$name){
        $method=$reflection->getMethod($name);$methodLines=array_slice($source,$method->getStartLine()-1,$method->getEndLine()-$method->getStartLine()+1);
        if(!$methodLines){throw new \RuntimeException('Cron helper source is missing: '.$name);}
        $body.=implode('',$methodLines);
    }
    trait CronFixtureMethods {
        public $commands=[];
        public $saved='';
        private function withNativeCronLock($operation,$account='asterisk'){return $operation();}
        private function runCommand($command,$timeout=120){
            $this->commands[]=$command;
            $this->saved=file_get_contents(trim(substr($command,strlen('/usr/bin/crontab ')),"'"));
            $projection=strtr($this->saved,["\r"=>'\\r',"\x08"=>'\\b']);
            $GLOBALS['cron_fixture']['lines']=$projection===''?[]:explode("\n",substr($projection,0,-1));
            unset($GLOBALS['cron_fixture']['stdout']);
            if(isset($GLOBALS['cron_fixture']['editor'])){$GLOBALS['cron_fixture']['editor']['stdout']=$this->saved;}
            return true;
        }
        public function read(){return $this->readNativeUserCrontab();}
        public function clean(){return $this->removeLegacyNwsCronJob();}
    }
    eval('namespace FreePBX\\modules;class CronFixture {use \\CronFixtureMethods;'.$body.'}');
    foreach ([['code'=>2,'lines'=>['* * * * * /usr/local/bin/nws_weather_alert.sh']],
        ['code'=>124,'lines'=>[]],['code'=>1,'lines'=>['permission denied']],
        ['code'=>0,'stdout'=>"# valid\n",'stderr'=>"native warning\n"],
        ['code'=>1,'stdout'=>"no crontab for private-fixture\n",'stderr'=>''],
        ['code'=>1,'stdout'=>"# partial\n",'stderr'=>"no crontab for private-fixture\n"]] as $failed) {
        $GLOBALS['cron_fixture']=$failed;$fixture=new \FreePBX\modules\CronFixture;$rejected=false;
        try {$fixture->clean();}catch(\RuntimeException $error){$rejected=true;}
        if(!$rejected||$fixture->commands!==[]){throw new \RuntimeException('A failed crontab read reached replacement or was silently accepted.');}
    }
    $GLOBALS['cron_fixture']=['code'=>1,'lines'=>['no crontab for private-fixture']];
    $fixture=new \FreePBX\modules\CronFixture;$fixture->clean();
    if($fixture->commands!==[]){throw new \RuntimeException('A genuinely empty crontab was changed by legacy cleanup.');}
    $unrelated='7 * * * * /usr/local/bin/private-unrelated-job';
    $GLOBALS['cron_fixture']=['code'=>0,'lines'=>[$unrelated,'* * * * * /usr/local/bin/nws_weather_alert.sh']];
    $fixture=new \FreePBX\modules\CronFixture;$fixture->clean();
    if(count($fixture->commands)!==1||$fixture->saved!==$unrelated."\n"){throw new \RuntimeException('Verified legacy cleanup altered an unrelated cron entry.');}
    $operands=['# preserve /usr/local/bin/nws_weather_alert.sh notes',
        '0 3 * * * /usr/bin/sha256sum /usr/local/bin/sls_mass_notify/sls_mass_notify_update.sh'];
    $GLOBALS['cron_fixture']=['code'=>0,'lines'=>array_merge($operands,['* * * * * /usr/local/bin/nws_weather_alert.sh'])];
    $fixture=new \FreePBX\modules\CronFixture;$fixture->clean();
    if($fixture->saved!==implode("\n",$operands)."\n"){throw new \RuntimeException('Cron cleanup removed an unrelated comment or checksum operand.');}
    $GLOBALS['cron_fixture']=['code'=>0,'lines'=>['* * * * * /usr/local/bin/sls_mass_notify/unreviewed.php']];
    $fixture=new \FreePBX\modules\CronFixture;$rejected=false;
    try{$fixture->clean();}catch(\RuntimeException $error){$rejected=true;}
    if(!$rejected||$fixture->commands!==[]){throw new \RuntimeException('Unknown SLL execution reached a cron write.');}
    $initial=[$unrelated,'* * * * * /usr/local/bin/nws_weather_alert.sh'];
    $changed=array_merge($initial,['11 3 * * * /fixture/other-administrator']);
    $GLOBALS['cron_fixture']=['code'=>0,'lines'=>$changed,'reads'=>[['code'=>0,'lines'=>$initial],['code'=>0,'lines'=>$changed]]];
    $fixture=new \FreePBX\modules\CronFixture;$rejected=false;
    try{$fixture->clean();}catch(\RuntimeException $error){$rejected=true;}
    if(!$rejected||$fixture->commands!==[]){throw new \RuntimeException('Concurrent cron changes were overwritten.');}
    $GLOBALS['cron_fixture']=['code'=>0,'lines'=>$initial,'reads'=>[['code'=>0,'lines'=>$initial],['code'=>0,'lines'=>$initial],['code'=>2,'lines'=>[]]]];
    $fixture=new \FreePBX\modules\CronFixture;$rejected=false;
    try{$fixture->clean();}catch(\RuntimeException $error){$rejected=true;}
    if(!$rejected||count($fixture->commands)!==1){throw new \RuntimeException('A failed cron readback was accepted or triggered snapshot restoration.');}
    $bytes="# CRLF\r\n0 3 * * * /usr/bin/echo literal\\r and literal\\b\n";
    $listed=strtr($bytes,["\r"=>'\\r',"\x08"=>'\\b']);
    $GLOBALS['cron_fixture']=['code'=>0,'lines'=>explode("\n",substr($listed,0,-1)),
        'editor'=>['stdout'=>$bytes,'stderr'=>"No modification made\n"]];
    $fixture=new \FreePBX\modules\CronFixture;
    if(implode("\n",$fixture->read())."\n"!==$bytes){throw new \RuntimeException('Native inspection confused CRLF with the literal escape.');}
    $legacyLine='* * * * * /usr/local/bin/nws_weather_alert.sh';
    $GLOBALS['cron_fixture']['lines'][]=$legacyLine.'\\r';
    $GLOBALS['cron_fixture']['editor']['stdout'].=$legacyLine."\r\n";
    $fixture->clean();
    if($fixture->saved!==$bytes){throw new \RuntimeException('Native cleanup changed unrelated CRLF or literal backslash bytes.');}
    $fixture=new \FreePBX\modules\CronFixture;
    foreach ([['stdout'=>$bytes.'# changed'."\n",'stderr'=>"No modification made\n"],
        ['stdout'=>$bytes,'stderr'=>"warning\nNo modification made\n"],['stdout'=>$bytes,'code'=>1,'stderr'=>"No modification made\n"]] as $bad){
        $GLOBALS['cron_fixture']['editor']=$bad;$rejected=false;
        try{$fixture->clean();}catch(\RuntimeException $error){$rejected=true;}
        if(!$rejected||$fixture->commands){throw new \RuntimeException('Ambiguous raw editor output reached cron replacement.');}
    }
    $first=$bytes.$legacyLine."\n";
    $projection=strtr($first,["\r"=>'\\r',"\x08"=>'\\b']);
    $GLOBALS['cron_fixture']=['stdout'=>$projection,'editors'=>[
        ['stdout'=>$first,'stderr'=>"No modification made\n"],['stdout'=>$projection,'stderr'=>"No modification made\n"]]];
    $fixture=new \FreePBX\modules\CronFixture;$rejected=false;
    try{$fixture->clean();}catch(\RuntimeException $error){$rejected=true;}
    if(!$rejected||$fixture->commands){throw new \RuntimeException('Changed raw bytes with the same listing reached cron replacement.');}
    foreach(["# embed\rded\n","# back\x08space\n","# null\0byte\n"] as $unsafe){
        $GLOBALS['cron_fixture']=['code'=>0,'stdout'=>strtr($unsafe,["\r"=>'\\r',"\x08"=>'\\b']),
            'editor'=>['stdout'=>$unsafe,'stderr'=>"No modification made\n"]];
        $rejected=false;try{$fixture->read();}catch(\RuntimeException $error){$rejected=true;}
        if(!$rejected){throw new \RuntimeException('Native cron accepted unrepresentable control bytes.');}
    }
    $raw="# preserve trailing whitespace  \t\n\n0 2 * * * /usr/bin/echo literal\\ \n";
    $legacy="* * * * * /usr/local/bin/nws_weather_alert.sh\n";
    $GLOBALS['cron_fixture']=['stdout'=>$raw.$legacy];
    $fixture=new \FreePBX\modules\CronFixture;
    if(implode("\n",$fixture->read())."\n"!==$raw.$legacy){throw new \RuntimeException('The native cron reader trimmed original crontab whitespace or blank lines.');}
    $fixture->clean();
    if($fixture->saved!==$raw){throw new \RuntimeException('Native cron merge changed unrelated trailing whitespace or blank lines.');}
    $GLOBALS['cron_fixture']=['stdout'=>$legacy];$fixture=new \FreePBX\modules\CronFixture;$fixture->clean();
    if($fixture->saved!==''){throw new \RuntimeException('Empty managed crontab replacement was not exactly empty bytes.');}
    $largeInput=tempnam(sys_get_temp_dir(),'sls-cron-large-');
    register_shutdown_function(static function()use($largeInput){unlink($largeInput);});
    $GLOBALS['cron_fixture']=['file'=>$largeInput];
    foreach([str_repeat("* * * * * /fixture/unrelated-job\n",40000),"0 2 * * * /fixture/missing-final-newline"] as $unsafe){
        file_put_contents($largeInput,$unsafe);$fixture=new \FreePBX\modules\CronFixture;$rejected=false;
        try{$fixture->read();}catch(\RuntimeException $error){$rejected=true;}
        if(!$rejected||$fixture->commands!==[]){throw new \RuntimeException('Oversized or incomplete raw cron read was accepted.');}
    }
    echo "Native legacy cron cleanup rejects partial/error/timeout reads and preserves an absent user crontab; no cron command executed.\n";
}
