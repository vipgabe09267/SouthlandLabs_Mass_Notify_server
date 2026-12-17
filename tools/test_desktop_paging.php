<?php
declare(strict_types=1);

use SLS\MassNotify\DesktopPaging;

require_once dirname(__DIR__) . '/slsmassnotifyserver/bin/sls_mass_notify/sls_desktop_paging.php';

function expectPage($condition, string $message): void
{
    if (!$condition) { throw new RuntimeException($message); }
}
$root = sys_get_temp_dir() . '/sll-desktop-page-' . bin2hex(random_bytes(8));
mkdir($root,0700);
$storage = new DesktopPaging($root . '/buffers', $root . '/presence.json');
$group = ['group_id'=>'west','name'=>'West area','text_message'=>'Listen to the page.',
    'desktop_client_ids'=>['desk_a','desk_b'],'extensions'=>[]];
$one = ['username'=>'west','client_id'=>'desk_a','enabled'=>'1'];
$two = ['username'=>'annex','client_id'=>'desk_b','enabled'=>'1'];
$other = ['username'=>'unrelated','client_id'=>'desk_c','enabled'=>'1'];
$settings = ['live_paging'=>['enabled'=>'1','groups'=>[$group]],'desktop_clients'=>[$one,$two,$other]];
$now = time();
$deadline = $now+60;
$owner = bin2hex(random_bytes(16));
$id = DesktopPaging::pageId($owner);
$seen = ['west'=>['client_id'=>'desk_a','seen_at'=>gmdate('c',$now),
    'client_report'=>['live_paging'=>1,'reported_at'=>gmdate('c',$now)]]];
$writeSeen = static function (array $data) use ($root): void {
    file_put_contents($root . '/presence.json', json_encode($data, JSON_THROW_ON_ERROR));
};
try {
    expectPage($storage->discover($settings,$one,$now)===[], 'Unexpected initial page list.');
    expectPage(!$storage->listening($settings,'west',$now), 'Missing listener evidence accepted.');
    foreach (['stale','unreported','reassigned','future','protocol','disabled'] as $case) {
        $reports=$seen; $cfg=$settings;
        if ($case==='stale') { $reports['west']['client_report']['reported_at']=gmdate('c',$now-46); }
        if ($case==='unreported') { unset($reports['west']['client_report']); }
        if ($case==='reassigned') { $reports['west']['client_id']='desk_replacement'; }
        if ($case==='future') { $reports['west']['client_report']['reported_at']=gmdate('c',$now+60); }
        if ($case==='protocol') { $reports['west']['client_report']['live_paging']='yes'; }
        if ($case==='disabled') { $cfg['desktop_clients'][0]['enabled']='0'; }
        $writeSeen($reports);
        expectPage(!$storage->listening($cfg,'west',$now),'Wrong listener evidence accepted for '.$case);
    }
    $writeSeen($seen);
    expectPage($storage->listening($settings,'west',$now), 'An opted-in recent listener was not recognized.');
    expectPage($storage->reserve($settings,'west',$owner,$deadline,$now), 'Desktop page was not reserved.');
    $observer = new DesktopPaging($root.'/buffers', $root.'/presence.json');
    expectPage(!$observer->reserve($settings,'west',bin2hex(random_bytes(16)),$deadline,$now), 'Overlapping audio took over a live listener.');
    expectPage(!$observer->discover($settings,$one,$now), 'Caller setup leaked before microphone release.');
    expectPage($observer->capturePath($settings,'west',bin2hex(random_bytes(16)),$now)===null, 'Other caller attached to an active capture.');
    $path=$observer->capturePath($settings,'west',$owner,$now);
    expectPage($path===$root.'/buffers/'.$id.'.sln16', 'Unexpected capture format or file.');
    $pcm=str_repeat(pack('v*',1234,64000),8000);
    file_put_contents($path,$pcm);
    $pages=$observer->discover($settings,$one,$now);
    expectPage(count($pages)===1 && $pages[0]['page_id']===$id && $pages[0]['title']==='West area'
        && $pages[0]['message']==='Listen to the page.' && $pages[0]['ended']===false, 'Missing live page metadata.');
    expectPage(strpos(json_encode($pages),'desk_a')===false && strpos(json_encode($pages),$owner)===false,'Page exposed a private identity.');
    $batch=$observer->read($settings,$two,$id,0,$now);
    expectPage($batch['offset']===0 && $batch['next_offset']===32000 && !$batch['ended']
        && !$batch['discontinuity'] && base64_decode($batch['pcm_base64'],true)===$pcm, 'Listener received different samples.');
    expectPage($observer->read($settings,$one,$id,32000,$now)['pcm_base64']==='', 'A waiting reader replayed the buffer.');
    foreach ([-1,1,32002] as $bad) {
        expectPage($observer->read($settings,$one,$id,$bad,$now)===null,'Invalid PCM position accepted.');
    }
    foreach ([$other,array_replace($one,['client_id'=>'desk_c']),array_replace($one,['username'=>'alias'])] as $wrong) {
        expectPage(!$observer->discover($settings,$wrong,$now) && $observer->read($settings,$wrong,$id,0,$now)===null,'Unselected enrollment received live audio.');
    }
    foreach (['group','account','runtime','paging'] as $key) {
        $cfg=$settings;
        if ($key==='group') { $cfg['live_paging']['groups'][0]['desktop_client_ids'][]='desk_c'; }
        if ($key==='account') { $cfg['desktop_clients'][0]['enabled']='0'; }
        if ($key==='runtime') { $cfg['runtime_enabled']=false; }
        if ($key==='paging') { $cfg['live_paging']['enabled']='0'; }
        expectPage(!$observer->discover($cfg,$one,$now) && $observer->read($cfg,$one,$id,0,$now)===null,'Changed configuration retained live access for '.$key);
    }
    file_put_contents($path,str_repeat($pcm,10),FILE_APPEND);
    $batch=$observer->read($settings,$one,$id,0,$now+11);
    expectPage($batch['discontinuity'] && $batch['offset']===96000 && $batch['next_offset']===352000
        && base64_decode($batch['pcm_base64'],true)===str_repeat($pcm,8), 'Slow reader exceeded the rolling window or lost sample alignment.');
    $observer->sweep($now+11);
    expectPage(is_file($path), 'Maintenance removed live audio.');
    $storage->finish($now+12);
    $storage->finish($now+12);
    $last=$observer->read($settings,$one,$id,320000,$now+14);
    expectPage($last['ended'] && base64_decode($last['pcm_base64'],true)===$pcm, 'Tail speech disappeared at hangup.');
    expectPage($observer->discover($settings,$one,$now+14)[0]['ended'], 'Lost short-page discovery during polling.');
    expectPage(!$observer->discover($settings,$one,$now+25) && $observer->read($settings,$one,$id,0,$now+25)===null, 'Historic page was replayable.');
    $observer->sweep($now+25);
    expectPage(!is_file($path) && !glob($root.'/buffers/*'), 'Expired audio was retained.');
    expectPage($storage->reserve($settings,'west',$owner,$deadline,$now+26), 'Following page blocked by an expired reservation.');
    file_put_contents($path,$pcm);
    unset($storage);
    expectPage(!$observer->discover($settings,$one,$now+27), 'Crashed owner left a live microphone.');
    $observer->sweep($now+27);
    expectPage(!glob($root.'/buffers/*'), 'Orphaned capture files survived maintenance.');
    expectPage($observer->reserve($settings,'west',$owner,$deadline,$now+28), 'Timed page refused.');
    file_put_contents($path,$pcm);
    $janitor=new DesktopPaging($root.'/buffers', $root.'/presence.json');
    $janitor->sweep($deadline);
    expectPage(!$janitor->discover($settings,$one,$deadline), 'Audio still active after the deadline.');
    $observer->finish($deadline);
    $tail=$janitor->read($settings,$one,$id,0,$deadline+2);
    expectPage(!empty($tail['ended']) && base64_decode($tail['pcm_base64'],true)===$pcm,
        'Simultaneous cleanup and timeout lost the final speech.');
    $janitor->sweep($deadline+12);
    expectPage(!glob($root.'/buffers/*'), 'Shutdown after deadline left stale files.');
    file_put_contents($path,$pcm);
    file_put_contents($root.'/buffers/'.$id.'.done','{}');
    $janitor->sweep($deadline+20);
    expectPage(!glob($root.'/buffers/*'), 'Orphaned audio and hangup markers accumulated.');
    echo "Desktop paging listener opt-in, audience, ownership, PCM cursor, hangup, short tail, expiry and cleanup passed.\n";
} finally {
    foreach (glob($root.'/buffers/*') as $file) { unlink($file); }
    if (is_dir($root.'/buffers')) { rmdir($root.'/buffers'); }
    if (is_file($root.'/presence.json')) { unlink($root.'/presence.json'); }
    rmdir($root);
}
