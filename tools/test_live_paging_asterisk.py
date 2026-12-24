#!/usr/bin/python3
"""Real AGI menu/PIN, AMI admission and Page dispatch in a disposable Asterisk.

Uses only private Asterisk AMI and loopback test endpoints; never contacts the production PBX. Run with the repository
isolation wrapper so the process has private network, state and control sockets.
"""
import configparser
from functools import partial
from http.client import HTTPConnection
from http.server import HTTPServer, SimpleHTTPRequestHandler
import importlib.util
import json
import math
import os
import pwd
import re
from pathlib import Path
import shlex
import shutil
import socket
import threading
import subprocess
import struct
import tempfile
import time
import wave
from urllib.parse import urlsplit
from unittest import mock
from xml.etree import ElementTree

from fixtures.paging_caller_audio import FRAME_BYTES, classify, receive_cue

repo = Path(__file__).resolve().parents[1]
isolated = all(os.environ.get('SLS_TEST_NAMESPACE') == 'entered' and
               os.environ.get('SLS_TEST_PARENT_' + label + '_NS') not in
               (None, '', os.readlink('/proc/self/ns/' + kind))
               for label, kind in [('MOUNT', 'mnt'), ('NET', 'net'), ('PID', 'pid')])
asterisk = shutil.which('asterisk')
if not isolated or not asterisk:
    raise SystemExit('This fixture requires Asterisk and tools/run_isolated_tests.sh; no PBX was started.')

def caller_tone_runs(audio):
    """Locate the 880 Hz ready cue in the caller's actual receive recording."""
    runs = []
    for offset in range(0, len(audio)-FRAME_BYTES+1, FRAME_BYTES):
        if classify(audio[offset:offset+FRAME_BYTES]) != 'cue':
            continue
        start = offset // 16  # PCM bytes to milliseconds
        if runs and runs[-1][1] == start:
            runs[-1][1] = start + 20
        else:
            runs.append([start, start + 20])
    return runs

def recorded_cue_covers(runs, expected_ms):
    """Match the commanded interval, allowing for partial frames at its edges."""
    last_end = None
    heard_ms = 0
    for start, end in runs:
        if last_end is None or start-last_end > 20:
            heard_ms = 0
        heard_ms += end-start
        if heard_ms >= expected_ms-60:
            return True
        last_end = end
    return False

def assert_desktop_pcm(root,old_audio,evidence):
    # The first 150 ms are 3 kHz. Measure the received
    # caller signal, independently of the phone RTP probe.
    files=list(set((root/'desktop-pages').glob('*.sln16'))-old_audio)
    assert len(files)==1 and evidence['result'].get('desktop_page')=='captured', (files,evidence)
    pcm=files[0].read_bytes()
    samples=[v[0] for v in struct.iter_unpack('<h',pcm)]
    def tone_blocks(hz):
        blocks=0
        for pos in range(0,len(samples)-319,320):
            block=samples[pos:pos+320]
            a=sum(v*math.sin(2*math.pi*hz*n/16000) for n,v in enumerate(block))
            b=sum(v*math.cos(2*math.pi*hz*n/16000) for n,v in enumerate(block))
            blocks+=math.hypot(a,b)/160>2500
        return blocks
    signal={hz:tone_blocks(hz) for hz in (880,1000,3000)}
    print('Desktop live page, 20 ms PCM blocks by frequency:',signal,flush=True)
    assert signal[3000]>=5 and signal[1000]>50 and signal[880]==0, signal


def check_listener_frame_gap():
    """A delay without samples cannot prove the caller heard the ready cue end."""
    frame = struct.pack('<160h', *(round(10000*math.sin(2*math.pi*880*i/8000)) for i in range(160)))
    read_fd, write_fd = os.pipe()
    result = []
    receiver = threading.Thread(target=lambda: result.append(receive_cue(read_fd, 2)))
    try:
        receiver.start()
        os.write(write_fd, frame*5)
        receiver.join(.1)
        assert receiver.is_alive(), 'No PCM arrived during this gap'
        os.write(write_fd, frame*3 + bytes(2*FRAME_BYTES))
        receiver.join(2)
        assert result == [{'outcome':'cue_then_quiet','cue_frames':8,'quiet_frames':2}], result
    finally:
        os.close(write_fd)
        receiver.join(2)
        os.close(read_fd)
    assert recorded_cue_covers([[0,700],[720,1440]],1440)
    assert not recorded_cue_covers([[0,420]],1440)
    assert not recorded_cue_covers([[0,700],[820,1540]],1440)

check_listener_frame_gap()

with tempfile.TemporaryDirectory(prefix='sls-paging-agi-') as folder:
    root = Path(folder)
    for name in ['etc','run','log','spool/outgoing','data/documentation','agi','cache','state']:
        (root/name).mkdir(parents=True, exist_ok=True)
    shutil.copyfile('/tmp/sls-asterisk-vendor-docs/core-en_US.xml', root/'data/documentation/core-en_US.xml')
    modules = next(Path(p) for p in ['/usr/lib/asterisk/modules','/usr/lib64/asterisk/modules','/usr/lib/x86_64-linux-gnu/asterisk/modules']
                   if (Path(p)/'app_read.so').is_file())
    config = root/'etc/asterisk.conf'
    paths = {'astetcdir':root/'etc','astmoddir':modules,'astvarlibdir':root/'data','astdbdir':root/'data',
             'astdatadir':root/'data','astagidir':root/'agi','astspooldir':root/'spool',
             'astrundir':root/'run','astlogdir':root/'log','astcachedir':root/'cache'}
    config.write_text('[directories]\n'+''.join(k+' = '+str(v)+'\n' for k,v in paths.items())+'[options]\nverbose = 3\n')
    (root/'etc/modules.conf').write_text('[modules]\nautoload=no\n'+''.join('load='+name+'.so\n' for name in [
        'app_playtones','app_waitforsilence','res_timing_timerfd','res_speech','res_agi','res_mutestream','app_playback','app_mixmonitor','app_read','app_senddtmf','app_verbose',
        'res_pjproject','res_sorcery_config','res_sorcery_memory','res_sorcery_astdb',
        'res_rtp_asterisk','res_pjsip','res_pjsip_logger','res_pjsip_session','res_pjsip_rfc3326','res_pjsip_sdp_rtp','res_pjsip_pubsub','res_pjsip_registrar',
        'res_pjsip_authenticator_digest','res_pjsip_endpoint_identifier_user','res_pjsip_endpoint_identifier_ip','res_pjsip_notify','chan_pjsip',
        'app_page','app_confbridge','app_stack','app_exec','bridge_softmix','bridge_simple',
        'bridge_builtin_features','func_pjsip_aor','func_pjsip_contact','func_db',
        'pbx_config','pbx_spool','func_channel','func_callerid','func_dialplan','func_timeout','func_module','format_wav','format_sln','codec_resample','codec_ulaw','codec_alaw']))
    (root/'etc/logger.conf').write_text('[general]\ndateformat=%s.%3q\n[logfiles]\nevidence => notice,warning,error,verbose\n')
    (root/'etc/confbridge.conf').write_text('[general]\n[default_bridge]\ntype=bridge\ninternal_sample_rate=8000\n[default_user]\ntype=user\nquiet=yes\n')
    (root/'etc/pjsip_notify.conf').write_text('[fixture-unused]\nEvent=sls-private-fixture\n')
    library = repo/'slsmassnotifyserver/bin/sls_mass_notify/sls_live_paging.php'
    bootstrap = root/'agi/configure.php'
    bootstrap.write_text('''<?php
require $argv[1];
$settings=['announcement_groups'=>[], 'live_paging'=>[
    'enabled'=>'1','voicemail_enabled'=>'0','extension'=>'799','external_access'=>'1','external_ivr_ids'=>['1'],'groups'=>[
    ['group_id'=>'paging_fixture','name'=>'Fixture staff','menu_number'=>1,'extensions'=>['1001'],
     'allowed_callers'=>['1000'],'allow_external'=>'1','external_callers'=>['+15125550123'],
     'require_pin'=>'0','notify_extensions'=>['1001'],'text_message'=>'Live paging in progress.','pin_hash'=>password_hash('0123',PASSWORD_DEFAULT)]]]];
$settings['live_paging']=\\SLS\\MassNotify\\LivePagingConfig::normalize($settings['live_paging']);
$settings['live_paging']['groups'][]=array_replace($settings['live_paging']['groups'][0],[
    'group_id'=>'paging_ten','name'=>'Fixture group ten','menu_number'=>10]);
file_put_contents($argv[2],json_encode($settings));
$settings['live_paging']['groups'][0]['desktop_client_ids']=['desk_fixture'];
echo json_encode(\\SLS\\MassNotify\\LivePagingConfig::promptFiles($settings));
''')
    prompts = json.loads(subprocess.check_output(['php',str(bootstrap),str(library),str(root/'settings.json')]))
    panic_script = root/'agi/sls_mass_notify_panic.php'
    shutil.copyfile(repo/'tools/fixtures/panic_shortcut.php', panic_script)
    panic_script.chmod(0o755)
    (root/'agi/module').symlink_to(repo/'slsmassnotifyserver', target_is_directory=True)
    panic = json.loads(subprocess.check_output(['php', str(panic_script), '--dialplan']))
    for sound in set(prompts.values()) | set(panic['prompts'].values()):
        path = root/'data/sounds'/(sound+'.wav'); path.parent.mkdir(parents=True,exist_ok=True)
        with wave.open(str(path),'wb') as handle:
            # The first key must work while the purpose prompt is still playing.
            frames = 24000 if sound == panic['prompts']['panic_trg_' + 'a'*24] else 800
            handle.setnchannels(1); handle.setsampwidth(2); handle.setframerate(8000); handle.writeframes(b'\0\0'*frames)
    for name, frequency, seconds in [('beep',880,.3),('fixture-speech',1000,5)]:
        with wave.open(str(root/'data/sounds'/(name+'.wav')),'wb') as handle:
            handle.setnchannels(1);handle.setsampwidth(2);handle.setframerate(8000)
            handle.writeframes(b''.join(struct.pack('<h',round(12000*math.sin(2*math.pi*(3000 if name=='fixture-speech' and n<1200 else frequency)*n/8000))) for n in range(round(seconds*8000))))
    # Real AGI, DTMF, authenticated AMI admission and origin binding. The
    # recipient is a private loopback endpoint with no physical handset.
    script = '''#!/usr/bin/php
<?php
require LIBRARY;
$dispatcher=file_get_contents(DISPATCHER);
$dispatcher=str_replace("['file', '/dev/null', 'w']", "['file', ".var_export(ROOT.'/visual-debug.log',true).", 'a']",$dispatcher);
$start=strpos($dispatcher,'class SlsLivePagingNotifyAgi ');$end=strpos($dispatcher,'$agi = new SlsLivePagingNotifyAgi',$start);
eval(substr($dispatcher,$start,$end-$start));
class FixturePagingAgi extends SlsLivePagingNotifyAgi {
    public array $evidence=[];
    public array $savedTimers=[];
    public ?float $pageReturnedAt=null;
    private int $cueProofCalls=0;
    protected function desktopPagingStorage(): \\SLS\\MassNotify\\DesktopPaging {
        require_once '/usr/local/bin/sls_mass_notify/sls_desktop_paging.php';
        return new \\SLS\\MassNotify\\DesktopPaging(ROOT.'/desktop-pages',ROOT.'/desktop-presence.json');
    }
    protected function checkCallerCue(string $request,string $mode='--cue-stdin'): array {
        $this->cueProofCalls++;
        if ($this->cueProofCalls===2 && $this->variable('${SLS_FIXTURE_CASE}')==='immediate_speech') usleep(1000000);
        return parent::checkCallerCue($request,$mode);
    }
    protected function rejectAdmission($result): array {
        file_put_contents(ROOT.'/admission-rejection.json',json_encode($result));
        return parent::rejectAdmission($result);
    }
    protected function command(string $command,int $timeout=5): string {
        $result=parent::command($command,$timeout);
        if ($command==='EXEC PlayTones "880"' || $command==='SET VARIABLE MUTEAUDIO(in) "off"') {
            file_put_contents(ROOT.'/cue-events.jsonl',json_encode(['command'=>$command,'at'=>microtime(true)])."\\n",FILE_APPEND);
        }
        return $result;
    }
    public function variable(string $expression): string {
        return parent::variable($expression);
    }
    public function menu(array $files): string { $this->evidence[]='menu'; return parent::menu($files); }
    public function digits(string $file,int $max): string { $this->evidence[]='pin_prompt'; return parent::digits($file,$max); }
    public function play(string $file): void {
        $prompts=json_decode(file_get_contents(ROOT.'/prompts.json'),true);
        if ($file===$prompts['denied']) $this->evidence[]='denied';
        if ($file===$prompts['no_receivers']) $this->evidence[]='no_receivers';
        parent::play($file);
    }
    public function admitPhones(array $recipients,string $caller,string $groupId=''): array {
        $this->evidence[]='admission'; return parent::admitPhones($recipients,$caller,$groupId);
    }
    public function notifyGroup(array $group,string $caller,array $settings): array { return parent::notifyGroup($group,$caller,$settings); }
    public function page(string $dial,int $timeout,int $duration): void {
        $this->evidence[]='page';
        $this->command('SET VARIABLE CONFBRIDGE(menu,D) "leave_conference"');
        $this->savedTimers=['digit'=>$this->variable('${TIMEOUT(digit)}'),'response'=>$this->variable('${TIMEOUT(response)}')];
        parent::page($dial,$timeout,$duration);
        $this->pageReturnedAt=microtime(true);
    }
}
$agi=new FixturePagingAgi(STDIN,STDOUT); $env=$agi->environment();
$case=$agi->variable('${SLS_FIXTURE_CASE}');
if (!preg_match('/^[a-z_]+$/D',$case)) exit(64);
if (($argv[1]??'')==='--ready') {
    $cue=$agi->callerReadyCue($env);
    file_put_contents(ROOT.'/cue-results.jsonl',json_encode(['result'=>$cue,'at'=>microtime(true)])."\\n",FILE_APPEND);
    if ($cue!=='ignored') file_put_contents(ROOT.'/cue-result.json',json_encode(['result'=>$cue,'at'=>microtime(true)]));
    exit(0);
}
try {
    $settings=json_decode(file_get_contents(ROOT.'/settings.json'),true);
    $state=ROOT.'/state/'.$case; mkdir($state,0700);
    if ($case==='legacy_empty') {
        foreach (['live-paging-auth.json','live-paging-auth.json.lock'] as $name) {
            file_put_contents($state.'/'.$name,''); chmod($state.'/'.$name,0640);
        }
    }
    $session=new \\SLS\\MassNotify\\LivePagingSession($agi,new \\SLS\\MassNotify\\LivePagingState($state),static fn()=>$settings,
        static fn($file)=>is_file(ROOT.'/data/sounds/'.$file.'.wav'),$env);
    $result=$session->run();
} catch (Throwable $error) { $result=['status'=>'fixture_exception','message'=>$error->getMessage()]; }
file_put_contents(ROOT.'/result-'.$case.'.json',json_encode(['result'=>$result,'evidence'=>$agi->evidence,
    'source_uniqueid'=>$env['agi_uniqueid']??'',
    'page_returned_at'=>$agi->pageReturnedAt,
    'digit_timeout'=>$agi->savedTimers['digit']??$agi->variable('${TIMEOUT(digit)}'),
    'response_timeout'=>$agi->savedTimers['response']??$agi->variable('${TIMEOUT(response)}')]));
if (!$agi->hasReturnedToIvr() && !in_array($case,['visual_connected','no_text_connected','immediate_speech'],true)) { try { $agi->hangup(); } catch(Throwable $ignored) {} }
'''
    script = script.replace('require LIBRARY;', 'require '+json.dumps(str(library))+';').replace('DISPATCHER', json.dumps(str(repo/'slsmassnotifyserver/bin/sls_mass_notify_live_paging.php'))).replace('ROOT', json.dumps(str(root)))
    agi = root/'agi/paging.php'; agi.write_text(script); agi.chmod(0o755)
    speech_marker=root/'agi/speech-start.php'
    speech_marker.write_text('''#!/usr/bin/php
<?php
while (($line=fgets(STDIN))!==false && trim($line)!=='') {}
file_put_contents('''+json.dumps(str(root/'speech-start.json'))+''',json_encode(['at'=>microtime(true)]));
''')
    speech_marker.chmod(0o755)
    cue_listener = root/'agi/listen-ready.py'
    shutil.copyfile(repo/'tools/fixtures/paging_caller_audio.py', cue_listener)
    cue_listener.chmod(0o755)
    (root/'prompts.json').write_text(json.dumps(prompts))
    settings = json.loads((root/'settings.json').read_text())
    settings.update(phone_device_limit=25, sipnotify={'format_overrides':{'1001':'yealink'}}, ami={'host':'127.0.0.1','port':5038,'username':'fixture','password':'fixture-isolated-only'})
    data = Path('/var/lib/asterisk/SLS_Mass_Notifications_Plugin'); data.mkdir(parents=True,exist_ok=True)
    account = pwd.getpwnam('asterisk')
    def write_runtime_settings(value):
        """Publish fixture settings with the same atomic/private contract as production."""
        payload=json.dumps(value,separators=(',',':')).encode()
        temporary=data/('.mass-notifications.config.fixture-'+str(os.getpid()))
        temporary.unlink(missing_ok=True)
        descriptor=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o640)
        try:
            os.fchmod(descriptor,0o640);os.fchown(descriptor,account.pw_uid,account.pw_gid)
            view=memoryview(payload)
            while view:
                written=os.write(descriptor,view)
                if written<=0:raise OSError('short fixture configuration write')
                view=view[written:]
            os.fsync(descriptor)
        finally:os.close(descriptor)
        os.replace(temporary,data/'mass-notifications.config')
        directory=os.open(data,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(directory)
        finally:os.close(directory)
    preserved = {}
    for name in ('mass-notifications.config','phone-admission.json','phone-events.lock'):
        path = data/name
        preserved[name] = (path.read_bytes(),path.stat()) if path.exists() else None
    write_runtime_settings(settings)
    worker_lock=data/'enterprise-worker.lock';worker_lock.touch(mode=0o640);worker_lock.chmod(0o640)
    os.chown(worker_lock,account.pw_uid,account.pw_gid)
    (root/'etc/manager.conf').write_text('[general]\nenabled=yes\nport=5038\nbindaddr=127.0.0.1\n[fixture]\nsecret=fixture-isolated-only\nread=all\nwrite=all\n')
    pjsip_base = '[global]\ntype=global\ndefault_outbound_endpoint=1001\n[transport]\ntype=transport\nprotocol=udp\nbind=127.0.0.1:5068\n[1001]\ntype=endpoint\ncontext=fixture-receiver\ndisallow=all\nallow=ulaw\naors=1001\nidentify_by=username\n[1001]\ntype=aor\nmax_contacts=1\nremove_existing=yes\nminimum_expiration=1\ndefault_expiration=300\nmaximum_expiration=600\n'
    # A real REGISTER gives both Page and PJSIPShowContacts the same handset
    # identity. Static AOR contacts are not a substitute for this AMI inventory.
    (root/'etc/pjsip.conf').write_text(pjsip_base + '''
[1000]
type=endpoint
context=from-internal
from_user=1000
disallow=all
allow=ulaw
identify_by=username
''')
    (root/'etc/extensions.conf').write_text('''[general]
static=yes
writeprotect=yes
[fixture-caller]
exten => s,1,Answer()
 same => n,ExecIf($["${SLS_FIXTURE_CASE}"="visual_connected" | "${SLS_FIXTURE_CASE}"="no_text_connected" | "${SLS_FIXTURE_CASE}"="immediate_speech" | "${SLS_FIXTURE_CASE}"="desktop_fallback"]?MixMonitor('''+str(root/'caller.wav')+''',r('''+str(root/'caller-read.wav')+''')))
 same => n,Wait(0.5)
 same => n,SendDTMF(${SLS_FIXTURE_SELECTION},100,100)
 same => n,Wait(${SLS_FIXTURE_MENU_WAIT})
 same => n,SendDTMF(${SLS_FIXTURE_PIN}#,100,100)
 same => n,GotoIf($["${SLS_FIXTURE_CASE}"="desktop_only" | "${SLS_FIXTURE_CASE}"="no_desktop"]?desktop)
 same => n,ExecIf($["${SLS_FIXTURE_CASE}"="visual_connected" | "${SLS_FIXTURE_CASE}"="no_text_connected" | "${SLS_FIXTURE_CASE}"="immediate_speech" | "${SLS_FIXTURE_CASE}"="desktop_fallback"]?SendDTMF(A,100,100))
 same => n,Wait(0.3)
 same => n,ExecIf($["${SLS_FIXTURE_CASE}"="visual_connected" | "${SLS_FIXTURE_CASE}"="no_text_connected" | "${SLS_FIXTURE_CASE}"="immediate_speech" | "${SLS_FIXTURE_CASE}"="desktop_fallback"]?Wait(0.1):SendDTMF(${SLS_FIXTURE_PIN}#,100,100))
 same => n,Wait(0.3)
 same => n,ExecIf($["${SLS_FIXTURE_CASE}"="visual_connected" | "${SLS_FIXTURE_CASE}"="no_text_connected" | "${SLS_FIXTURE_CASE}"="immediate_speech" | "${SLS_FIXTURE_CASE}"="desktop_fallback"]?Wait(0.1):SendDTMF(${SLS_FIXTURE_PIN}#,100,100))
 same => n,ExecIf($["${SLS_FIXTURE_CASE}"="visual_connected" | "${SLS_FIXTURE_CASE}"="no_text_connected" | "${SLS_FIXTURE_CASE}"="immediate_speech" | "${SLS_FIXTURE_CASE}"="desktop_fallback"]?SendDTMF(A,100,100))
 same => n,ExecIf($["${SLS_FIXTURE_CASE}"="immediate_speech" | "${SLS_FIXTURE_CASE}"="desktop_fallback"]?EAGI('''+str(cue_listener)+''','''+str(root/'speech-start.json')+'''))
 same => n,ExecIf($["${SLS_FIXTURE_CASE}"="visual_connected" | "${SLS_FIXTURE_CASE}"="no_text_connected"]?AGI('''+str(speech_marker)+'''))
 same => n,ExecIf($["${SLS_FIXTURE_CASE}"="visual_connected" | "${SLS_FIXTURE_CASE}"="no_text_connected" | "${SLS_FIXTURE_CASE}"="immediate_speech" | "${SLS_FIXTURE_CASE}"="desktop_fallback"]?Playback(fixture-speech):Wait(8))
 same => n,SendDTMF(D,100,100)
 same => n,Wait(1)
 same => n,Hangup()
 same => n(desktop),Wait(1.0)
 same => n,Playback(fixture-speech)
 same => n,Wait(0.4)
 same => n,Hangup()
[sls-live-paging-external]
exten => s,1,Set(CALLERID(num)=${SLS_FIXTURE_NUMBER})
 same => n,Set(IVR_CONTEXT=${SLS_FIXTURE_IVR})
 same => n,Set(CALLERID(num-pres)=${SLS_FIXTURE_PRESENTATION})
 same => n,Set(TIMEOUT(digit)=7)
 same => n,Set(TIMEOUT(response)=15)
 same => n,Set(AGISIGHUP=no)
 same => n,Gosub(sls-live-paging-external,s,20)
 same => n,NoOp(SLS_CALLER_STACK_RETURNED_${SLS_FIXTURE_CASE})
 same => n,Hangup()
exten => s,20,AGI('''+str(agi)+''')
 same => n,Return()
[sls-live-paging-autoanswer]
exten => s,1,AGI(/usr/local/bin/sls_mass_notify/sls_mass_notify_phone_agi.py,contact)
 same => n,Return()
[sls-live-paging-ready]
exten => s,1,AGI('''+str(agi)+''',--ready)
 same => n,StopPlayTones()
[sls-phone-ended]
exten => s,1,AGI(/usr/local/bin/sls_mass_notify/sls_mass_notify_phone_agi.py,end)
 same => n,Return()
[ivr-1]
exten => s,1,NoOp(SLS_RETURNED_TO_IVR_${SLS_FIXTURE_CASE})
 same => n,Hangup()
[fixture-shortcut-caller]
exten => _[12],1,Wait(${SLS_TEST_DELAY})
 same => n,SendDTMF(${EXTEN})
 same => n,Wait(12)
 same => n,NoOp(SLS_SHORTCUT_STILL_UP)
 same => n,Hangup()
exten => h,1,NoOp(SLS_SHORTCUT_RELEASED)
[from-internal]
exten => 1000,1,Answer()
 same => n,Wait(2)
 same => n,Hangup()
[fixture-return]
exten => s,1,Playback(beep)
 same => n,NoOp(SLS_RETURN_PLAYBACK_${PLAYBACKSTATUS})
 same => n,Hangup()
''' + panic['plan'])
    runtime_worker = Path('/usr/local/bin/sls_mass_notify/sls_live_paging_visual.py')
    worker_source = repo/'slsmassnotifyserver/bin/sls_mass_notify/sls_live_paging_visual.py'
    runtime_worker.write_text("""#!/usr/bin/python3
import importlib.util,sys
sys.dont_write_bytecode=True
sys.path.insert(0,SOURCE_DIR)
spec=importlib.util.spec_from_file_location('fixture_visual_monitor',SOURCE)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
real_run=module.notify.subprocess.run
def private_cli(argv,*args,**kwargs):
    if isinstance(argv,list) and argv and argv[0].endswith('/asterisk') and '-rx' in argv and '-C' not in argv:
        argv=[argv[0],'-C',CONFIG]+argv[1:]
    return real_run(argv,*args,**kwargs)
module.notify.subprocess.run=private_cli
original_info=module.notify.get_registered_endpoint_info
def diagnostic_info(*args,**kwargs):
    result=original_info(*args,**kwargs)
    print('SYNTHETIC CONTACT INFO '+repr(result),file=sys.stderr)
    return result
module.notify.get_registered_endpoint_info=diagnostic_info
original_action=module.notify.AmiClient.action
def diagnostic_action(self,fields,*args,**kwargs):
    result=original_action(self,fields,*args,**kwargs)
    if fields.get('Action')=='PJSIPShowContacts':print('SYNTHETIC CONTACT EVENTS '+repr(result),file=sys.stderr)
    if fields.get('Action')=='PJSIPNotify':print('SYNTHETIC NOTIFY RESPONSE '+repr(result),file=sys.stderr)
    return result
module.notify.AmiClient.action=diagnostic_action
original_send=module.VisualMonitor.send
def diagnostic_send(self,*args,**kwargs):
    try:return original_send(self,*args,**kwargs)
    except Exception:
        import traceback;traceback.print_exc();raise
module.VisualMonitor.send=diagnostic_send
raise SystemExit(module.main())
""".replace('SOURCE_DIR',repr(str(worker_source.parent))).replace('SOURCE',repr(str(worker_source))).replace('CONFIG',repr(str(config))))
    runtime_worker.chmod(0o755)
    peer_stop=threading.Event();behavior={'answer':False};sip_evidence=[];answer_timers=[];rtp_evidence=[]
    registration_condition=threading.Condition();registration_responses={};registration_sequence=0
    peer=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);peer.bind(('127.0.0.1',5999));peer.settimeout(.1)
    rtp=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);rtp.bind(('127.0.0.1',5090));rtp.settimeout(.1)
    def serve_rtp():
        while not peer_stop.is_set():
            try:packet,_=rtp.recvfrom(65536)
            except socket.timeout:continue
            if len(packet)>=12 and packet[1]&127==0:
                def magnitude(octet):
                    value=(~octet)&255
                    return ((((value&15)<<3)+132)<<((value>>4)&7))-132
                samples=[-magnitude(byte) if ((~byte)&128) else magnitude(byte) for byte in packet[12:]]
                def energy(frequency):
                    coefficient=2*math.cos(2*math.pi*frequency/8000);previous=before=0
                    for sample in samples:
                        current=sample+coefficient*previous-before;before,previous=previous,current
                    return previous*previous+before*before-coefficient*previous*before
                rtp_evidence.append({'at':time.time(),'peak':max(map(abs,samples),default=0),'leading_marker':energy(3000)>4*energy(1000)})
    rtp_thread=threading.Thread(target=serve_rtp,daemon=True);rtp_thread.start()
    def serve_peer():
        invitations={}
        while not peer_stop.is_set():
            try:raw,address=peer.recvfrom(65536)
            except socket.timeout:continue
            text=raw.decode();lines=text.split('\r\n');method=lines[0].split()[0]
            headers={line.split(':',1)[0].lower():line.split(':',1)[1].strip() for line in lines[1:] if ':' in line}
            if method=='SIP/2.0':
                if headers.get('cseq','').endswith(' REGISTER'):
                    with registration_condition:
                        registration_responses[int(headers['cseq'].split()[0])]=lines[0]
                        registration_condition.notify_all()
                continue
            sip_evidence.append({'method':method,'at':time.time(),'body':text.split('\r\n\r\n',1)[-1],
                                 'event':headers.get('event'),'content_type':headers.get('content-type')})
            def reply(code,fields=headers,sdp=''):
                body='SIP/2.0 '+code+'\r\n'
                for name in ('via','from','to','call-id','cseq'):
                    value=fields[name]+(';tag=fixture' if name=='to' and ';tag=' not in fields[name] else '')
                    body+=name+': '+value+'\r\n'
                if sdp:body+='Contact: <sip:1001@127.0.0.1:5999>\r\nContent-Type: application/sdp\r\n'
                peer.sendto((body+'Content-Length: '+str(len(sdp))+'\r\n\r\n'+sdp).encode(),address)
            if method=='INVITE':
                duplicate=headers['call-id'] in invitations
                invitations[headers['call-id']]=headers
                if behavior['answer']:
                    reply('180 Ringing')
                    if not duplicate:
                        timer=threading.Timer(2.5,lambda answer=reply:answer('200 OK',sdp='v=0\r\no=fixture 1 1 IN IP4 127.0.0.1\r\ns=Fixture\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 5090 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n'))
                        answer_timers.append(timer);timer.start()
                else:reply('180 Ringing')
            elif method=='CANCEL':
                reply('200 OK')
                if headers['call-id'] in invitations:reply('487 Request Terminated',invitations[headers['call-id']])
            elif method in ('BYE','NOTIFY','OPTIONS'):reply('200 OK')
    peer_thread=threading.Thread(target=serve_peer,daemon=True);peer_thread.start()
    def register_contact(expires, user_agent='Yealink T48G private fixture'):
        global registration_sequence
        registration_sequence+=1
        sequence=registration_sequence
        message=('REGISTER sip:127.0.0.1:5068 SIP/2.0\r\n'
            'Via: SIP/2.0/UDP 127.0.0.1:5999;branch=z9hG4bKfixture'+str(sequence)+'\r\n'
            'From: <sip:1001@127.0.0.1>;tag=fixture-registration\r\n'
            'To: <sip:1001@127.0.0.1>\r\nCall-ID: private-fixture-registration@localhost\r\n'
            'CSeq: '+str(sequence)+' REGISTER\r\n'
            'Contact: <sip:1001@127.0.0.1:5999>;expires='+str(expires)+'\r\n'
            'Expires: '+str(expires)+'\r\nMax-Forwards: 70\r\n'
            'User-Agent: '+user_agent+'\r\nContent-Length: 0\r\n\r\n')
        request=message.encode()
        deadline=time.monotonic()+4
        next_transmit=time.monotonic()
        interval=.5
        # An endpoint can appear in config inventory before the UDP transport
        # starts receiving. Retransmit this same non-INVITE transaction using
        # SIP T1/T2 intervals; do not extend its four-second response deadline.
        with registration_condition:
            while sequence not in registration_responses:
                now=time.monotonic()
                if now>=deadline:
                    raise RuntimeError('Private SIP REGISTER timed out: '+(root/'console.log').read_text()[-3000:])
                if now>=next_transmit:
                    peer.sendto(request,('127.0.0.1',5068))
                    next_transmit=now+interval
                    interval=min(interval*2,2)
                registration_condition.wait_for(lambda:sequence in registration_responses,
                    timeout=max(0,min(next_transmit,deadline)-time.monotonic()))
            response=registration_responses.pop(sequence)
        if not response.startswith('SIP/2.0 200 '):
            raise RuntimeError('Private SIP REGISTER failed: '+response+'; '+(root/'console.log').read_text()[-3000:])
        for _ in range(40):
            aor=subprocess.check_output([asterisk,'-C',str(config),'-rx','pjsip show aor 1001'],text=True,timeout=5)
            if ('sip:1001@127.0.0.1:5999' in aor)==bool(expires):return
            time.sleep(.1)
        raise RuntimeError('Private registration state did not match its acknowledged expiry: '+aor)
    with (root/'console.log').open('wb') as console:
        process = subprocess.Popen([asterisk,'-C',str(config),'-f','-g','-n'],stdout=console,stderr=subprocess.STDOUT)
        collector = None
        try:
            for _ in range(100):
                if (root/'run/asterisk.ctl').exists(): break
                if process.poll() is not None: raise RuntimeError('Private Asterisk startup failed: '+(root/'console.log').read_text()[-2000:])
                time.sleep(.1)
            else: raise RuntimeError('Private Asterisk startup timed out')
            for _ in range(60):
                endpoint=subprocess.check_output([asterisk,'-C',str(config),'-rx','pjsip show endpoint 1001'],text=True,timeout=5)
                if re.search(r'(?m)^\s*Endpoint:\s+1001(?:/|\s)',endpoint):break
                time.sleep(.1)
            else:raise RuntimeError('Private PJSIP endpoint did not initialize: '+endpoint)
            t85w = 'Yealink SIP-T85W 185.87.0.35'
            register_contact(300, t85w)
            def private_sip_logging(state):
                subprocess.run([asterisk, '-C', str(config), '-rx', 'pjsip set logger ' + state],
                               capture_output=True, check=True, timeout=5)
            private_sip_logging('on')
            call = root/'panic.call'
            ready = root/'return-ready'
            # Calling through the includes is essential: originating directly into
            # the final context would hide a mismatch in the AGI environment.
            def shortcut_call(digit, delay, state, events):
                call.write_text('Channel: PJSIP/1000/sip:8998@127.0.0.1:5068\nMaxRetries: 0\nWaitTime: 8\n'
                                f'Setvar: SLS_TEST_DELAY={delay}\n'
                                f'Context: fixture-shortcut-caller\nExtension: {digit}\nPriority: 1\n')
                call.rename(root/f'spool/outgoing/fixture-panic-{digit}.call')
                result = root/'panic.json'
                for _ in range(100):
                    if result.is_file():
                        break
                    time.sleep(.1)
                else:
                    raise RuntimeError('Private shortcut did not finish: '+(root/'log/evidence').read_text()[-2200:])
                shortcut = json.loads(result.read_text())
                result.unlink()
                assert shortcut == {'context':'sls-trigger-panic', 'state':state, 'events':events}, shortcut
            def return_dispatch():
                for _ in range(70):
                    if ready.exists() and ready.read_text().endswith('\n'):
                        times = ready.read_text().splitlines()
                        assert len(times) == 1, 'Repeated shortcut dispatch'
                        return float(times[0])
                    time.sleep(.1)
                raise RuntimeError('No return dispatch: '+(root/'private-worker.log').read_text()[-900:])
            shortcut_call('2', 3.8, 'not_confirmed', 0)
            shortcut_call('1', 0.25, 'queued', 1)
            dispatched = return_dispatch()
            private_sip_logging('off')
            evidence = (root/'log/evidence').read_text()
            byes = re.findall(r'(?s)<--- Transmitting SIP request [^\n]+\n(BYE .*?)\n\n', evidence)
            assert len(byes) == 2, ('expected one SIP BYE per shortcut call', evidence[evidence.rfind('BYE sip:')-155:][:660])
            replies = re.findall(r'(?s)<--- Received SIP response [^\n]+\n(SIP/2.0 200 OK.*?)\n\n', evidence)
            for bye in byes:
                assert re.search(r'(?m)^Reason: Q\.850;cause=16\b', bye), ('shortcut did not signal normal clearing', bye)
                dialog = [line for line in bye.splitlines() if line.startswith(('Call-ID:', 'CSeq:'))]
                assert len(dialog) == 2 and any(all(line in reply.splitlines() for line in dialog) for reply in replies), \
                    'The caller did not acknowledge the SIP BYE before return dispatch.'
            releases = re.findall(r'(?m)^\[(\d+\.\d+)\].*NoOp\(.*SLS_SHORTCUT_RELEASED', evidence)
            assert len(releases) == 2 and 'SLS_SHORTCUT_STILL_UP' not in evidence, evidence[-1400:]
            gap = dispatched - float(releases[-1])
            assert gap >= .75, ('dispatch started before the caller could return to idle', gap)
            call.write_text('Channel: PJSIP/1000/sip:1000@127.0.0.1:5068\nMaxRetries: 0\nWaitTime: 5\n'
                            'Context: fixture-return\nExtension: s\nPriority: 1\n')
            call.rename(root/'spool/outgoing/fixture-return.call')
            for _ in range(60):
                if 'SLS_RETURN_PLAYBACK_SUCCESS' in (root/'log/evidence').read_text():
                    break
                time.sleep(.1)
            else:
                raise RuntimeError('Private same-endpoint playback failed: '+(root/'log/evidence').read_text()[-1300:])
            print(f'Private PJSIP shortcut cancelled on 2, accepted early 1 once, released caller, then returned audio on 1000 (dispatch gap {gap:.3f}s).', flush=True)
            # Repeat in a fresh private journal with an overlong queued receipt.
            # The purpose prompt and the durable admission are unchanged.
            (root/'state').rename(root/'normal-shortcut-state')
            (root/'state').mkdir()
            ready.rename(root/'normal-shortcut-dispatch')
            queued = root/'data/sounds'/(panic['prompts']['panic_queued']+'.wav')
            with wave.open(str(queued), 'wb') as handle:
                handle.setnchannels(1); handle.setsampwidth(2); handle.setframerate(8000)
                handle.writeframes(bytes(2*8000*15))
            shortcut_call('1', 0.25, 'queued', 1)
            dispatched = return_dispatch()
            evidence = (root/'log/evidence').read_text()
            releases = re.findall(r'(?m)^\[(\d+\.\d+)\].*NoOp\(.*SLS_SHORTCUT_RELEASED', evidence)
            prompts = re.findall(r"(?m)^\[(\d+\.\d+)\].*Playing '[^'\n]*" + re.escape(queued.stem), evidence)
            assert len(releases) == 3 and len(prompts) == 2 and 'SLS_SHORTCUT_STILL_UP' not in evidence, evidence[-1800:]
            elapsed = float(releases[-1]) - float(prompts[-1])
            assert 4.8 <= elapsed <= 7.5 and dispatched - float(releases[-1]) >= .75, (elapsed, dispatched, releases)
            print(f'Overlong receipt stopped after {elapsed:.3f}s. The caller released before one dispatch.', flush=True)
            # Exercise the native AMI Variable parser and the actual SIP body.
            spec = importlib.util.spec_from_file_location('fixture_notify', repo/'slsmassnotifyserver/bin/sls_mass_notify/sls_notify.py')
            notify = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(notify)
            xml = notify.build_announcement_xml(r'Café A, B & C: use \west\, [2] (north).', title='Zone, West')
            xml = xml.replace("Beep='yes'", 'Beep="yes"')
            start = len(sip_evidence)
            with notify.AmiClient('127.0.0.1', 5038, 'fixture', 'fixture-isolated-only') as ami:
                notify.send_notify(ami, '1001', xml, 'yealink')
            for _ in range(40):
                received = [(row['event'], row['content_type'], row['body']) for row in sip_evidence[start:] if row['method']=='NOTIFY']
                if received: break
                time.sleep(.05)
            assert received == [('Yealink-xml', 'application/xml', xml)], ('Synthetic SIP NOTIFY did not preserve its XML', received, xml)
            # Follow the URL from the wire using only this fixture's loopback media server.
            media = root / 'phone-media'
            media.mkdir(mode=0o755)
            with HTTPServer(('127.0.0.1', 0), partial(SimpleHTTPRequestHandler, directory=str(media))) as server:
                port = server.server_port
                sender = configparser.ConfigParser(interpolation=None)
                sender.read_dict({'ami': {'username': 'fixture', 'password': 'fixture-isolated-only'},
                                  'visual': {'web_dir': str(media), 'public_base_url': f'http://127.0.0.1:{port}'}})
                with notify.AmiClient('127.0.0.1', 5038, 'fixture', 'fixture-isolated-only') as ami:
                    device = notify.get_registered_endpoint_info(ami, ['1001'])['1001']
                    assert device['user_agent'] == t85w and device['formats'] == ['yealink'], device
                # Exercise the PHP worker's arguments through Python's real CLI
                # parser and Asterisk, including punctuation and a multiline footer.
                title = "FACILITY NOTICE (DEMO)"
                message = "A manual test button was pressed, please follow the posted instructions for the demonstration."
                body = message + "\nSent by: Test button"
                php = r'''
                    interface BMO {}
                    require $argv[1];
                    $module = new ReflectionClass(\FreePBX\modules\Slsmassnotifyserver::class);
                    echo $module->getMethod('buildAnnouncementVisualPushCommand')->invoke(
                        $module->newInstanceWithoutConstructor(), $argv[2], ['1001'], 0,
                        ['mode'=>'phone_only','image'=>false,'title'=>$argv[3],'managed_deadline'=>true]);
                '''
                command = subprocess.check_output(['php', '-r', php, str(repo/'slsmassnotifyserver/Slsmassnotifyserver.class.php'),
                                                   body, title],text=True)
                args = shlex.split(command)
                sender['logging'] = {'log_file': str(root/'log/fixture-notify.log')}
                start = len(sip_evidence)
                with mock.patch.object(notify, 'load_config', return_value=sender), \
                     mock.patch.object(notify, 'setup_logging'), \
                     mock.patch.object(notify.sys, 'argv', args[args.index('-I')+1:]):
                    assert notify.main() == 0
                for _ in range(40):
                    if any(row['method']=='NOTIFY' for row in sip_evidence[start:]):
                        break
                    time.sleep(.05)
                time.sleep(.55)
                received = [row for row in sip_evidence[start:] if row['method']=='NOTIFY']
                assert len(received) == 1, received
                screen = ElementTree.fromstring(received[0]['body'])
                assert screen.tag == 'YealinkIPPhoneTextScreen'
                assert [e.text for e in screen.findall('Title')] == [title]
                assert [e.text for e in screen.findall('Text')] == [body]
                print('Plain incident delivered one NOTIFY, one configured title and one complete message.', flush=True)
                start = len(sip_evidence)
                submitted = notify.push_announcement(sender, 'Gate A, report in.', ['1001'], image=True,
                    title='Status', api_publish=False, print_results=False)
                assert submitted == ['1001'], submitted
                for _ in range(40):
                    received = [row for row in sip_evidence[start:] if row['method'] == 'NOTIFY']
                    if received: break
                    time.sleep(.05)
                assert len(received) == 1 and received[0]['event'] == 'Yealink-xml' and received[0]['content_type'] == 'application/xml', received
                screen = ElementTree.fromstring(received[0]['body'])
                assert screen.tag == 'YealinkIPPhoneImageScreen', screen.tag
                image = urlsplit(screen.findtext('Image'))
                assert (image.scheme, image.hostname, image.port) == ('http', '127.0.0.1', port), image
                server.timeout = 3
                serve = threading.Thread(target=server.handle_request)
                serve.start()
                client = HTTPConnection('127.0.0.1', port, timeout=3)
                try:
                    client.request('GET', image.path)
                    response = client.getresponse()
                    png = response.read()
                    assert response.status == 200 and png.startswith(b'\x89PNG\r\n\x1a\n'), response.status
                    assert struct.unpack('>II', png[16:24]) == (480, 272)
                finally:
                    client.close()
                    serve.join()
            print('Private T85W registration received Yealink image NOTIFY and fetched its 480x272 PNG.', flush=True)
            register_contact(300)
            collector = subprocess.Popen(['/usr/bin/python3','-I','/usr/local/bin/sls_mass_notify/sls_phone_events.py'],stdout=console,stderr=console)
            def wait_collector_ready(context):
                deadline=time.monotonic()+10
                last='no health response'
                while time.monotonic()<deadline:
                    if collector.poll() is not None:
                        raise RuntimeError('Private collector stopped during '+context+': '+(root/'console.log').read_text()[-3000:])
                    probe=subprocess.run(['/usr/bin/python3','-I','/usr/local/bin/sls_mass_notify/sls_phone_events.py','--health'],
                        capture_output=True,text=True,timeout=5)
                    last=(probe.stdout+probe.stderr)[-3000:]
                    try:health=json.loads(probe.stdout)
                    except ValueError:health={}
                    if probe.returncode==0 and health.get('ok') is True and health.get('connected') is True:return
                    time.sleep(.1)
                raise RuntimeError('Private collector did not establish fresh AMI readiness during '+context+': '+last+'; '+(root/'console.log').read_text()[-3000:])
            for _ in range(100):
                try:
                    state = json.loads((data/'phone-admission.json').read_bytes())
                    if (state.get('collector') or {}).get('heartbeat_tick'): break
                except (OSError,ValueError): pass
                if collector.poll() is not None: raise RuntimeError('Private collector failed: '+(root/'console.log').read_text()[-2000:])
                time.sleep(.1)
            else: raise RuntimeError('Private collector did not establish AMI readiness')
            wait_collector_ready('startup')
            cases = [('unlisted','+15125550124','allowed','0123','external_caller_not_approved','ivr-1'),
                     ('withheld','+15125550123','prohib_not_screened','0123','external_caller_not_approved','ivr-1'),
                     ('approved','5125550123','allowed','0123','page_ended','ivr-1'),
                     ('single_digit','5125550123','allowed','0123','page_ended','ivr-1'),
                     ('legacy_empty','5125550123','allowed','0123','page_ended','ivr-1'),
                     ('group_ten','5125550123','allowed','0123','page_ended','ivr-1'),
                     ('visual_connected','5125550123','allowed','0123','page_ended','ivr-1'),
                     ('immediate_speech','5125550123','allowed','0123','page_ended','ivr-1'),
                     ('desktop_only','5125550123','allowed','0123','page_ended','ivr-1'),
                     ('no_desktop','5125550123','allowed','0123','desktop_page_unavailable','ivr-1'),
                     ('desktop_fallback','5125550123','allowed','0123','page_ended','ivr-1'),
                     ('no_text_connected','5125550123','allowed','0123','page_ended','ivr-1'),
                     ('ready_unanswered','5125550123','allowed','0123','page_ended','ivr-1'),
                     ('offline','5125550123','allowed','0123','no_reachable_recipients','ivr-1'),
                     ('reregistered','5125550123','allowed','0123','page_ended','ivr-1'),
                     ('wrong_pin','+15125550123','allowed','9999','invalid_pin','ivr-1'),
                     ('unselected_ivr','+15125550124','allowed','0123','external_ivr_not_approved','ivr-2')]
            if os.environ.get('SLS_PAGING_VISUAL_ONLY')=='1':
                cases=[case for case in cases if case[0] in ('visual_connected','immediate_speech','desktop_only','no_desktop','desktop_fallback')]
            for case, number, presentation, pin, expected, ivr in cases:
                wait_collector_ready('case '+case)
                behavior['answer'] = case in ('visual_connected','no_text_connected','immediate_speech')
                sip_start=len(sip_evidence);rtp_start=len(rtp_evidence)
                for name in ('cue-result.json','cue-results.jsonl','cue-events.jsonl','caller.wav','caller-read.wav','speech-start.json','admission-rejection.json'):(root/name).unlink(missing_ok=True)
                current=json.loads(json.dumps(settings))
                old_audio=set((root/'desktop-pages').glob('*.sln16'))
                if case in ('immediate_speech','desktop_only','no_desktop','desktop_fallback'):
                    current['desktop_clients']=[{'username':'desk','client_id':'desk_fixture','enabled':'1'}]
                    current['live_paging']['groups'][0]['desktop_client_ids']=['desk_fixture']
                    (root/'desktop-presence.json').write_text(json.dumps({'desk':{'client_id':'desk_fixture',
                        'client_report':{'live_paging':1,'reported_at':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())}}}))
                if case in ('desktop_only','no_desktop'):
                    current['live_paging']['groups'][0].update(extensions=[],notify_extensions=[])
                    if case=='no_desktop': (root/'desktop-presence.json').unlink()
                if case=='no_text_connected':
                    for group in current['live_paging']['groups']:group['notify_extensions']=[]
                (root/'settings.json').write_text(json.dumps(current))
                write_runtime_settings(current)
                wait_collector_ready('updated configuration for '+case)
                if case in ('offline', 'reregistered'):
                    # Remove and restore the actual private Asterisk contact;
                    # retain the group, PIN and caller settings unchanged.
                    register_contact(0 if case=='offline' else 300)
                call = root/'pending.call'
                call.write_text('Channel: Local/s@fixture-caller/n\nMaxRetries: 0\nWaitTime: 10\n'
                    +'Setvar: __SLS_FIXTURE_CASE='+case+'\nSetvar: __SLS_FIXTURE_NUMBER='+number+'\n'
                    +'Setvar: __SLS_FIXTURE_PRESENTATION='+presentation+'\nSetvar: __SLS_FIXTURE_PIN='+pin+'\n'
                    +'Setvar: __SLS_FIXTURE_SELECTION='+('1' if case in ('single_digit','legacy_empty') else '10' if case=='group_ten' else '1#')+'\n'
                    +'Setvar: __SLS_FIXTURE_MENU_WAIT='+('3' if case in ('single_digit','legacy_empty','group_ten') else '0.3')+'\n'
                    +'Setvar: __SLS_FIXTURE_IVR='+ivr+'\n'
                    +'Context: sls-live-paging-external\nExtension: s\nPriority: 1\n')
                call.rename(root/'spool/outgoing/fixture.call')
                result = root/('result-'+case+'.json')
                for _ in range(160):
                    if result.exists(): break
                    time.sleep(.1)
                else: raise RuntimeError('No private paging result: '+(root/'log/evidence').read_text()[-3000:])
                evidence = json.loads(result.read_text())
                if evidence['result']['status'] != expected:
                    diagnostics = {'case': case, 'expected': expected, 'result': evidence,
                        'asterisk_log': (root/'log/evidence').read_text()[-6000:],
                        'console': (root/'console.log').read_text()[-8000:]}
                    for label, path in [('admission_ledger', data/'phone-admission.json'),
                                        ('admission_rejection', root/'admission-rejection.json'),
                                        ('visual_debug', root/'visual-debug.log')]:
                        if path.exists(): diagnostics[label] = path.read_text()[-8000:]
                    raise AssertionError(diagnostics)
                if expected == 'external_caller_not_approved': assert evidence['evidence'] == ['denied'], evidence
                elif case in ('approved','single_digit','legacy_empty','group_ten','reregistered','visual_connected','no_text_connected','immediate_speech','desktop_fallback','ready_unanswered'): assert evidence['evidence'] == ['menu','pin_prompt','admission','page'], evidence
                elif case in ('desktop_only','no_desktop'):
                    assert evidence['evidence']==['menu','pin_prompt'],evidence
                    assert not any(item['method'] in ('NOTIFY','INVITE') for item in sip_evidence[sip_start:])
                    if case=='desktop_only':
                        assert_desktop_pcm(root,old_audio,evidence)
                    else:
                        assert evidence['result']['desktop_page']=='no_listener'
                        assert not (set((root/'desktop-pages').glob('*.sln16'))-old_audio)
                elif case == 'offline':
                    assert evidence['evidence'] == ['menu','pin_prompt','no_receivers'], evidence
                    assert evidence['result']['phone_admission_error'] == 'phone_no_registered_contacts', evidence
                    assert evidence['result']['unavailable_recipients'] == ['1001'] and evidence['result']['dialed_contacts'] == 0, evidence
                elif case == 'wrong_pin': assert evidence['evidence'] == ['menu','pin_prompt','pin_prompt','pin_prompt','denied'], evidence
                else: assert evidence['evidence'] == [], evidence
                assert float(evidence['digit_timeout']) == 7 and float(evidence['response_timeout']) == 15, evidence
                returned = expected in ('external_caller_not_approved','invalid_pin')
                assert evidence['result'].get('returned_to_ivr', False) is returned, evidence
                case_sip=sip_evidence[sip_start:]
                if case in ('visual_connected','no_text_connected','immediate_speech'):
                    assert evidence['result']['text_notification']['status']=='monitoring', evidence
                    assert evidence['result']['text_completion'].get('attempted_contacts')==(0 if case=='no_text_connected' else 1), {
                        'result':evidence,'sip':sip_evidence,'ledger':json.loads((data/'phone-admission.json').read_text()),
                        'asterisk_log':(root/'log/evidence').read_text()[-5000:]}
                    assert evidence['result']['text_completion']['status']==('not_requested' if case=='no_text_connected' else 'submitted'), {
                        'result':evidence,'debug':(root/'visual-debug.log').read_text(),'sip':sip_evidence}
                    seen=[item for item in case_sip if item['method']=='NOTIFY']
                    assert len(seen)==(0 if case=='no_text_connected' else 2), case_sip
                    joined=json.loads((data/'phone-admission.json').read_text())['batches']
                    selected=[batch for batch in joined.values() if evidence['source_uniqueid'] in batch['channels']]
                    contacts=[row for batch in selected for row in batch['channels'].values()
                              if row['kind']=='contact' and row.get('joined_at') is not None]
                    cue=json.loads((root/'cue-result.json').read_text())
                    assert cue['result']=='ready', (cue,(root/'visual-debug.log').read_text(),(root/'log/evidence').read_text()[-4000:])
                    cue_events=[json.loads(line) for line in (root/'cue-events.jsonl').read_text().splitlines()]
                    played=[item['at'] for item in cue_events if item['command']=='EXEC PlayTones "880"']
                    opened=[item['at'] for item in cue_events if item['command']=='SET VARIABLE MUTEAUDIO(in) "off"']
                    assert len(played)==len(opened)==1 and opened[0]>=played[0]+.3 and played[0]>=max(row['joined_at'] for row in contacts), (cue_events,contacts)
                    active=[item for item in rtp_evidence[rtp_start:] if item['peak']>1000]
                    assert active and min(item['at'] for item in active)>=opened[0], (cue_events,rtp_evidence[rtp_start:])
                    for _ in range(40):
                        try:
                            with wave.open(str(root/'caller-read.wav'),'rb') as recorded:audio=recorded.readframes(recorded.getnframes())
                            if audio:break
                        except (OSError,wave.Error,EOFError):pass
                        time.sleep(.05)
                    else:raise AssertionError('Caller capture was not finalized')
                    listener=json.loads((root/'speech-start.json').read_text())
                    speech_started=listener['at']
                    if case=='immediate_speech':
                        assert_desktop_pcm(root,old_audio,evidence)
                        marker_packets=sum(item['leading_marker'] for item in rtp_evidence[rtp_start:])
                        stopped=[float(stamp) for stamp in re.findall(
                            r'^\[([0-9]+\.[0-9]+)\].*Executing \[s@sls-live-paging-ready:2\] StopPlayTones\(',
                            (root/'log/evidence').read_text(), re.MULTILINE) if float(stamp)>=played[0]]
                        measurement={'leading_150ms_marker_packets':marker_packets,'protected_check_delay_ms':1000,
                            'speech_to_first_rtp_ms':round(1000*(min(item['at'] for item in active)-speech_started),3),
                            'listener':{k:v for k,v in listener.items() if k!='at'},
                            'played_to_open_ms':round(1000*(opened[0]-played[0]),3),
                            'played_to_speech_ms':round(1000*(speech_started-played[0]),3),
                            'played_to_dialplan_stop_ms':[round(1000*(stamp-played[0]),3) for stamp in stopped],
                            'caller_880hz_runs_ms':caller_tone_runs(audio)}
                        print('Immediate post-tone speech: '+json.dumps(measurement),flush=True)
                        assert listener['outcome']=='cue_then_quiet', measurement
                        assert len(stopped)==1 and stopped[0]>=opened[0]-.001, measurement
                        assert 0 <= speech_started-stopped[0] <= .15, measurement
                        assert recorded_cue_covers(measurement['caller_880hz_runs_ms'],1000*(stopped[0]-played[0])), measurement
                        assert marker_packets>=6 and speech_started>=opened[0] and opened[0]-played[0]>=1.2, measurement
                    else:
                        assert speech_started<min(row['joined_at'] for row in contacts), (speech_started,contacts)
                    assert sum(abs(value[0])>500 for value in struct.iter_unpack('<h',audio))/8000>(1 if case=='immediate_speech' else .25), 'Caller cue did not persist until input was ready'
                    assert 'SLS_CALLER_STACK_RETURNED_'+case in (root/'log/evidence').read_text(), 'Caller IVR/Gosub stack was not preserved'
                    origins=[row for batch in selected for uid,row in batch['channels'].items()
                             if uid==evidence['source_uniqueid'] and row['kind']=='origin']
                    ended=[row['ended_at'] for row in origins if row.get('ended_at') is not None]
                    completed=[value for value in [evidence['page_returned_at'],*ended] if value is not None]
                    if case in ('visual_connected','immediate_speech'):
                        assert 'Live paging in progress.' in seen[0]['body'] and 'Paging ended.' in seen[1]['body'], seen
                        assert "Timeout='1'" in seen[1]['body'] and "Beep='no'" in seen[1]['body'], seen[1]
                        assert contacts and seen[0]['at'] >= max(row['joined_at'] for row in contacts), (contacts,seen)
                        assert any(item['method']=='ACK' and item['at']<=seen[0]['at'] for item in case_sip), case_sip
                        assert origins and completed and seen[1]['at']>=min(completed), (evidence,origins,seen)
                elif case=='desktop_fallback':
                    cue=json.loads((root/'cue-result.json').read_text())
                    assert cue['result']=='desktop',cue
                    assert_desktop_pcm(root,old_audio,evidence)
                    assert not any(item['method']=='NOTIFY' for item in case_sip),case_sip
                elif case=='ready_unanswered':
                    cue=json.loads((root/'cue-result.json').read_text())
                    assert cue['result']=='unavailable', cue
                    assert not (root/'cue-events.jsonl').exists(), 'Unanswered recipients produced a ready cue or open microphone'
                    assert not any(item['method']=='NOTIFY' for item in case_sip),case_sip
                marker = 'SLS_RETURNED_TO_IVR_'+case
                for _ in range(20):
                    if marker in (root/'log/evidence').read_text(): break
                    time.sleep(.1)
                assert (marker in (root/'log/evidence').read_text()) is returned, evidence
            print('PASS: private Asterisk group1/group10/pound, restored timers, allowlist/PIN, real REGISTER/unregister/reregister, admission and Page; caller-only audible ready tone follows SIP ACK and settled collector joins, input stays muted before tone, early/duplicate cue DTMF is ignored, original IVR/Gosub stack survives, audio-only pages retain readiness and unanswered pages never cue. Progress text follows connection; quiet one-second completion follows actual page end. No production phone/trunk delivery.')
        finally:
            for timer in answer_timers:timer.cancel();timer.join(timeout=2)
            peer_stop.set();peer_thread.join(timeout=2);peer.close()
            rtp_thread.join(timeout=2);rtp.close()
            if collector is not None:
                collector.terminate()
                try: collector.wait(timeout=5)
                except subprocess.TimeoutExpired: collector.kill(); collector.wait(timeout=5)
            process.terminate()
            try: process.wait(timeout=5)
            except subprocess.TimeoutExpired: process.kill(); process.wait(timeout=5)
            for name, previous in preserved.items():
                path = data/name
                if previous is None: path.unlink(missing_ok=True)
                else:
                    body, info = previous; path.write_bytes(body)
                    path.chmod(info.st_mode & 0o777); os.chown(path,info.st_uid,info.st_gid)
