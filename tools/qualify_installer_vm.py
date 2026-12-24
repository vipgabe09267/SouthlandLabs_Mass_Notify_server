#!/usr/bin/python3
"""Run a signed offline installer on disposable QEMU FreePBX images.

Never connects to an external PBX. The only guest endpoint is the loopback
forward created by this process, and guest outbound networking is disabled.
The supplied, SHA-256 reviewed image must be sanitized and explicitly marked
with /etc/sls-qualification-vm containing SLS_DISPOSABLE_QUALIFICATION_ONLY.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import socket
import stat
import subprocess
import tempfile
import time

CRASH_STAGES = {
    'preparation-power-loss': ('preparing', None),
    'dependency-power-loss': (None, 'dependency installation'),
    'runtime-preparation-power-loss': (None, 'protected runtime preparation'),
    'registration-power-loss': (None, 'module activation'),
    'integration-power-loss': (None, 'runtime integration'),
    'cron-power-loss': (None, 'runtime integration'),
    'final-verification-power-loss': (None, 'post-install verification'),
    'commit-power-loss': ('committed', None),
    'recovery-power-loss': ('mutating', None),
    'power-loss': ('mutating', None),
}

SCENARIOS=('install','repair','uninstall','purge','inactive-cron','missing-dashboard','term','int','hup','package-staging-power-loss',*CRASH_STAGES)


def run(args,timeout=120,**kwargs):
    return subprocess.run(args,check=True,timeout=timeout,stdin=subprocess.DEVNULL,**kwargs)


class Guest:
    def __init__(self,image,scratch,ram):
        self.image=image;self.scratch=scratch;self.ram=ram;self.process=None
        information=json.loads(subprocess.run(['qemu-img','info','-f','qcow2','--output=json',str(image)],check=True,capture_output=True,text=True,timeout=20).stdout)
        if information.get('backing-filename') or information.get('full-backing-filename') or 'data-file' in json.dumps(information):
            raise RuntimeError('Use a standalone reviewed qcow2 image without backing files or external data files.')
        self.key=scratch/'key';self.disk=scratch/'guest.qcow2'
        run(['ssh-keygen','-q','-t','ed25519','-N','','-f',str(self.key)],stdout=subprocess.DEVNULL)
        run(['qemu-img','create','-q','-f','qcow2','-F','qcow2','-b',str(image),str(self.disk)])
        run(['virt-customize','--no-network','-a',str(self.disk),'--ssh-inject','root:file:'+str(self.key)+'.pub'],timeout=300,stdout=subprocess.DEVNULL)
        with socket.socket() as listener:
            listener.bind(('127.0.0.1',0));self.port=listener.getsockname()[1]
        self.ssh_args=['ssh','-F','/dev/null','-i',str(self.key),'-p',str(self.port),
            '-o','BatchMode=yes','-o','IdentityAgent=none','-o','ForwardAgent=no',
            '-o','StrictHostKeyChecking=accept-new','-o','UserKnownHostsFile='+str(scratch/'known_hosts'),
            '-o','ConnectTimeout=3','root@127.0.0.1']
    def start(self):
        accelerator='kvm' if os.access('/dev/kvm',os.R_OK|os.W_OK) else 'tcg'
        cpu='host' if accelerator=='kvm' else 'Nehalem'
        self.process=subprocess.Popen(['qemu-system-x86_64','-accel',accelerator,'-cpu',cpu,'-m',str(self.ram),'-smp','2',
            '-display','none','-serial','file:'+str(self.scratch/'serial.log'),'-no-reboot',
            '-drive','file='+str(self.disk)+',if=virtio,format=qcow2',
            '-netdev','user,id=lab,restrict=on,hostfwd=tcp:127.0.0.1:'+str(self.port)+'-:22',
            '-device','virtio-net-pci,netdev=lab'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        deadline=time.monotonic()+300
        while time.monotonic()<deadline:
            if self.process.poll() is not None: raise RuntimeError('Disposable VM failed to start; see its serial/error log.')
            result=subprocess.run(self.ssh_args+['true'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=5)
            if result.returncode==0:
                self.ssh('test "$(cat /etc/sls-qualification-vm)" = SLS_DISPOSABLE_QUALIFICATION_ONLY')
                return
            time.sleep(2)
        raise RuntimeError('Disposable VM did not become ready.')
    def ssh(self,command,timeout=120,check=True):
        result=subprocess.run(self.ssh_args+[command],stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=timeout)
        if check and result.returncode: raise RuntimeError('Guest command failed: '+command+'\n'+result.stdout+result.stderr)
        return result
    def copy(self,bundle):
        options=self.ssh_args[1:-1]
        # scp uses -P; all identity, host-key and forwarding restrictions remain.
        options[options.index('-p')]='-P'
        run(['scp',*options,'-r',str(bundle),'root@127.0.0.1:/root/sls-qualification-bundle'],timeout=300,stdout=subprocess.DEVNULL)
    def stop(self,abrupt=False):
        if self.process is not None and self.process.poll() is None:
            self.process.kill() if abrupt else self.process.terminate()
            try:self.process.wait(timeout=15)
            except subprocess.TimeoutExpired:self.process.kill();self.process.wait(timeout=10)


def installation_command(arguments=''):
    return 'source /root/sls-qualification-environment && exec bash /root/sls-qualification-bundle/install_release.sh'+(' '+arguments if arguments else '')


def public_journal_evidence(rows):
    """Keep only reviewed enums and numeric return codes in exported CI artifacts."""
    path=Path(__file__).resolve().parents[1]/'slsmassnotifyserver/bin/sls_mass_notify/sls_install_transaction.py'
    spec=importlib.util.spec_from_file_location('sls_qualification_journal_schema',path)
    schema=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(schema)
    result=[]
    for row in rows:
        if not isinstance(row,dict) or not isinstance(row.get('phase'),str) or row['phase'] not in schema.PHASES:
            continue
        item={'phase':row['phase']}
        if isinstance(row.get('stage'),str) and row['stage'] in schema.STAGES:
            item['stage']=row['stage']
        for key in ('incident','recovery_incident'):
            value=row.get(key)
            if not isinstance(value,dict):
                continue
            fields={name:value.get(name) for name in ('stage','category','exit_code')}
            try:
                schema.validate_incident(fields)
            except schema.TransactionError:
                continue
            item[key]=fields
        result.append(item)
    return result


def retain_guest_summary(guest,evidence,name):
    # Guest logs and the serial console can contain PBX configuration or HTTP
    # response bodies. They stay inside the disposable image.
    probe="""import json,pathlib
base=pathlib.Path('/var/lib/sls-mass-notify-installer')
rows=[]
for path in sorted(base.glob('transaction-*/transaction.json'))[-32:]:
    if path.is_file() and not path.is_symlink() and path.stat().st_size<=65536:
        data=json.loads(path.read_bytes())
        if isinstance(data,dict):
            rows.append({key:data[key] for key in ('phase','stage','incident','recovery_incident') if key in data})
print(json.dumps(rows))
"""
    response=guest.ssh('python3 -c '+shlex.quote(probe),timeout=20)
    rows=json.loads(response.stdout)
    if not isinstance(rows,list) or len(rows)>32:
        raise ValueError('Unrecognized qualification journal data')
    target=evidence/(name+'-journal.json')
    with target.open('x') as stream:
        os.fchmod(stream.fileno(),0o600)
        json.dump(public_journal_evidence(rows),stream)


def public_metrics(raw):
    data=json.loads(raw)
    if not isinstance(data,dict):
        raise ValueError('Missing disposable guest resource samples')
    result={}
    # Export only operator-useful numeric samples. No guest strings are
    # forwarded to the CI artifact, including errors or paths.
    for key in ('elapsed_seconds','samples','peak_guest_cpu_percent','peak_guest_used_kib',
                'peak_root_free_space_decrease_bytes','installer_workspace_samples','peak_sampled_workspace_bytes'):
        value=data.get(key)
        if key=='peak_sampled_workspace_bytes' and value is None:
            result[key]=None
        elif type(value) in (int,float) and 0<=value<=2**60:
            result[key]=value
        else:
            raise ValueError('Invalid guest resource sample')
    leases=data.get('sampled_exclusive_lease_seconds')
    if not isinstance(leases,dict):
        raise ValueError('Missing guest maintenance lease samples')
    result['sampled_exclusive_lease_seconds']={}
    for name in ('maintenance','schedule_worker','weather_dispatch_worker'):
        value=leases.get(name)
        if type(value) not in (int,float) or not 0<=value<=result['elapsed_seconds']+1:
            raise ValueError('Invalid guest maintenance lease sample')
        result['sampled_exclusive_lease_seconds'][name]=value
    if result['peak_guest_cpu_percent']>100:
        raise ValueError('Guest CPU sample outside the measured range')
    return result


def checked_doctor(body, expected_release=None):
    result=json.loads(body)
    if (not isinstance(result,dict) or result.get('ok') is not True
            or not isinstance(result.get('checks'),list) or not result['checks']
            or any(not isinstance(check,dict) or not isinstance(check.get('code'),str)
                   or not re.fullmatch(r'[a-zA-Z0-9_.-]{1,96}',check['code']) or check.get('ok') is not True for check in result['checks'])):
        raise ValueError('The installed Doctor did not report healthy checks.')
    if expected_release is not None:
        version=expected_release['version']
        identity=result.get('release_identity')
        runtime=result.get('detected_runtime')
        served=runtime.get('served_php') if isinstance(runtime,dict) else None
        codes={row['code'] for row in result['checks']}
        if (not {'release_trust','served_php_runtime'} <= codes or result.get('installed_sls_version') != version
                or not isinstance(identity,dict) or identity.get('ok') is not True
                or identity.get('publisher_authenticated') is not True or identity.get('installed_inventory_matches') is not True
                or any(identity.get(key)!=expected_release[key] for key in ('version','package_sha256','installer_sha256'))
                or not isinstance(served,dict) or served.get('available') is not True
                or served.get('ok') is not True or served.get('module_version')!=version):
            raise ValueError('The installed and served release must match the authenticated candidate.')
    return result


def exercise_queued_repair(guest):
    # Use the General Settings handler and let the installed root cron entry
    # claim the request. The observer keeps the web application's privileges.
    program = r'''
require '/etc/freepbx.conf';
$module = \FreePBX::Create()->Slsmassnotifyserver;
$requestTime = time();
$request = $module->repairInstallation();
if (($request['success'] ?? false) !== true) { exit(2); }
$initial = $module->getMaintenanceProgress();
if ($initial['action'] !== 'repair' || !in_array($initial['state'], ['queued', 'running'], true)) { exit(2); }
$deadline = hrtime(true) + 1800 * 1000000000;
do {
    clearstatcache();
    $progress = $module->getMaintenanceProgress();
    $updated = strtotime($progress['updated_at'] ?? '');
    if (($progress['action'] ?? '') === 'repair' && $updated !== false && $updated >= $requestTime) {
        if ($progress['state'] === 'complete') { exit(0); }
        if ($progress['state'] === 'failed') { exit(3); }
    }
    sleep(2);
} while (hrtime(true) < $deadline);
exit(4);
'''
    result = guest.ssh('/usr/sbin/runuser -u asterisk -- /usr/bin/php -r ' + shlex.quote(program),
                       timeout=1830, check=False)
    if result.returncode:
        category = {2: 'request refused', 3: 'protected worker failed', 4: 'completion timed out'}
        raise RuntimeError('Queued Repair Installation: ' + category.get(result.returncode, 'observer failed'))


PROFILE_SCRIPT = r"""
import json,os,platform,re,subprocess
from pathlib import Path
import xml.etree.ElementTree as ET
def observed(command):
    row=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=12)
    return row.stdout.decode(errors='replace')[:1048576] if row.returncode==0 else ''
def version(value):
    value=(value or '').strip()
    return value if re.fullmatch(r'[A-Za-z0-9.+:~_-]{1,96}',value) else None
packages={}
for name in ('apache2','php8.2-cli','php8.2-fpm','libapache2-mod-php8.2','asterisk22-core'):
    packages[name]=version(observed(['dpkg-query','-W','-f=${db:Status-Status} ${Version}',name]).removeprefix('installed '))
modules={}
for name in ('framework','dashboard','sysadmin','slsmassnotifyserver'):
    path=Path('/var/www/html/admin/modules')/name/'module.xml'
    modules[name]=version(ET.parse(path).getroot().findtext('version')) if path.is_file() else None
dump=observed(['/usr/sbin/apache2ctl','-t','-D','DUMP_VHOSTS'])
ports={int(p) for p in re.findall(r'(?m)^\s*(?:\*|_default_|[0-9.]+|\[[A-Fa-f0-9:]+\]):([0-9]+)\s',dump)}
loaded=observed(['/usr/sbin/apache2ctl','-M'])
release=platform.freedesktop_os_release()
print(json.dumps({'os':version(release.get('ID')),'os_version':version(release.get('VERSION_ID')),
 'architecture':version(platform.machine()),'kernel':version(platform.release()),'cpu_count':os.cpu_count(),
 'memory_kib':int(re.search(r'^MemTotal:\s*([0-9]+)',Path('/proc/meminfo').read_text(),re.M)[1]),
 'root_fs':version(observed(['findmnt','-n','-o','FSTYPE','--target','/'])),
 'packages':packages,'modules':modules,'virtual_host_ports':sorted(p for p in ports if 0<p<65536),
 'apache_modules':[n for n in ('mpm_prefork','mpm_event','mpm_worker','php','proxy_fcgi','rewrite','ssl')
                   if re.search(r'(?m)^\s*'+n+r'_module\b',loaded)]}))
"""


def capture_profile(guest):
    result=json.loads(guest.ssh('python3 -c '+shlex.quote(PROFILE_SCRIPT)).stdout)
    if result.get('os')!='debian' or result.get('os_version')!='12' or not result.get('modules',{}).get('framework'):
        raise ValueError('The guest could not establish the requested FreePBX 17 / Debian 12 profile.')
    if not result['modules']['framework'].startswith('17.'):
        raise ValueError('Qualification requires FreePBX Framework 17.')
    return result


def new_transaction(before,after):
    added=set(after)-set(before)
    if len(added)!=1:
        raise ValueError('Expected one new installer transaction for this qualification run.')
    return added.pop()


def new_committed_transaction(before, after):
    transaction=new_transaction(before,after)
    state=after[transaction]
    if (not re.fullmatch(r'transaction-[0-9a-f]{24}',transaction) or not isinstance(state,list)
            or len(state)!=2 or state[0]!='committed'):
        raise ValueError('The measured installation did not produce a new committed transaction.')
    return transaction


JOURNAL_SCAN = """import json,pathlib
root=pathlib.Path('/var/lib/sls-mass-notify-installer')
def scan():
    rows={}
    for journal in root.glob('transaction-*/transaction.json'):
        state=json.loads(journal.read_bytes())
        rows[journal.parent.name]=[state['phase'],state.get('stage')]
    return rows
"""


def journal_state(guest):
    return json.loads(guest.ssh('python3 -c '+shlex.quote(JOURNAL_SCAN+'print(json.dumps(scan()))')).stdout)


INSTALLER_PROCESS = """
from pathlib import Path
def process_identity(pid):
    fields=Path('/proc',str(pid),'stat').read_bytes().rsplit(b')',1)[1].split()
    return fields[0],int(fields[19])

def installer_exited(identity):
    if identity is None:
        return False
    pid,started=identity
    try:
        state,current=process_identity(pid)
    except (FileNotFoundError,ProcessLookupError):
        return True
    return current!=started or state in (b'Z',b'X')
"""


def wait_boundary(guest, before, phase, stage, transaction=None, *, installer=None):
    # Guest-only observation. The release, installer and transaction files are
    # never instrumented. Fail if the targeted boundary has already passed.
    program=JOURNAL_SCAN+INSTALLER_PROCESS+"""
import re,sys,time
before,phase,stage,target,installer=json.loads(sys.argv[1])
deadline=time.monotonic()+900
while time.monotonic()<deadline:
    # Read the journal after checking exit so a final durable write wins.
    exited=installer_exited(installer)
    rows=scan()
    names=set(rows)-set(before) if target is None else ({target} & set(rows))
    if len(names)>1:raise SystemExit('Concurrent guest transactions')
    for name in names:
        if not re.fullmatch('transaction-[0-9a-f]{24}',name):raise SystemExit('Unexpected transaction name')
        current,step=rows[name]
        if (phase is None or current==phase) and (stage is None or stage==step):
            print(name)
            raise SystemExit(0)
        if current in ('committed','abandoned','rolled_back','recovery_failed'):raise SystemExit('Missed target boundary')
    if exited:raise SystemExit('Installer exited before the requested boundary')
    time.sleep(.02)
raise SystemExit('Guest boundary was never observed')
"""
    args=json.dumps([list(before),phase,stage,transaction,installer])
    return guest.ssh('python3 -c '+shlex.quote(program)+' '+shlex.quote(args),timeout=920).stdout.strip()


def start_installer(guest, arguments=''):
    command=installation_command(arguments)
    program=(INSTALLER_PROCESS+
        "import json,pathlib,subprocess\n"
        "with open('/root/sls-test-install.log','ab') as log:\n"
        " p=subprocess.Popen(['/bin/bash','-c',"+repr(command)+"],stdin=subprocess.DEVNULL,"
        "stdout=log,stderr=subprocess.STDOUT,start_new_session=True)\n"
        "pathlib.Path('/root/sls-test-install.pid').write_text(str(p.pid))\n"
        "print(json.dumps([p.pid,process_identity(p.pid)[1]]))")
    return json.loads(guest.ssh('python3 -c '+shlex.quote(program)).stdout)


def power_cycle(guest):
    command='cat /proc/sys/kernel/random/boot_id'
    before=guest.ssh(command).stdout.strip()
    guest.stop(abrupt=True)
    guest.start()
    after=guest.ssh(command).stdout.strip()
    if not before or before==after:
        raise RuntimeError('Guest boot identity did not change after abrupt power loss.')


STAGING_SCAN = """
import pathlib
def workspaces():
    return {str(d) for root in ('/tmp','/var/tmp','/var/spool/sls-mass-notify-installer-tmp')
            for d in pathlib.Path(root).glob('sls-mass-notify-download.*')}
"""


def package_staging_interruption(guest):
    # For an offline carrier this exercises the private copy and authentication
    # interval. The same workspace is also used by the HTTPS downloader.
    before=journal_state(guest)
    workspace_set=json.loads(guest.ssh('python3 -c '+shlex.quote(STAGING_SCAN+'print(__import__("json").dumps(sorted(workspaces())))')).stdout)
    installer=start_installer(guest)
    probe=STAGING_SCAN+JOURNAL_SCAN+INSTALLER_PROCESS+"""
import sys,time
journals,original,installer=json.loads(sys.argv[1])
deadline=time.monotonic()+600
while time.monotonic()<deadline:
    exited=installer_exited(installer)
    if scan()!=journals:raise SystemExit('Missed the pretransaction boundary')
    if any((pathlib.Path(p)/'package.tgz').is_file() for p in workspaces()-set(original)):break
    if exited:raise SystemExit('Installer exited before package staging')
    time.sleep(.02)
else:raise SystemExit('No new staged package observed')
"""
    guest.ssh('python3 -c '+shlex.quote(probe)+' '+shlex.quote(json.dumps([before,workspace_set,installer])),timeout=620)
    power_cycle(guest)
    if journal_state(guest)!=before:
        raise RuntimeError('A transaction changed before the package-staging interruption')


def wait_for_root_maintenance(guest,transaction):
    probe=JOURNAL_SCAN+"""
import subprocess,sys,time
name=sys.argv[1]
deadline=time.monotonic()+180
while time.monotonic()<deadline:
    if scan().get(name)!=['mutating','runtime integration']:raise SystemExit('Missed the cron integration boundary')
    table=subprocess.run(['crontab','-u','root','-l'],capture_output=True,timeout=3)
    rows=table.stdout.splitlines()
    maintenance=b'* * * * * /usr/bin/python3 -I /usr/local/bin/sls_mass_notify/sls_cron_runner.py maintenance >/dev/null 2>&1'
    update=b'17 * * * * /usr/bin/python3 -I /usr/local/bin/sls_mass_notify/sls_cron_runner.py update >/dev/null 2>&1'
    if table.returncode==0 and rows.count(maintenance)==rows.count(update)==1:break
    time.sleep(.02)
else:raise SystemExit('Exact root maintenance entries were never observed')
"""
    guest.ssh('python3 -c '+shlex.quote(probe)+' '+shlex.quote(transaction),timeout=200)


def exercise_interruption(guest,name):
    before=journal_state(guest)
    phase,stage=CRASH_STAGES.get(name,('mutating',None))
    installer=start_installer(guest)
    transaction=wait_boundary(guest,before,phase,stage,installer=installer)
    if name=='cron-power-loss':
        wait_for_root_maintenance(guest,transaction)
    if name not in CRASH_STAGES:
        # A pidfd stays attached to the observed installer through exit and
        # reaping. kill -0 can also succeed for zombies and recycled PIDs.
        program = INSTALLER_PROCESS+"""import json,os,select,signal,sys
identity=json.loads(sys.argv[2])
fd=os.pidfd_open(identity[0])
if installer_exited(identity):raise SystemExit('Original installer already exited')
wait=select.poll()
wait.register(fd,select.POLLIN)
signal.pidfd_send_signal(fd,{'term':signal.SIGTERM,'int':signal.SIGINT,'hup':signal.SIGHUP}[sys.argv[1]])
if not wait.poll(900000): raise SystemExit('Interrupted installer failed to exit')
"""
        guest.ssh(shlex.join(['python3','-c',program,name,json.dumps(installer)]),timeout=910)
        if journal_state(guest).get(transaction,[None])[0]!='rolled_back':
            raise RuntimeError('The signalled installation left its original transaction unresolved.')
        return transaction
    power_cycle(guest)
    after=journal_state(guest)
    if new_transaction(before,after)!=transaction:raise RuntimeError('Interrupted journal identity changed')
    actual_phase,actual_stage=after[transaction]
    if phase is not None and actual_phase!=phase or stage is not None and actual_stage!=stage:
        raise RuntimeError('Power interruption missed the requested boundary')
    if actual_phase in ('preparing','committed'): return transaction
    blocked=guest.ssh(installation_command(),timeout=300,check=False)
    if blocked.returncode!=3:raise RuntimeError('Interrupted journal failed to block a new installation')
    arguments='--recover /var/lib/sls-mass-notify-installer/'+transaction
    if name=='recovery-power-loss':
        recovery=start_installer(guest,arguments)
        wait_boundary(guest,before,'recovering',None,transaction,installer=recovery)
        power_cycle(guest)
        if journal_state(guest).get(transaction,[None])[0]!='recovering':
            raise RuntimeError('Guest did not power off during recovery')
    guest.ssh(installation_command(arguments),timeout=1800)
    if journal_state(guest).get(transaction,[None])[0]!='rolled_back':
        raise RuntimeError('Interrupted installation did not recover to the prior state')
    return transaction


def verified_interrupted_outcome(guest, name, transaction):
    expected = {'preparation-power-loss':'abandoned', 'commit-power-loss':'committed'}.get(name, 'rolled_back')
    actual = journal_state(guest).get(transaction, [None])[0]
    if actual != expected:
        raise RuntimeError('A subsequent installation did not preserve the expected interrupted transaction outcome.')
    return actual


def scenario(guest,bundle,name,baseline,environment,release_identity):
    guest.start();profile=capture_profile(guest);guest.copy(bundle)
    # The prepared image must include Debian dependencies and a sanitized local
    # PBX. No carrier, provider, mail or production network is reachable here.
    installed=guest.ssh("python3 -c 'import pathlib,xml.etree.ElementTree as E;p=pathlib.Path(\"/var/www/html/admin/modules/slsmassnotifyserver/module.xml\");print(E.fromstring(p.read_bytes()).findtext(\"version\") if p.exists() else \"fresh\")'").stdout.strip()
    if installed!=baseline:raise RuntimeError('VM baseline mismatch: expected '+baseline+', observed '+installed)
    # Bundle path names are fixed and shell-quoted. No credentials are copied.
    packages=list(bundle.glob('slsmassnotifyserver-*.tgz'))
    if len(packages)!=1:raise RuntimeError('Provide exactly one signed candidate package.')
    values={key:(value.replace(str(bundle),'/root/sls-qualification-bundle',1)
                 if value.startswith(str(bundle)+'/') else value)
            for key,value in environment.items()}
    dashboards=list((bundle/'upstream').glob('dashboard-*.tgz.gpg'))
    if dashboards:
        versions=[path.name[len('dashboard-'):-8] for path in dashboards]
        values['SLS_MASS_NOTIFY_BOOTSTRAP_DASHBOARD_VERSION']=max(versions,key=lambda item:tuple(map(int,item.split('.'))))
    previous=bundle/'previous'
    if previous.exists():
        old=list(previous.glob('slsmassnotifyserver-*.tgz'))
        if len(old)!=1:raise RuntimeError('Provide one signed previous release.')
        values.update({'SLS_MASS_NOTIFY_PREVIOUS_TGZ':'/root/sls-qualification-bundle/previous/'+old[0].name,
            'SLS_MASS_NOTIFY_PREVIOUS_MANIFEST':'/root/sls-qualification-bundle/previous/release-manifest.json',
            'SLS_MASS_NOTIFY_PREVIOUS_MANIFEST_SIGNATURE':'/root/sls-qualification-bundle/previous/release-manifest.sig'})
    script='\n'.join('export '+key+'='+shlex.quote(value) for key,value in values.items())+'\n'
    guest.ssh('umask 077; printf %s '+shlex.quote(script)+' > /root/sls-qualification-environment')
    guest.ssh("python3 - <<'PY'\nimport hashlib,pathlib\np=pathlib.Path('/var/lib/asterisk/SLS_Mass_Notifications_Plugin')\nrows={}\nfor name in ('mass-notifications.config','mass-notifications.pending.config'):\n f=p/name\n if f.exists():rows[name]=hashlib.sha256(f.read_bytes()).hexdigest()\nimport json;pathlib.Path('/root/sls-config-before.json').write_text(json.dumps(rows))\nPY")
    if name=='inactive-cron':guest.ssh('systemctl stop cron')
    if name=='missing-dashboard':
        if baseline!='fresh':raise RuntimeError('Absent Dashboard scenario needs a fresh sanitized FreePBX image.')
        guest.ssh('mv /var/www/html/admin/modules/dashboard /root/dashboard-before-fixture')
    interrupted = None
    if name=='package-staging-power-loss':
        package_staging_interruption(guest)
    elif name in ('term','int','hup') or name in CRASH_STAGES:
        interrupted = exercise_interruption(guest,name)
    pre_install_journals=journal_state(guest)
    started=time.monotonic()
    meter=Path(__file__).with_name('measure_installer_vm.py').read_text()
    result=guest.ssh('python3 -c '+shlex.quote(meter)+' '+shlex.quote(installation_command()),timeout=3600,check=False)
    install_seconds=round(time.monotonic()-started,3)
    if result.returncode:raise RuntimeError('Installer failed in '+name+': '+result.stdout+result.stderr)
    committed=new_committed_transaction(pre_install_journals,journal_state(guest))
    metrics=public_metrics(guest.ssh('cat /root/sls-qualification-metrics.json').stdout)
    guest.ssh('/usr/sbin/runuser -u asterisk -- /usr/sbin/fwconsole reload',timeout=180)
    if name=='repair':
        exercise_queued_repair(guest)
    guest.ssh("python3 - <<'PY'\nimport hashlib,json,pathlib\np=pathlib.Path('/var/lib/asterisk/SLS_Mass_Notifications_Plugin')\nfor name,digest in json.loads(pathlib.Path('/root/sls-config-before.json').read_text()).items():\n assert hashlib.sha256((p/name).read_bytes()).hexdigest()==digest,'Protected settings changed: '+name\nPY")
    doctor=guest.ssh('/usr/bin/python3 -I /usr/local/bin/sls_mass_notify/sls_install_doctor.py --json',timeout=60)
    health=checked_doctor(doctor.stdout,release_identity)
    if name in ('uninstall','purge'):
        removal=('SLS_MASS_NOTIFY_PURGE_CONFIG=1 ' if name=='purge' else '')+'bash /usr/local/bin/sls_mass_notify/sls_mass_notify_uninstall.sh'
        removed=guest.ssh(removal,timeout=1800,check=False)
        if removed.returncode: raise RuntimeError('The included local uninstaller failed.')
        guest.ssh('test ! -e /var/www/html/admin/modules/slsmassnotifyserver && test ! -e /usr/local/bin/sls_mass_notify')
        guest.ssh('/usr/sbin/runuser -u asterisk -- /usr/sbin/fwconsole reload',timeout=180)
        if name=='uninstall':
            guest.ssh("python3 - <<'PY'\nimport hashlib,json,pathlib\np=pathlib.Path('/var/lib/asterisk/SLS_Mass_Notifications_Plugin')\nfor name,digest in json.loads(pathlib.Path('/root/sls-config-before.json').read_text()).items():\n assert hashlib.sha256((p/name).read_bytes()).hexdigest()==digest\nPY")
        else: guest.ssh('test ! -e /var/lib/asterisk/SLS_Mass_Notifications_Plugin')
    return {'scenario':name,'baseline':baseline,'ok':True,'environment':profile,'installer_elapsed_seconds':install_seconds,'installer_resources':metrics,
            'committed_transaction':committed,'verified_release':release_identity,
            **({'interrupted_transaction_outcome': verified_interrupted_outcome(guest,name,interrupted)} if interrupted else {}),
            **({'repair':'maintenance_queue_completed'} if name=='repair' else {}),
            'doctor':{'ok':True,'checks':[{'code':row['code'],'ok':True} for row in health['checks']]}}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image',type=Path,required=True);parser.add_argument('--image-sha256',required=True)
    parser.add_argument('--bundle',type=Path,required=True)
    parser.add_argument('--baseline', choices=(
        'fresh', '0.1.4-beta', '0.1.5-beta', '0.1.6-beta', '0.1.7-beta',
        '0.1.8-beta', '0.1.9-beta', '0.2.0-beta', '0.2.1-beta', '0.2.2-beta',
        '0.2.3-beta', '0.2.4-beta', '0.2.5-beta'), required=True)
    parser.add_argument('--scenarios',nargs='+',choices=SCENARIOS,default=list(SCENARIOS))
    parser.add_argument('--report',type=Path,required=True)
    parser.add_argument('--allow-disposable-vm',action='store_true')
    args=parser.parse_args()
    if not args.allow_disposable_vm:parser.error('Explicit --allow-disposable-vm is required; this tool is never a production PBX test.')
    if not re.fullmatch(r'[a-f0-9]{64}',args.image_sha256):parser.error('Use an independently reviewed SHA-256 for the sanitized qcow2 image.')
    results=[]
    args.report=args.report.absolute()
    evidence=args.report.parent/(args.report.stem+'-evidence')
    parent=args.report.parent.lstat()
    if (not stat.S_ISDIR(parent.st_mode) or args.report.parent.resolve()!=args.report.parent
            or parent.st_uid not in {0,os.geteuid()}
            or (parent.st_mode&0o022 and not (parent.st_uid==0 and parent.st_mode&stat.S_ISVTX))):
        raise SystemExit('Qualification report needs a trusted canonical parent directory.')
    evidence.mkdir(mode=0o700,exist_ok=True)
    info=evidence.lstat()
    if (not stat.S_ISDIR(info.st_mode) or evidence.resolve()!=evidence
            or info.st_uid!=os.geteuid() or info.st_mode&0o077):
        raise SystemExit('Qualification evidence directory is unsafe; existing files were not adopted.')
    release_identity=None
    def save():
        record={'schema':2,'requested_scenarios':args.scenarios,'image_sha256':args.image_sha256,
                'release':release_identity,'results':results,'evidence_directory':str(evidence)}
        try:
            before=args.report.lstat()
        except FileNotFoundError: before=None
        if before is not None and (not stat.S_ISREG(before.st_mode) or before.st_nlink!=1
                or before.st_uid!=os.geteuid() or before.st_mode&0o077 or before.st_size>2097152):
            raise RuntimeError('Existing qualification report is unsafe; no replacement was made.')
        descriptor,temporary=tempfile.mkstemp(prefix='.'+args.report.name+'.',dir=args.report.parent)
        try:
            with os.fdopen(descriptor,'w') as output:
                output.write(json.dumps(record,indent=2)+'\n');output.flush();os.fsync(output.fileno())
            current=args.report.lstat() if args.report.exists() or args.report.is_symlink() else None
            if ((before is None)!=(current is None) or (before is not None
                    and (before.st_dev,before.st_ino)!=(current.st_dev,current.st_ino))):
                raise RuntimeError('Qualification report changed during replacement.')
            os.replace(temporary,args.report)
            directory=os.open(args.report.parent,os.O_DIRECTORY|os.O_NOFOLLOW|os.O_RDONLY)
            try:os.fsync(directory)
            finally:os.close(directory)
        finally:
            try:os.unlink(temporary)
            except FileNotFoundError:pass
    save()
    try:
        with args.image.open('rb') as stream:
            if hashlib.file_digest(stream,'sha256').hexdigest()!=args.image_sha256:
                raise RuntimeError('VM image digest differs from reviewed evidence.')
        for utility in ('qemu-img','qemu-system-x86_64','virt-customize','ssh','scp','ssh-keygen'):
            if shutil.which(utility) is None:raise RuntimeError('Disposable VM controller requires '+utility)
        spec=importlib.util.spec_from_file_location('offline_validation',Path(__file__).with_name('prepare_offline_install.py'))
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);module.validate(args.bundle.absolute())
        manifest=module.release(args.bundle.absolute())
        release_identity={k:manifest[k] for k in ('version','package_sha256','installer_sha256')}
        environment=module.installer_environment(args.bundle.absolute())
    except Exception as error:
        results.append({'scenario':'prerequisites','baseline':args.baseline,'ok':False,'error_type':type(error).__name__,
                        'detail':'Qualification prerequisites failed; no VM scenario was run.'})
        save();raise SystemExit(1)
    for name in args.scenarios:
        with tempfile.TemporaryDirectory(prefix='sls-freepbx-vm-') as temporary:
            guest=None
            try:
                guest=Guest(args.image.absolute(),Path(temporary),4096)
                results.append(scenario(guest,args.bundle.absolute(),name,args.baseline,environment,release_identity))
            except Exception as error:
                results.append({'scenario':name,'baseline':args.baseline,'ok':False,'error_type':type(error).__name__,
                                'detail':'Qualification failed. Review the classified journal outcomes for this scenario.'})
            finally:
                if guest is not None:
                    if guest.process is not None and guest.process.poll() is None:
                        try:
                            retain_guest_summary(guest,evidence,name)
                        except Exception: pass
                    try:guest.stop()
                    except Exception as error:
                        results.append({'scenario':name+'-cleanup','baseline':args.baseline,'ok':False,
                                        'error_type':type(error).__name__,'detail':'The disposable guest could not be stopped cleanly.'})
                save()
    if any(not row['ok'] for row in results): raise SystemExit(1)



if __name__=='__main__':main()
