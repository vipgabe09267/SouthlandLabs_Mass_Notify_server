#!/usr/bin/python3
"""Read-only SLL installation diagnostics and redacted deployment profile."""
from __future__ import annotations

import argparse
import datetime
from concurrent.futures import ThreadPoolExecutor
import http.client
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import pwd
import re
import selectors
import stat
import subprocess
import sys
import time
import types
import xml.etree.ElementTree as ET
sys.dont_write_bytecode = True


def diagnostic_source(name):
    """Load fixed, stable root source without sibling import/cache searches."""
    if name not in ('sls_php_security', 'sls_web_readiness'):
        raise RuntimeError('Unknown fixed diagnostic helper.')
    path = Path(__file__).absolute().with_name(name + '.py')
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    identity = lambda info: tuple(getattr(info, key) for key in (
        'st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink',
        'st_size', 'st_mtime_ns', 'st_ctime_ns'))
    with os.fdopen(descriptor, 'rb') as source:
        before = os.fstat(source.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_mode & 0o022
                or before.st_nlink != 1 or not 0 < before.st_size <= 262144
                or identity(before) != identity(path.lstat())):
            raise RuntimeError('Diagnostic helper source is unsafe.')
        body = source.read(262145)
        if (len(body) != before.st_size or identity(before) != identity(os.fstat(source.fileno()))
                or identity(before) != identity(path.lstat())):
            raise RuntimeError('Diagnostic helper source changed during inspection.')
    helper = types.ModuleType('_sls_diagnostic_' + name); helper.__file__ = str(path)
    exec(compile(body, str(path), 'exec'), helper.__dict__)
    return helper


php_security = diagnostic_source('sls_php_security').evaluate
web_readiness = diagnostic_source('sls_web_readiness')
freepbx_gui_probe = web_readiness.probe

PROFILE = {'id': 'freepbx17-debian12-amd64', 'freepbx_major': 17,
           'os_id': 'debian', 'os_version': '12', 'python': 'CPython 3.11',
           'architecture': 'amd64', 'web_server': 'Apache 2',
           'layout': 'standard FreePBX paths', 'qualification': 'isolated fixtures; full-PBX VM qualification required'}
REQUIRED_PATHS = ('/etc/freepbx.conf', '/usr/sbin/fwconsole', '/usr/sbin/asterisk',
                  '/var/www/html/admin/modules/framework/module.xml', '/usr/sbin/runuser',
                  '/usr/bin/flock', '/usr/bin/timeout', '/usr/bin/openssl', '/usr/bin/gpg')
RUNTIME = Path('/usr/local/bin/sls_mass_notify')
TRUST_ROOT = Path('/var/lib/sls-mass-notify-trust')
JOURNAL = Path('/var/lib/sls-mass-notify-installer')
DATA = Path('/var/lib/asterisk/SLS_Mass_Notifications_Plugin')
WEB_ROOT = Path('/var/www/html')
PROBE_PROGRAM = WEB_ROOT/'admin/modules/slsmassnotifyserver/LocalWebProbe.php'
PROBE_DIGEST = 'b7a6305a07bd13976054a0caf523e4f5f2cb52f9a6afc16acdfe6fd7137c2a4c'
ROUTE_FAILURES = {'apache_inventory_invalid','apache_inventory_unavailable','apache_hostname_mismatch',
                  'apache_no_qualified_route','apache_rewrite_unqualified'}

PHP_EXTENSIONS = ('pdo_sqlite', 'curl', 'dom', 'mbstring', 'posix', 'openssl', 'sodium')
PHP_FUNCTIONS = ('fsync', 'sodium_crypto_pwhash', 'exec', 'proc_open', 'posix_geteuid', 'posix_getpwnam', 'openssl_encrypt',
                 'openssl_decrypt', 'sodium_crypto_aead_xchacha20poly1305_ietf_encrypt', 'sodium_crypto_pwhash_str', 'sem_get', 'sem_acquire', 'sem_remove')
PHASES = {'preparing', 'prepared', 'mutating', 'recovering', 'recovery_failed', 'committed', 'rolled_back', 'abandoned'}
STAGES = {'initialization', 'hardware admission', 'platform validation', 'release download and validation',
          'publisher and stock approval', 'FreePBX ownership protection',
          'legacy configuration and runtime permissions', 'authenticated prerequisite validation',
          'previous phone collector recovery', 'notification worker coordination',
          'configuration coordination', 'dependency installation', 'timezone validation',
          'protected runtime preparation', 'module activation', 'runtime integration',
          'post-install verification', 'interrupted installation recovery'}


def command(args, timeout=5):
    process = None
    try:
        identity = {}
        if args and args[0] in ('/usr/sbin/asterisk','/usr/bin/php'):
            account = pwd.getpwnam('asterisk')
            if account.pw_uid <= 0 or os.geteuid() not in (0, account.pw_uid):
                return 126, ''
            if os.geteuid() == 0:
                identity = {'user': account.pw_uid, 'group': account.pw_gid,
                            'extra_groups': os.getgrouplist('asterisk', account.pw_gid)}
        process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True, cwd='/',
            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8', 'PYTHONDONTWRITEBYTECODE':'1'}, **identity)
        output = bytearray(); deadline=time.monotonic()+timeout
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while selector.get_map():
                remaining=deadline-time.monotonic()
                if remaining<=0: return 124,''
                for key,unused in selector.select(min(remaining,.2)):
                    block=os.read(key.fd, min(65536,262145-len(output)))
                    if not block: selector.unregister(key.fileobj);continue
                    output.extend(block)
                    if len(output)>262144:return 125,''
        return process.wait(timeout=max(.01,deadline-time.monotonic())),output.decode('utf-8','replace')
    except (OSError, KeyError, subprocess.TimeoutExpired): return 124,''
    finally:
        if process is not None:
            # A child can leave a descendant holding stdout after it exits.
            # Always retire our private process group, including that case.
            try:os.killpg(process.pid,9)
            except ProcessLookupError:pass
            if process.poll() is None:
                process.wait(timeout=2)
            if process.stdout:process.stdout.close()


def bounded(path, limit=65536):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
            raise ValueError('Unsafe or oversized diagnostic input')
        body=stream.read(limit+1);after=os.fstat(stream.fileno())
        if len(body)!=info.st_size or (info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns)!=(after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns):
            raise ValueError('Diagnostic input changed during inspection')
        return body


def capture_apache_authority():
    """Discard raw Apache output inside the bounded root or current-account pipeline."""
    sanitizer = RUNTIME/'sls_apache_probe_inventory.py'
    if not protected(sanitizer):
        return None
    pipeline = ("/usr/sbin/apache2ctl -t -D DUMP_VHOSTS -D DUMP_CONFIG "
                "-C 'LoadModule info_module /usr/lib/apache2/modules/mod_info.so' "
                "| /usr/bin/python3 -I /usr/local/bin/sls_mass_notify/sls_apache_probe_inventory.py")
    status, output = command(['/bin/bash','-o','pipefail','-c',pipeline], 2)
    try:
        value = json.loads(output)
        if (status or not isinstance(value,dict) or set(value) != {'vhosts','config','digest'}
                or not isinstance(value['digest'],str) or not re.fullmatch('[0-9a-f]{64}',value['digest'])
                or any(not isinstance(value[key],str) or len(value[key].encode()) > 65536
                       or '\0' in value[key] for key in ('vhosts','config')) or not value['config']):
            return None
        return value
    except (ValueError,RecursionError):
        return None


def qualified_apache_routes(authority, path, public_host=""):
    if path not in ('/api/sls-mass-notify/','/admin/config.php'):
        raise ValueError('apache_inventory_invalid')
    # The live web tree may be writable by FreePBX. Execute only the already
    # verified bytes, under the service UID. No application bootstrap is loaded.
    program = bounded(PROBE_PROGRAM,65536)
    if not program.startswith(b'<?php\n') or hashlib.sha256(program).hexdigest() != PROBE_DIGEST:
        raise ValueError('apache_inventory_invalid')
    classify = r"""
try {
    $targets=SlsLocalWebProbe::diagnosticTargets($argv[4],$argv[1],$argv[2],$argv[3],$diag);
    if (!$targets) { echo $diag["category"]; exit(1); }
    $rows=[];
    foreach ($targets as $target) {
        $endpoint=parse_url($target["connect_url"]);
        $rows[]=[$endpoint["scheme"],trim($endpoint["host"],"[]"),$endpoint["port"],$target["host"]];
    }
    echo json_encode($rows,JSON_THROW_ON_ERROR);
} catch (\Throwable $e) { echo "apache_inventory_invalid"; exit(1); }"""
    status, raw = command(['/usr/bin/php','-r',program[6:].decode()+classify,
                           authority['vhosts'],authority['config'],path,public_host], 2)
    if status:
        raise ValueError(raw if raw in ROUTE_FAILURES else 'apache_inventory_unavailable')
    return web_readiness.qualified_targets(raw)


def runtime_observation(value, status):
    invalid = {'available':False,'ok':False,'failure_code':'apache_probe_invalid_schema'}
    if not isinstance(value,dict) or value.get('probe') != 'sls_served_php_v1':
        return None
    if (type(value.get('ok')) is not bool or type(value.get('runtime_account_ok')) is not bool
            or not isinstance(value.get('php_version'),str)
            or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:[-+~][A-Za-z0-9.+~:-]{1,64})?',value['php_version'])
            or value.get('php_sapi') not in ('apache2handler','fpm-fcgi','cgi-fcgi','cli-server')
            or not isinstance(value.get('module_version'),str)
            or not re.fullmatch(r'[0-9]{1,4}(?:\.[0-9]{1,4}){2}(?:-beta)?',value['module_version'])):
        return invalid
    missing = []
    for field, keys in (('extensions',PHP_EXTENSIONS),('functions',PHP_FUNCTIONS)):
        items = value.get(field)
        if field=='functions' and isinstance(items,dict) and len(items)!=len(keys):
            # Distinguish a valid older response from a malformed current one.
            omitted={'0.1.9-beta':{'fsync','sodium_crypto_pwhash','sem_get','sem_acquire','sem_remove'},
                     '0.2.0-beta':{'fsync','sodium_crypto_pwhash'}}.get(value['module_version'],set())
            keys=set(keys)-omitted
        if not isinstance(items,dict) or set(items)!=set(keys) or any(type(v) is not bool for v in items.values()):
            return invalid
        missing.extend(k+('_enabled' if field=='functions' else '') for k in keys if not items[k])
    if not value['runtime_account_ok']:
        missing.append('web_runtime_must_run_as_asterisk')
    if len(value['php_version'])>80:
        return invalid
    if tuple(int(part) for part in value['php_version'].split('.')[:2]) < (8,2):
        missing.append('php_8_2_or_newer')
    reported = value.get('missing')
    if not isinstance(reported,list) or any(not isinstance(item,str) for item in reported):
        return invalid
    if not php_security(value['php_version'])['ok']:
        missing.append('php_security_floor')
    if sorted(reported)!=sorted(missing) or value['ok'] is bool(missing) or (status==200)!=value['ok']:
        return invalid
    return {'available':True, **{key:value[key] for key in
            ('ok','module_version','php_version','php_sapi','runtime_account_ok','extensions','functions')}}


def served_php_probe(targets,timeout=4):
    deadline=time.monotonic()+timeout
    healthy = failure = None
    versions = set()
    invalid = False
    for scheme,address,port,host in targets:
        if address not in ('127.0.0.1','::1') or scheme not in ('http','https') or type(port) is not int or not 1<=port<=65535:continue
        if not isinstance(host,str) or not re.fullmatch(r'(?=.{1,253}$)[a-z0-9.-]+',host):continue
        if time.monotonic()>=deadline:break
        try:
            status,raw=web_readiness.read_response(scheme,address,port,host,
                '/api/sls-mass-notify/?sls_installer_runtime=1','application/json',deadline,8192,(200,503))
            if status not in (200,503) or len(raw)>8192:continue
            observation = runtime_observation(json.loads(raw),status)
            if observation is None:continue
            if observation.get('failure_code'):
                invalid=True
                continue
            versions.add(observation['module_version'])
            if observation['ok']:
                healthy=observation
            else:
                failure=observation
        except (OSError,ValueError,RecursionError,http.client.HTTPException):
            continue
    if len(versions)>1:
        return {'available':True,'ok':False,'failure_code':'served_php_conflicting_versions','conflicting':True}
    if failure:
        return {**failure,'failure_code':'apache_probe_runtime_failed','conflicting':bool(healthy)}
    if invalid:
        return {'available':False,'ok':False,'failure_code':'apache_probe_invalid_schema','conflicting':bool(healthy)}
    return healthy if healthy and time.monotonic()<deadline else {'available':False,'ok':False,'failure_code':'served_php_probe_unavailable'}


class _CollectorObservation(dict):
    """Keep the age reference private; only ordinary health fields serialize."""
    def __init__(self, value, observed_at):
        super().__init__(value)
        self._observed_at = observed_at


def collector_probe(*, budget='quick'):
    probe_timeouts(budget)
    helper=RUNTIME/'sls_phone_events.py'
    if not protected(helper):return {'ok':False,'failure_code':'phone_collector_helper_unsafe_or_missing'}
    try:account=pwd.getpwnam('asterisk')
    except KeyError:return {'ok':False,'failure_code':'phone_collector_runtime_account_missing'}
    if account.pw_uid<=0 or os.geteuid() not in (0,account.pw_uid):return {'ok':False,'failure_code':'phone_collector_web_uid_mismatch'}
    args=['/usr/bin/python3','-I',str(helper),'--health']
    if os.geteuid()==0:args=['/usr/bin/env','-u','GITHUB_TOKEN','-u','GH_TOKEN','-u','SLS_MASS_NOTIFY_GITHUB_TOKEN','/usr/sbin/runuser','-u','asterisk','--']+args
    # The root CLI already permits bounded deeper prerequisites. Allow native
    # startup/PAM contention here as well; the web report remains a short probe.
    started=time.monotonic()
    status,raw=command(args,15 if budget=='deep' else 2)
    observed_at=time.monotonic()
    elapsed=observed_at-started
    try:
        value=json.loads(raw)
        if not isinstance(value,dict):raise ValueError()
        if value.get('ok') is True and value.get('connected') is True and status==0:
            age=value.get('heartbeat_age_seconds')
            if type(age) not in (int,float) or not math.isfinite(age) or not 0<=age<=15:raise ValueError()
            # Charge the complete probe transit conservatively. A larger CLI
            # deadline must never make an old heartbeat appear current.
            if not math.isfinite(elapsed) or elapsed<0:raise ValueError()
            age+=elapsed
            if age>15:return {'ok':False,'connected':False,'failure_code':'phone_event_collector_stale'}
            counts={key:value.get(key) for key in ('active_batches','reserved_contacts')}
            if any(type(count) is not int or not 0<=count<=100000 for count in counts.values()):raise ValueError()
            return _CollectorObservation({'ok':True,'connected':True,'heartbeat_age_seconds':age,**counts},observed_at)
        code=value.get('failure_code')
        if status==1 and value.get('ok') is False and isinstance(code,str) and re.fullmatch(r'phone_[a-z_]{1,64}',code):return {'ok':False,'connected':False,'failure_code':code}
    except (ValueError,TypeError):pass
    return {'ok':False,'failure_code':'phone_collector_probe_timeout' if status in (124,137) else 'phone_collector_health_invalid'}


TRUST_DIAGNOSTIC=r'''
import json,pathlib,sys,types
sys.dont_write_bytecode=True
runtime,root,webroot=map(pathlib.Path,sys.argv[1:])
stage='saved_inventory'
try:
    loader=types.ModuleType('sls_doctor_trust');loader.__file__=str(runtime/'sls_module_trust.py')
    exec(compile((runtime/'sls_module_trust.py').read_bytes(),loader.__file__,'exec'),loader.__dict__)
    inventory,generation=loader.load(root,'slsmassnotifyserver')
    stage='publisher_manifest'
    publisher=types.ModuleType('sls_doctor_publisher');publisher.__file__=str(runtime/'sls_release_trust.py')
    exec(compile(loader.read(runtime/'sls_release_trust.py',262144,protected=True),publisher.__file__,'exec'),publisher.__dict__)
    manifest=publisher.authenticate_manifest(loader.publisher_manifest(inventory,generation),loader.read(generation/'release-manifest.sig',64,protected=True),loader.PUBLIC_KEY,root)
    version=inventory['version']
    if manifest.get('version')!=version or manifest.get('tag') not in (('v'+version,'slsmassnotifyserver-'+version)+(('V0.1.9-beta','release-0.1.9-beta') if version=='0.1.9-beta' else ())) or manifest.get('package')!='slsmassnotifyserver-'+version+'.tgz' or manifest.get('package_sha256')!=inventory['source']['archive_sha256']:raise ValueError()
    stage='installed_module'
    loader.check(root,'slsmassnotifyserver',webroot)
    stock={}
    for module in ('framework','dashboard'):
        try:loader.check(root,module,webroot);stock[module]=True
        except Exception:stock[module]=False
    print(json.dumps({'ok':all(stock.values()),'publisher_authenticated':True,'installed_inventory_matches':True,'stock_inventories':stock,
       'version':version,'package':manifest['package'],'package_sha256':manifest['package_sha256'],'installer_sha256':manifest.get('installer_sha256'),'inventory_sha256':generation.name.rsplit('-',1)[1]}))
except Exception:
    print(json.dumps({'ok':False,'failure_code':'release_trust_or_inventory_invalid','stage':stage}));sys.exit(1)
'''


def probe_timeouts(budget):
    """Keep the web report short; root CLI allows the full storage deadline."""
    if budget == 'quick':
        return 5, 5
    if budget == 'deep' and os.geteuid() == 0:
        # The first inventory scan after a reboot can spend over 15 seconds
        # reading the signed module, Framework and Dashboard files from disk.
        return 30, 18
    raise ValueError('Unknown or unauthorized diagnostic budget')


def release_probe(*, budget='quick'):
    trust_timeout, _ = probe_timeouts(budget)
    if os.geteuid()!=0:return {'ok':False,'root_required':True,'failure_code':'release_trust_root_inspection_required'}
    if not all(protected(RUNTIME/name) for name in ('sls_module_trust.py','sls_release_trust.py')):return {'ok':False,'failure_code':'release_trust_helper_unsafe_or_missing'}
    status,raw=command(['/usr/bin/python3','-I','-c',TRUST_DIAGNOSTIC,str(RUNTIME),str(TRUST_ROOT),str(WEB_ROOT)],trust_timeout)
    try:
        value=json.loads(raw)
        if not isinstance(value,dict) or type(value.get('ok')) is not bool:raise ValueError()
        if (status == 1 and value['ok'] is False and value.get('failure_code') == 'release_trust_or_inventory_invalid'
                and value.get('stage') in ('saved_inventory','publisher_manifest','installed_module')):
            return {'ok':False,'failure_code':value['failure_code'],'stage':value['stage']}
        if status==0 and value.get('publisher_authenticated') is True and value.get('installed_inventory_matches') is True:
            if not isinstance(value.get('version'),str) or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:-beta)?',value['version']):raise ValueError()
            if value.get('package')!='slsmassnotifyserver-'+value['version']+'.tgz':raise ValueError()
            if any(not isinstance(value.get(key),str) or not re.fullmatch('[a-f0-9]{64}',value[key]) for key in ('package_sha256','installer_sha256','inventory_sha256')):raise ValueError()
            stock=value.get('stock_inventories')
            if not isinstance(stock,dict) or set(stock)!={'framework','dashboard'} or any(type(v) is not bool for v in stock.values()) or value['ok']!=all(stock.values()):raise ValueError()
            return {key:value[key] for key in ('ok','publisher_authenticated','installed_inventory_matches','stock_inventories','version','package','package_sha256','installer_sha256','inventory_sha256')}
    except (ValueError,TypeError):pass
    return {'ok':False,'failure_code':'release_trust_probe_timeout' if status in (124,137) else 'release_trust_or_inventory_invalid'}


def qualified_web_check(path, observer, public_host):
    def failed(code):
        return {'available':False,'ok':False,'failure_code':code}
    before = capture_apache_authority()
    if before is None:
        return failed('apache_inventory_unavailable')
    try:
        routes = qualified_apache_routes(before,path,public_host)
    except (ValueError,OSError,RecursionError) as error:
        return failed(str(error) if str(error) in ROUTE_FAILURES else 'apache_inventory_invalid')
    result = observer(routes)
    after = capture_apache_authority()
    if after is None or before['digest'] != after['digest']:
        return failed('apache_inventory_changed')
    return result


def served_php_local(public_host=''):
    return qualified_web_check('/api/sls-mass-notify/',served_php_probe,public_host)


def freepbx_gui_local(public_host=''):
    return qualified_web_check('/admin/config.php',freepbx_gui_probe,public_host)


def resource_probe(desktops,phones,profile=None,*,budget='quick'):
    # Installed health measures ongoing operation. The authenticated installer
    # separately admits its download, replacement and recovery workspaces.
    _, resource_timeout = probe_timeouts(budget)
    helper=RUNTIME/'sls_resource_capacity.py'
    if not protected(helper):return {'ok':False,'failure_code':'resource_helper_unsafe_or_missing'}
    arguments=['/usr/bin/python3','-I',str(helper),'--check','--mode','runtime',
               '--desktop-limit',str(desktops),'--phone-limit',str(phones)]
    config=DATA/'mass-notifications.config'
    if config.exists() or config.is_symlink():arguments.extend(('--config',str(config)))
    if profile is not None:arguments.extend(('--profile',profile))
    # A root walk can hide traversal failures in the actual PBX/web account.
    # The helper is already protected; measure it with the runtime identity.
    if os.geteuid()==0:arguments=['/usr/sbin/runuser','-u','asterisk','--',*arguments]
    status,output=command(arguments,resource_timeout)
    try:
        value=json.loads(output)
        if status == 3 and isinstance(value,dict) and value.get('schema') == 1:
            errors=value.get('errors')
            if isinstance(errors,list) and len(errors)==1 and isinstance(errors[0],dict):
                reason=errors[0].get('code')
                if reason in ('runtime_bytecode_unreadable','storage_directory_unreadable','storage_scan_timeout'):
                    return {'ok':False,'failure_code':reason}
        if not isinstance(value,dict) or value.get('schema')!=1 or not isinstance(value.get('resource_checks'),dict):raise ValueError()
        result={key:value.get(key) for key in ('schema','deployment_profile','requested_limit','requested_phone_limit','eligible_limit','eligible_phone_limit','requirements','resource_checks')}
        return {'ok':status==0,'allocation':result}
    except (ValueError,TypeError):return {'ok':False,'failure_code':'resource_probe_timeout' if status in (124,137) else 'resource_probe_invalid'}


def installation_state():
    unfinished=[];latest=None;unsafe=False;root_required=False
    try:
        if JOURNAL.exists():
            with os.scandir(JOURNAL) as iterator:
                names=[]
                for entry in iterator:
                    if len(names)>=100:raise ValueError('Journal entry limit')
                    names.append(entry.name)
            for name in names:
                if not re.fullmatch(r'transaction-[0-9a-f]{24}',name):raise ValueError('Unknown evidence')
                path=JOURNAL/name/'transaction.json'
                if not protected(path):raise ValueError('Unsafe evidence')
                value=json.loads(bounded(path))
                if not isinstance(value,dict):raise ValueError('Invalid evidence')
                phase=value.get('phase');updated=value.get('updated_at')
                if value.get('schema')!=1 or phase not in PHASES or type(updated) is not int or not 0<=updated<=time.time()+300:raise ValueError('Invalid evidence')
                row={'transaction_id':name,'phase':phase,'updated_at':updated}
                stage=value.get('stage');stage_at=value.get('stage_at')
                if stage is not None:
                    if not isinstance(stage,str) or stage not in STAGES or type(stage_at) is not int or not 0<=stage_at<=updated:raise ValueError('Invalid stage')
                    row.update(stage=stage,stage_at=stage_at)
                if latest is None or updated>latest['updated_at']:latest=row
                if phase not in ('committed','rolled_back','abandoned'):unfinished.append(row)
    except PermissionError:root_required=True
    except (OSError,ValueError,TypeError):unsafe=True
    failure=None;path=DATA/'install-failure.json'
    try:
        meta=path.lstat();account=pwd.getpwnam('asterisk')
        if meta.st_uid not in (0,account.pw_uid) or meta.st_mode&0o022:raise ValueError('Unsafe failure')
        value=json.loads(bounded(path))
        if not isinstance(value,dict):raise ValueError('Invalid failure')
        stage=value.get('stage');category=value.get('error_category');failed_at=value.get('failed_at')
        if not isinstance(stage,str) or stage not in STAGES or not isinstance(category,str) or not re.fullmatch('[a-z][a-z0-9_]{0,63}',category):raise ValueError('Invalid failure')
        moment=datetime.datetime.fromisoformat(failed_at)
        if moment.tzinfo is None or moment.timestamp()>time.time()+300:raise ValueError('Invalid failure time')
        failure={'stage':stage,'error_category':category,'failed_at':moment.astimezone(datetime.timezone.utc).isoformat(),'historical_only':True}
        if latest and latest['phase']=='committed' and latest['updated_at']>=moment.timestamp():failure['superseded_by_commit']=True
        else:failure['superseded_by_commit']=False
    except FileNotFoundError:pass
    except (OSError,ValueError,TypeError,KeyError):failure={'unavailable':True}
    repair = None
    if os.path.lexists(DATA / 'freepbx-restore-pending.json'):
        repair = 'queued' if os.path.lexists(DATA / 'repair.request') else 'pending'
    return {'ok':not unfinished and not unsafe and not repair,'restore_repair':repair,'unfinished':unfinished,'unsafe_evidence':unsafe,'root_required':root_required,'latest_transaction':latest,'last_failure':failure}


def module_version(path, rawname):
    class NoDocumentTypes(ET.TreeBuilder):
        def doctype(self, name, public_id, system_id):
            raise ValueError('Unsupported module XML declarations')
    try:
        body=bounded(path,1048576)
        if b'<!DOCTYPE' in body.upper() or b'<!ENTITY' in body.upper(): return None
        root=ET.fromstring(body, parser=ET.XMLParser(target=NoDocumentTypes()))
        value=root.findtext('version','')
        return value if root.findtext('rawname')==rawname and re.fullmatch(r'[0-9]+(?:\.[0-9]+){1,4}(?:-beta)?',value) else None
    except (OSError, ValueError, ET.ParseError): return None


def protected(path):
    try:
        for item in (path,*path.parents):
            info=item.lstat()
            expected=stat.S_ISREG if item==path else stat.S_ISDIR
            if not expected(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022: return False
        return path.stat().st_nlink==1
    except OSError: return False


def report(desktops=25, phones=25, profile=None, *, budget='quick', public_host=''):
    probe_timeouts(budget)
    checks=[]
    def add(code,ok,observed,fix,severity='error'):
        checks.append({'code':code,'ok':bool(ok),'observed':observed,'remedy':None if ok else fix,'severity':severity})
    try:
        release_path=Path('/etc/os-release')
        if release_path.is_symlink() and release_path.resolve()==Path('/usr/lib/os-release'): release_path=Path('/usr/lib/os-release')
        text=bounded(release_path).decode()
        release=dict(re.findall(r'^([A-Z_]+)=["\']?([^\n"\']*)',text,re.M))
    except (OSError,ValueError): release={}
    add('supported_os',release.get('ID')=='debian' and release.get('VERSION_ID')=='12',
        {'id':release.get('ID'),'version':release.get('VERSION_ID')},
        'Use the qualified Debian 12 profile, or supply a separately tested platform adapter. Do not force installation.')
    add('python_abi',sys.implementation.name=='cpython' and sys.version_info[:2]==(3,11) and platform.machine()=='x86_64',
        {'implementation':sys.implementation.name,'version':platform.python_version(),'architecture':platform.machine()},
        'Use CPython 3.11 on amd64, or qualify a compatible hash-locked wheel catalogue before installation.')
    version=module_version(Path('/var/www/html/admin/modules/framework/module.xml'),'framework')
    add('freepbx_version',bool(version and version.startswith('17.')),version,'Install on a supported FreePBX 17 deployment.')
    missing=[path for path in REQUIRED_PATHS if not Path(path).exists()]
    add('bootstrap_paths',not missing,{'missing':missing},'Repair the listed prerequisites before coordination or release downloads.')
    dashboard=module_version(Path('/var/www/html/admin/modules/dashboard/module.xml'),'dashboard')
    add('dashboard_prerequisite',dashboard is not None,dashboard,
        'The installer can bootstrap an absent Dashboard from its independently signed upstream package. Existing unknown differences require review.')
    def collect_observation():
        value=collector_probe(budget=budget)
        observed_at=getattr(value,'_observed_at',None)
        if observed_at is None:observed_at=time.monotonic()
        return value,observed_at
    def collector_at_publication(value,observed_at):
        value=dict(value)
        if value.get('ok') is not True:return value,False
        age=value.get('heartbeat_age_seconds')
        elapsed=time.monotonic()-observed_at
        if (type(age) not in (int,float) or not math.isfinite(age) or not 0<=age<=15
                or not math.isfinite(elapsed) or elapsed<0):
            return {'ok':False,'connected':False,'failure_code':'phone_collector_health_invalid'},False
        if age+elapsed>15:
            return {'ok':False,'connected':False,'failure_code':'phone_event_collector_stale'},True
        value['heartbeat_age_seconds']=round(age+elapsed,3)
        return value,False
    # Independent probes run concurrently so the admin report remains inside
    # the web caller's deadline. Every child has its own byte/time limit.
    with ThreadPoolExecutor(max_workers=8) as workers:
        tasks={unit:workers.submit(command,['/usr/bin/systemctl','is-active',unit],1) for unit in ('apache2','cron','sls-mass-notify-phone-events')}
        tasks.update(apache=workers.submit(command,['/usr/sbin/apache2ctl','configtest'],2),
                     asterisk=workers.submit(command,['/usr/sbin/asterisk','-rx','core show version'],2),
                     served_php=workers.submit(served_php_local,public_host),freepbx_gui=workers.submit(freepbx_gui_local,public_host),collector=workers.submit(collect_observation),
                     release=workers.submit(release_probe,budget=budget),resource=workers.submit(resource_probe,desktops,phones,profile,budget=budget))
        observations={name:task.result() for name,task in tasks.items()}
    for unit in ('apache2','cron','sls-mass-notify-phone-events'):
        status,output=observations[unit]
        add('service_'+unit,status==0,output.strip() if output.strip() in ('active','inactive','failed','unknown','activating','deactivating') else 'unavailable',
            'Inspect systemctl status and the service journal. This doctor does not start, reload or repair services.',
            'warning' if unit=='sls-mass-notify-phone-events' else 'error')
    status,_=observations['apache']
    add('apache_configuration',status==0,'accepted' if status==0 else 'failed or unavailable',
        'Run apache2ctl configtest and repair the reported configuration. DocumentRoot warnings alone do not establish route failure.')
    php=observations['served_php']
    installed_version=module_version(WEB_ROOT/'admin/modules/slsmassnotifyserver/module.xml','slsmassnotifyserver')
    verified_version=observations['release'].get('version') if observations['release'].get('publisher_authenticated') is True else installed_version
    if verified_version and php.get('module_version') and php['module_version']!=verified_version:
        php={**php,'ok':False,'failure_code':'served_php_version_mismatch'}
    add('served_php_runtime',php.get('ok') is True,php,
        'For apache_inventory_unavailable, run sudo slsconsole doctor --json. Check the administrative Apache route, its PHP handler, the listed extensions/functions and the asterisk runtime account.')
    gui=observations['freepbx_gui']
    add('freepbx_web_response',gui.get('ok') is True,gui,
        'For apache_inventory_unavailable, run sudo slsconsole doctor --json. Inspect the administrative web interface and its served PHP vendor loader. An access-controlled redirect still needs a manual browser check.')
    status, output = observations['asterisk']
    version_match = re.match(r'^Asterisk ([0-9]+(?:\.[0-9]+){1,3}(?:[-+][A-Za-z0-9._~-]{1,48})?)\b', output.strip())
    asterisk = version_match[1] if status == 0 and version_match else None
    add('asterisk_version',asterisk is not None,asterisk,'Run asterisk -rx "core show version" and inspect the local control socket; this doctor does not restart Asterisk.')
    collector,collector_observed_at=observations['collector']
    collector=dict(collector)
    collector_remedy='Review the collector service journal, loopback AMI connection and protected admission ledger. An active service without a current authenticated heartbeat cannot authorize phone audio.'
    add('authenticated_collector',collector.get('ok') is True,collector,collector_remedy)
    collector_check=checks[-1]
    release_identity=observations['release']
    trust_remedy = ('Signed file verification timed out. The installation remains unverified. '
                    'Run sudo slsconsole doctor --json again when disk activity settles. '
                    'If it times out again, check storage performance and preserve the diagnosis.'
                    if release_identity.get('failure_code') == 'release_trust_probe_timeout' else
                    'Use sudo slsconsole doctor --json for root-only publisher and stock inventory verification. '
                    'Preserve rejected evidence and restore matching signed module and runtime files. '
                    'Never approve arbitrary installed hashes.')
    if release_identity.get('stage') == 'installed_module':
        trust_remedy = ('The saved publisher manifest verified. Check the installed SLL files against '
                        'the approved inventory, including any local dependency updates. Preserve changes '
                        'for independent review before repair. Do not sign the observed files.')
    add('release_trust',release_identity.get('ok') is True,release_identity,trust_remedy,
        'warning' if release_identity.get('root_required') else 'error')
    state=installation_state()
    installation_ok = state['ok'] or (bool(state.get('restore_repair')) and not state['unfinished'] and not state['unsafe_evidence'])
    add('unfinished_installation',installation_ok,{key:state[key] for key in ('unfinished','unsafe_evidence','latest_transaction','last_failure')},
        'Preserve the transaction directory. Run the publisher-authenticated installer with --recover and that exact directory before a new upgrade.')
    if state['root_required']:
        checks[-1].update(ok=False,severity='warning',observed='Protected recovery evidence requires root inspection',
            remedy='Run sudo slsconsole doctor --json. The web process is not granted access to root recovery snapshots.')
    if state.get('restore_repair'):
        add('native_restore_incomplete', False, state['restore_repair'],
            'Wait for the queued integration repair. Recheck after maintenance finishes.'
            if state['restore_repair']=='queued' else
            'After FreePBX restore finishes, run Repair Installation and check SLL Doctor again. Keep the recovery evidence.')
    resource=observations['resource']
    resource_remedy={
        'runtime_bytecode_unreadable': 'The PBX account cannot inspect /usr/local/bin/sls_mass_notify/__pycache__. Preserve it for authenticated installer review and quarantine. Run Python maintenance with -B.',
        'storage_directory_unreadable': 'Check storage directory permissions under the PBX account. Preserve the affected files for repair.',
        'storage_scan_timeout': 'Check disk latency and retained file counts before repeating the storage scan.',
    }.get(resource.get('failure_code'), 'Reduce the requested workload or provide the reported CPU/RAM/filesystem headroom. Restore a missing/unsafe protected helper through the authenticated installer; no web-owned helper is executed.')
    add('resource_capacity',resource.get('ok') is True,resource,resource_remedy,
        'warning' if resource.get('failure_code')=='resource_helper_unsafe_or_missing' else 'error')
    # A successful probe can expire while other futures or local evidence/XML
    # inspection finishes. Charge only time after its original age reference,
    # retain full precision until this final decision, and preserve row order.
    if collector.get('ok') is True:
        collector,expired=collector_at_publication(collector,collector_observed_at)
        if expired:
            # Only a previously successful observation that aged during this
            # report gets one bounded fresh read. Initial failures stay failed;
            # a failed/stale refresh never falls back to the old PASS.
            refreshed,refreshed_at=collect_observation()
            collector,_=collector_at_publication(refreshed,refreshed_at)
        collector_check.update(ok=collector.get('ok') is True,observed=collector,
            remedy=None if collector.get('ok') is True else collector_remedy)
    return {'schema':1,'generated_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'read_only':True,'profile':PROFILE,'installed_sls_version':installed_version,
            'detected_runtime':{'asterisk_version':asterisk,'served_php':php},'release_identity':release_identity,'installation_state':state,
            'ok':not any(not row['ok'] and row['severity']=='error' for row in checks),'checks':checks,
            'not_exercised':['database writes','module hooks','new AMI connections','network/provider delivery','physical endpoints','load certification','full-PBX VM qualification']}


def main():
    if sys.argv[1:] == ['--repair-apache-authority']:
        authority = capture_apache_authority() if os.geteuid() == 0 else None
        if authority is None:
            return 1
        print(json.dumps(authority, ensure_ascii=False, separators=(',', ':')))
        return 0
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--json',action='store_true',help='Print a redacted JSON support profile to stdout.')
    parser.add_argument('--desktop-limit',type=int,default=25)
    parser.add_argument('--phone-limit',type=int,default=25)
    parser.add_argument('--profile',choices=('standard','lite'),help='Inspect a profile explicitly; otherwise use the protected active profile.')
    parser.add_argument('--public-host',default='',help='Inspect this PBX hostname on independently qualified loopback listeners.')
    args=parser.parse_args()
    if not isinstance(args.public_host,str) or len(args.public_host)>253 or not re.fullmatch('[A-Za-z0-9.-]*',args.public_host):
        parser.error('Public PBX host must be a hostname or IPv4 address without a URL or port.')
    if not 1<=args.desktop_limit<=1000 or not 1<=args.phone_limit<=1000: parser.error('Capacities must be between 1 and 1000.')
    value=report(args.desktop_limit,args.phone_limit,args.profile,
                 budget='deep' if os.geteuid()==0 else 'quick',public_host=args.public_host)
    if args.json: print(json.dumps(value,indent=2,sort_keys=True))
    else:
        print('SLL installation doctor · read-only · '+value['profile']['id'])
        for row in value['checks']:
            print(('PASS' if row['ok'] else 'WARN' if row['severity']=='warning' else 'FAIL')+' '+row['code']+': '+json.dumps(row['observed'],sort_keys=True))
            if row['remedy']: print('  '+row['remedy'])
    return 0 if value['ok'] else 1


if __name__=='__main__': raise SystemExit(main())
