#!/usr/bin/python3
"""Admission must reserve real entry headroom before extraction and journaling."""
import errno
from contextlib import contextmanager
import importlib.util
import os
import subprocess
from unittest.mock import patch
from pathlib import Path
import tempfile
import unittest
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('inode_boundary_resource',ROOT/'slsmassnotifyserver/bin/sls_mass_notify/sls_resource_capacity.py')
resource=importlib.util.module_from_spec(spec);spec.loader.exec_module(resource)
class InodeAdmissionBoundaries(unittest.TestCase):
    def test_standalone_installer_bootstrap_reserves_the_same_extraction_headroom(self):
        source=(ROOT/'tools/install_release.sh').read_text()
        embedded=source.split("<<'SLS_RESOURCE_CAPACITY_PY'\n",1)[1].split('\nSLS_RESOURCE_CAPACITY_PY',1)[0]
        namespace={'__name__':'embedded_capacity_fixture','__file__':str(ROOT/'slsmassnotifyserver/bin/sls_mass_notify/sls_resource_capacity.py')}
        exec(compile(embedded,'embedded-resource-helper','exec'),namespace)
        storage=namespace['storage_requirements'](mode='prepare')
        self.assertFalse(self.admission(storage,'/tmp',5027)['resource_checks']['temporary']['ok'])
        self.assertTrue(self.admission(storage,'/tmp',5028)['resource_checks']['temporary']['ok'])
    def admission(self,storage,limited,free):
        budgets=storage['free_budgets_bytes'];inodes=storage['inode_budgets']
        other=[p for p in budgets if p!=limited]
        def filesystem(paths,available):
            return {'device':str(len(paths)),'paths':paths,'total_bytes':100*resource.GIB,
                'available_bytes':80*resource.GIB,'required_free_bytes':sum(budgets[p] for p in paths),
                'persistent':any(p not in ('/tmp','/var/tmp') for p in paths),'filesystem_type':'ext4',
                'available_inodes':available,'required_inodes':sum(inodes.get(p,0) for p in paths),
                'read_only':False,'inodes_exhausted':False,'volatile_targets':[]}
        machine={'effective_cpu_count':8,'effective_memory_bytes':16*resource.GIB,'storage':storage,
            'filesystems':[filesystem(other,1000000),filesystem([limited],free)]}
        return resource.evaluate(machine,25)
    def test_prepare_refuses_one_entry_below_supported_archive_and_bootstrap_headroom(self):
        # One5000-member extraction,12bootstrap helper files,16bounded
        # workspace/metadata entries before the measured install-phase check.
        storage=resource.storage_requirements(mode='prepare')
        self.assertFalse(self.admission(storage,'/tmp',5027)['resource_checks']['temporary']['ok'])
        self.assertTrue(self.admission(storage,'/tmp',5028)['resource_checks']['temporary']['ok'])
    def test_journal_reserves_two_supported_source_trees_without_inventing_a_third(self):
        storage=resource.storage_requirements(mode='install')
        # Candidate+legacy prior source5000each,12helpers,128metadata;
        # existing prior runtime snapshots are additionally measured elsewhere.
        self.assertFalse(self.admission(storage,resource.INSTALLER_JOURNAL,10139)['resource_checks']['storage']['ok'])
        self.assertTrue(self.admission(storage,resource.INSTALLER_JOURNAL,10140)['resource_checks']['storage']['ok'])
    def test_measured_candidate_entries_are_carried_into_journal_accounting(self):
        with tempfile.TemporaryDirectory(dir='/run') as name:
            candidate=Path(name)/'candidate';candidate.mkdir(mode=0o755)
            (candidate/'one').write_bytes(b'one');(candidate/'two').write_bytes(b'two')
            for entry in candidate.iterdir():entry.chmod(0o644)
            payloads=resource.measure_release_payloads(candidate)
        storage=resource.storage_requirements(mode='install',payloads=payloads)
        # Three candidate entries (root plus two files),5000prior-source
        # entries,12helpers and128metadata. No third candidate source copy.
        self.assertFalse(self.admission(storage,resource.INSTALLER_JOURNAL,5142)['resource_checks']['storage']['ok'])
        self.assertTrue(self.admission(storage,resource.INSTALLER_JOURNAL,5143)['resource_checks']['storage']['ok'])

class JournalStorageBoundaries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source=ROOT/'slsmassnotifyserver/bin/sls_mass_notify/sls_install_transaction.py'
        spec=importlib.util.spec_from_file_location('storage_transaction',source)
        cls.journal=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.journal)

    def test_uncreated_temporary_cannot_unlink_retained_evidence(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name)
            candidate=root/('.new-'+'ab'*12)
            candidate.write_bytes(b'prior partial journal')
            with patch.object(self.journal.os,'urandom',return_value=bytes.fromhex('ab'*12)):
                with self.assertRaises(FileExistsError):
                    self.journal.atomic(root/'transaction.json',{'phase':'preparing'})
            self.assertEqual(candidate.read_bytes(),b'prior partial journal')

    def test_mid_transaction_disk_and_inode_exhaustion_preserve_last_record(self):
        if os.environ.get('SLS_TEST_NAMESPACE')!='entered':
            self.skipTest('Requires the isolated mount namespace')
        for resource_name in ('blocks','inodes'):
            with self.subTest(resource=resource_name), tempfile.TemporaryDirectory(dir='/run') as name:
                volume=Path(name)
                subprocess.run(['mount','-t','tmpfs','-o','size=128k,nr_inodes=32,mode=0700','tmpfs',name],check=True)
                try:
                    journal_path=volume/'transaction.json'
                    recording=volume/'recording'
                    recording.write_bytes(b'keep this recording')
                    for phase in ('prepared','mutating','recovering','recovery_failed','rolled_back','committed'):
                        original={'phase':'previous','step':phase}
                        self.journal.atomic(journal_path,original)
                        if resource_name=='blocks':
                            used=volume/'writer'
                            with used.open('wb') as stream:
                                free=os.statvfs(volume)
                                os.posix_fallocate(stream.fileno(),0,free.f_bavail*free.f_frsize)
                            fillers=[used]
                        else:
                            fillers=[]
                            for index in range(os.statvfs(volume).f_favail):
                                filler=volume/('writer-'+str(index))
                                filler.touch()
                                fillers.append(filler)
                        with self.assertRaises(OSError) as failure:
                            self.journal.atomic(journal_path,{'phase':phase})
                        self.assertEqual(failure.exception.errno,errno.ENOSPC)
                        self.assertEqual(self.journal.decode_json(journal_path.read_bytes()),original)
                        self.assertEqual(recording.read_bytes(),b'keep this recording')
                        self.assertFalse(list(volume.glob('.new-*')))
                        for filler in fillers:
                            filler.unlink()
                        self.journal.atomic(journal_path,{'phase':phase})
                        self.assertEqual(self.journal.decode_json(journal_path.read_bytes()),{'phase':phase})
                finally:
                    subprocess.run(['umount',name],check=True)



class ProtectedStorageBoundaries(unittest.TestCase):
    def fixture(self, filename, class_name):
        tests = ROOT/'tools'/filename
        spec = importlib.util.spec_from_file_location(class_name+'_storage_fixtures', tests)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        case = getattr(module,class_name)()
        case.setUp()
        self.addCleanup(case.doCleanups)
        self.addCleanup(case.tearDown)
        return module,case

    @contextmanager
    def runtime_volume(self, target):
        if (os.environ.get('SLS_TEST_NAMESPACE') != 'entered'
                or os.environ.get('SLS_TEST_PARENT_MOUNT_NS') in (None,os.readlink('/proc/self/ns/mnt'))):
            self.skipTest('Real space pressure requires a verified private mount namespace')
        target.mkdir(parents=True,exist_ok=True)
        with tempfile.TemporaryDirectory(dir='/run',prefix='sls-enospc-') as name:
            volume = Path(name)
            subprocess.run(['mount','-t','tmpfs','-o','size=8m,nr_inodes=128,mode=0700','tmpfs',name],check=True)
            try:
                runtime = volume/'runtime'
                runtime.mkdir(mode=0o755)
                subprocess.run(['mount','--bind',str(runtime),str(target)],check=True)
                try:
                    yield volume
                finally:
                    subprocess.run(['umount',str(target)],check=True)
            finally:
                subprocess.run(['umount',name],check=True)

    @contextmanager
    def exhaust(self, volume, resource_name):
        pressure = volume/'pressure'
        pressure.mkdir()
        try:
            if resource_name == 'blocks':
                with (pressure/'recording-workload').open('wb') as stream:
                    stats = os.statvfs(volume)
                    os.posix_fallocate(stream.fileno(),0,stats.f_bavail*stats.f_frsize)
                self.assertEqual(os.statvfs(volume).f_bavail,0)
            else:
                for index in range(os.statvfs(volume).f_favail):
                    (pressure/str(index)).touch()
                self.assertEqual(os.statvfs(volume).f_favail,0)
            yield
        finally:
            for obj in pressure.iterdir():
                obj.unlink()
            pressure.rmdir()

    def test_protected_prepare_preserves_previous_worker_and_recording_then_retries(self):
        module,case = self.fixture('test_privileged_install.py','PrivilegedInstall')
        runtime = module.INSTALL.RUNTIME
        target = case.fs.path(runtime)
        worker_path = runtime+'/sls_phone_events.py'
        worker = case.fs.path(worker_path)
        recording = case.fs.path(module.INSTALL.DATA+'/sounds/voicemail/prior.wav')
        with self.runtime_volume(target) as volume:
            case.action.prepare()
            recording.write_bytes(b'original voicemail')
            recording.chmod(0o600)
            approved = case.package['bin/sls_mass_notify/sls_phone_events.py']
            for kind in ('blocks','inodes'):
                with self.subTest(resource=kind):
                    worker.write_bytes(b'previous complete protected worker')
                    ordinary_write = case.fs.write
                    def write(path,*args,**kwargs):
                        if path == worker_path:
                            with self.exhaust(volume,kind):
                                return ordinary_write(path,*args,**kwargs)
                        return ordinary_write(path,*args,**kwargs)
                    before = set(target.iterdir())
                    with patch.object(case.fs,'write',side_effect=write), self.assertRaises(OSError) as failure:
                        case.action.prepare()
                    self.assertEqual(failure.exception.errno,errno.ENOSPC)
                    self.assertEqual(worker.read_bytes(),b'previous complete protected worker')
                    self.assertEqual(set(target.iterdir()),before)
                    self.assertEqual(recording.read_bytes(),b'original voicemail')
                    self.assertEqual(case.fs.path(module.INSTALL.CONFIG).read_bytes(),case.configuration)
                    case.action.prepare()
                    self.assertEqual(worker.read_bytes(),approved)
                    self.assertEqual(recording.read_bytes(),b'original voicemail')

    def test_recovery_enospc_preserves_original_snapshot_and_resumes_static_restore(self):
        module,case = self.fixture('test_installer_recovery.py','Fixture')
        worker_path = module.r.RUNTIME+'/worker.py'
        recording = case.file(module.r.CUSTOM_RECORDINGS[0],b'approved recording')
        ledger = case.helper.dest('/var/lib/asterisk/SLS_Mass_Notifications_Plugin/sipnotify/events.jsonl')
        with self.runtime_volume(case.helper.dest(module.r.RUNTIME)) as volume:
            worker = case.file(worker_path,b'original worker',0o755)
            case.snapshot()
            snapshot = case.private/'static'
            originals = {p:p.read_bytes() for p in snapshot.rglob('*') if p.is_file()}
            ledger.write_bytes(b'new delivery history')
            for kind in ('blocks','inodes'):
                with self.subTest(resource=kind):
                    worker.write_bytes(b'last complete candidate')
                    with self.exhaust(volume,kind), self.assertRaises(OSError) as failure:
                        case.helper.restore()
                    self.assertEqual(failure.exception.errno,errno.ENOSPC)
                    self.assertEqual(worker.read_bytes(),b'last complete candidate')
                    self.assertEqual({p:p.read_bytes() for p in originals},originals)
                    self.assertFalse(list(worker.parent.glob('.sls-recovery-*')))
                    self.assertNotIn(b'sls_mass_notify',case.cron)
                    self.assertNotIn(b'sls_mass_notify',case.user_cron)
                    self.assertEqual(recording.read_bytes(),b'approved recording')
                    self.assertEqual(ledger.read_bytes(),b'new delivery history')
                    case.helper.restore()
                    self.assertTrue(case.helper.verify()['restored_static_verified'])
                    self.assertEqual(worker.read_bytes(),b'original worker')
                    self.assertEqual(recording.read_bytes(),b'approved recording')
                    self.assertEqual(ledger.read_bytes(),b'new delivery history')
                    self.assertIn(b'sls_mass_notify',case.user_cron)


if __name__=='__main__':unittest.main()
