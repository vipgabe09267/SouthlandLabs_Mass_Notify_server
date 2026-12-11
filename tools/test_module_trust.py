#!/usr/bin/env python3
"""Real artifact verification and unsafe-tree fixtures; no PBX bootstrap/signing."""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('trust_fixture', ROOT / 'slsmassnotifyserver/bin/sls_mass_notify/sls_module_trust.py')
TRUST = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(TRUST)


class ModuleTrust(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='sls-module-trust-')
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.store = self.base / 'trust'
        self.web = self.base / 'web'
        self.module = self.web / 'admin/modules/dashboard'
        self.module.mkdir(parents=True)
        self.files = {'module.xml': b'<module><version>1.0</version></module>', 'safe.php': b'<?php echo "reviewed";'}
        for name, body in self.files.items():
            (self.module / name).write_bytes(body)
        self.data = {'schema': 1, 'module': 'dashboard', 'version': '1.0', 'source': {'kind': 'reviewed-upstream-and-overlays', 'archive_sha256': 'a' * 64}, 'files': {name: {'sha256': TRUST.digest(body), 'target': 'admin/modules/dashboard/' + name} for name, body in self.files.items()}}
        self.enroll(self.data)

    def enroll(self, data):
        manifest = self.base / 'reviewed.json'
        body = (json.dumps(data) + '\n').encode()
        manifest.write_bytes(body)
        manifest.chmod(0o600)
        return TRUST.enroll_reviewed(self.store, manifest, TRUST.digest(body))

    def check(self):
        return TRUST.emit_hashes(self.store, 'dashboard', self.web)

    def test_retained_generation_usage_is_read_only_and_rejects_links(self):
        before={str(path.relative_to(self.store)):path.read_bytes() for path in self.store.rglob('*') if path.is_file()}
        report=TRUST.storage_report(self.store)
        self.assertEqual(report['generation_count'],1)
        self.assertIs(report['cleanup_performed'],False)
        self.assertIs(report['generations'][0]['active'],True)
        self.assertEqual(before,{str(path.relative_to(self.store)):path.read_bytes() for path in self.store.rglob('*') if path.is_file()})
        generation=self.store/report['generations'][0]['generation']
        (generation/'unexpected-link').symlink_to('/etc')
        with self.assertRaises(TRUST.TrustError):TRUST.storage_report(self.store)

    def test_expected_inventory_is_the_signature_source(self):
        value = self.check()
        self.assertIn('safe.php = ' + TRUST.digest(self.files['safe.php']), value)
        (self.module / 'module.sig').write_bytes(b'existing signature never supplies trust')
        self.assertEqual(self.check(), value)

    def test_unknown_added_removed_and_changed_files_fail(self):
        original = (self.store / 'dashboard.active.json').read_bytes()
        for operation in ('added', 'missing', 'changed'):
            with self.subTest(operation=operation):
                if operation == 'added':
                    (self.module / 'unexpected.php').write_bytes(b'unreviewed')
                elif operation == 'missing':
                    (self.module / 'safe.php').unlink()
                else:
                    (self.module / 'safe.php').write_bytes(b'unreviewed')
                with self.assertRaises(TRUST.TrustError): self.check()
                (self.module / 'unexpected.php').unlink(missing_ok=True)
                (self.module / 'safe.php').write_bytes(self.files['safe.php'])
                self.assertEqual((self.store / 'dashboard.active.json').read_bytes(), original)

    def test_special_files_and_links_are_never_signed(self):
        for kind in ('symlink', 'hardlink', 'fifo'):
            path = self.module / 'bad'
            with self.subTest(kind=kind):
                if kind == 'symlink': path.symlink_to(self.module / 'safe.php')
                elif kind == 'hardlink': os.link(self.module / 'safe.php', path)
                else: os.mkfifo(path)
                with self.assertRaises(TRUST.TrustError): self.check()
                path.unlink()

    def test_only_named_nonexecutable_generated_cache_is_ignored(self):
        cache = self.module / 'assets/less/cache'
        cache.mkdir(parents=True)
        (cache / 'lessphp_abcd1234.css').write_bytes(b'generated CSS')
        self.check()
        (cache / 'lessphp_abcd1234.php').write_bytes(b'<?php unsafe();')
        with self.assertRaises(TRUST.TrustError): self.check()

    def test_reviewed_branding_preserved_but_not_arbitrary_changes(self):
        self.files['branding.php'] = b'<?php echo htmlspecialchars("Approved Brand");'
        self.data['files']['branding.php'] = {'sha256': TRUST.digest(self.files['branding.php']), 'target': 'admin/modules/dashboard/branding.php'}
        (self.module / 'branding.php').write_bytes(self.files['branding.php'])
        self.enroll(self.data)
        self.check()
        (self.module / 'branding.php').write_bytes(b'<?php malicious();')
        with self.assertRaises(TRUST.TrustError): self.check()

    def test_unsigned_wrong_digest_or_unsafe_enrollment_preserves_prior(self):
        prior = (self.store / 'dashboard.active.json').read_bytes()
        source = self.base / 'reviewed.json'
        for value in ('0' * 64, '../path', ''):
            with self.assertRaises(TRUST.TrustError):
                TRUST.enroll_reviewed(self.store, source, value)
        linked = self.base / 'linked.json'
        linked.symlink_to(source)
        with self.assertRaises((TRUST.TrustError, OSError)):
            TRUST.enroll_reviewed(self.store, linked, TRUST.digest(source.read_bytes()))
        self.assertEqual((self.store / 'dashboard.active.json').read_bytes(), prior)

    def test_protected_manifest_permissions_and_digest_are_enforced(self):
        _, generation = TRUST.load(self.store, 'dashboard')
        path = generation / 'inventory.json'
        original = path.read_bytes()
        path.chmod(0o666)
        with self.assertRaises(TRUST.TrustError): self.check()
        path.chmod(0o600)
        path.write_bytes(original + b' ')
        with self.assertRaises(TRUST.TrustError): self.check()

    def test_explicit_version_transition_retains_old_generation(self):
        _, before = TRUST.load(self.store, 'dashboard')
        self.data['version'] = '1.1'
        self.enroll(self.data)
        loaded, after = TRUST.load(self.store, 'dashboard')
        self.assertEqual(loaded['version'], '1.1')
        self.assertNotEqual(before, after)
        self.assertTrue((before / 'inventory.json').is_file())
        self.data['version'] = '1.0'
        self.enroll(self.data)
        self.assertEqual(TRUST.load(self.store, 'dashboard')[1], before)

    def test_manifest_path_and_destination_escape_rejected(self):
        for name, target in (('../evil', 'admin/modules/dashboard/evil'), ('safe.php', '../etc/shadow'), ('safe.php', 'admin/modules/other/safe.php'), ('amp_conf/htdocs/admin/views/menu.php', 'admin/views/menu.php')):
            candidate = dict(self.data, files={name: {'sha256': 'a' * 64, 'target': target}})
            with self.assertRaises(TRUST.TrustError): TRUST.parse_manifest(json.dumps(candidate).encode())

    def test_reviewed_framework_composer_tree_stays_complete(self):
        module = self.web / 'admin/modules/framework'
        module.mkdir()
        (module / 'module.xml').write_bytes(b'<module/>')
        mapped = 'admin/libraries/Composer/'
        data = {
            'schema': 1, 'module': 'framework', 'version': '17.0.34',
            'source': {**self.data['source'], 'complete_framework_composer_tree': True},
            'uninstall': {'remove': [], 'replace': {}},
            'files': {'module.xml': {'target': 'admin/modules/framework/module.xml', 'sha256': TRUST.digest(b'<module/>')}},
        }
        for name in ('composer.json', 'composer.lock', 'vendor/autoload.php'):
            path = self.web / mapped / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(name.encode())
            data['files']['amp_conf/htdocs/' + mapped + name] = {
                'target': mapped + name, 'sha256': TRUST.digest(name.encode())}
        self.enroll(data)
        (self.web / 'admin/libraries/unrelated-library.txt').write_bytes(b'unrelated native module')
        TRUST.check(self.store, 'framework', self.web)
        for name in ('vendor/extra-package.txt', 'module.sig'):
            unexpected = self.web / mapped / name
            unexpected.write_bytes(b'absent from the approved Composer tree')
            for args in ({}, {'uninstalled': True}, {'uninstalling': True}):
                with self.subTest(name=name, args=args), self.assertRaisesRegex(TRUST.TrustError, 'Composer'):
                    TRUST.check(self.store, 'framework', self.web, **args)
            unexpected.unlink()
        listing = os.listdir
        vendor = self.web / mapped / 'vendor'
        later = vendor / 'package-added-during-inventory.txt'
        def list_then_change(fd):
            names = listing(fd)
            if os.fstat(fd).st_ino == vendor.stat().st_ino and not later.exists():
                later.write_bytes(b'concurrent maintenance')
            return names
        with mock.patch.object(os, 'listdir', side_effect=list_then_change):
            with self.assertRaisesRegex(TRUST.TrustError, 'changed'):
                TRUST.check(self.store, 'framework', self.web)
        later.unlink()
        for value in ('true', False, 1, '/arbitrary/path'):
            invalid = {**data, 'source': {**data['source'], 'complete_framework_composer_tree': value}}
            with self.subTest(value=value), self.assertRaises(TRUST.TrustError):
                TRUST.parse_manifest(json.dumps(invalid).encode())
        for invalid in ({**self.data, 'source': data['source']}, {**data, 'files': {'module.xml': data['files']['module.xml']}}):
            with self.assertRaises(TRUST.TrustError):
                TRUST.parse_manifest(json.dumps(invalid).encode())

    def test_complete_inventory_rechecks_entries_when_directory_timestamp_is_unchanged(self):
        folder = self.base / 'composer'
        folder.mkdir()
        (folder / 'composer.json').write_text('{}')
        views = [['composer.json'], ['composer.json', 'composer.lock']]
        with mock.patch.object(os, 'listdir', side_effect=views):
            with self.assertRaisesRegex(TRUST.TrustError, 'directory changed'):
                TRUST.inventory_tree(folder, 'framework', complete=True)

    def test_framework_menu_outside_overlay_must_match_exact_hash(self):
        module = self.web / 'admin/modules/framework'
        module.mkdir()
        (module / 'module.xml').write_bytes(b'<module/>')
        menu = self.web / 'admin/views/menu_items.php'
        menu.parent.mkdir()
        menu.write_bytes(b'<?php /* exact approved upstream + deterministic SLS insertion */')
        data = {'schema': 1, 'module': 'framework', 'version': '17.0', 'source': self.data['source'], 'files': {'module.xml': {'sha256': TRUST.digest(b'<module/>'), 'target': 'admin/modules/framework/module.xml'}, 'amp_conf/htdocs/admin/views/menu_items.php': {'sha256': TRUST.digest(menu.read_bytes()), 'target': 'admin/views/menu_items.php'}}}
        self.enroll(data)
        TRUST.check(self.store, 'framework', self.web)
        menu.write_bytes(menu.read_bytes() + b'/* extra unapproved code */')
        with self.assertRaises(TRUST.TrustError): TRUST.check(self.store, 'framework', self.web)

    def test_uninstall_removes_only_explicitly_reviewed_widgets(self):
        name = 'sections/SlsMassNotifyAnnouncement.class.php'
        path = self.module / name
        path.parent.mkdir()
        path.write_bytes(b'approved widget')
        self.data['files'][name] = {'sha256': TRUST.digest(path.read_bytes()), 'target': 'admin/modules/dashboard/' + name}
        self.data['uninstall'] = {'remove': [name], 'replace': {}}
        self.enroll(self.data)
        self.check()
        path.unlink()
        with self.assertRaises(TRUST.TrustError): self.check()
        TRUST.check(self.store, 'dashboard', self.web, uninstalled=True)
        (self.module / 'safe.php').write_bytes(b'unapproved unrelated code')
        with self.assertRaises(TRUST.TrustError): TRUST.check(self.store, 'dashboard', self.web, uninstalled=True)
        self.data['uninstall']['remove'].append('safe.php')
        with self.assertRaises(TRUST.TrustError): self.enroll(self.data)

    def test_signature_backup_publish_restore_and_no_signature_rollback(self):
        target = self.module / 'module.sig'
        backup = self.base / 'prior.sig'
        candidate = self.base / 'candidate.sig'
        candidate.write_bytes(b'approved signed expected inventory')
        candidate.chmod(0o600)
        self.assertEqual(TRUST.signature_file('dashboard', self.web, 'backup', backup, 'asterisk'), 'absent')
        target.write_bytes(b'previous signature')
        self.assertEqual(TRUST.signature_file('dashboard', self.web, 'backup', backup, 'asterisk'), 'present')
        TRUST.signature_file('dashboard', self.web, 'publish', candidate, 'asterisk')
        self.assertEqual(target.read_bytes(), candidate.read_bytes())
        TRUST.signature_file('dashboard', self.web, 'restore', backup, 'asterisk')
        self.assertEqual(target.read_bytes(), b'previous signature')
        TRUST.signature_file('dashboard', self.web, 'remove', None, 'asterisk')
        self.assertFalse(target.exists())

    def test_signature_links_never_modify_external_victim(self):
        victim = self.base / 'victim'
        victim.write_bytes(b'private')
        victim.chmod(0o600)
        target = self.module / 'module.sig'
        target.symlink_to(victim)
        with self.assertRaises(OSError): TRUST.signature_file('dashboard', self.web, 'backup', self.base / 'backup', 'asterisk')
        candidate = self.base / 'candidate.sig'
        candidate.write_bytes(b'candidate'); candidate.chmod(0o600)
        TRUST.signature_file('dashboard', self.web, 'publish', candidate, 'asterisk')
        self.assertFalse(target.is_symlink())
        self.assertEqual(victim.read_bytes(), b'private')
        self.assertEqual(victim.stat().st_mode & 0o777, 0o600)

    def guarded_signatures(self, prior, *, workspace=None):
        signature = self.module / 'module.sig'
        if prior is not None:
            signature.write_bytes(prior)
        workspace = self.base if workspace is None else workspace
        backup = workspace / 'previous.sig'
        receipt = workspace / 'publication.json'
        candidate = workspace / 'candidate.sig'
        candidate.write_bytes(b'locally signed candidate')
        def run(action):
            return TRUST.signature_file('dashboard', self.web, action,
                backup if action == 'backup' else candidate, 'asterisk', receipt=receipt,
                previous=backup if prior is not None and action != 'backup' else None)
        self.assertEqual(run('backup'), 'present' if prior is not None else 'absent')
        return signature, candidate, run

    def test_guarded_publication_and_rollback_respect_both_original_states(self):
        for prior in (b'original', None):
            with self.subTest(prior=prior):
                signature, candidate, run = self.guarded_signatures(prior)
                self.assertEqual(run('publish-guarded'), 'published')
                self.assertEqual(run('confirm'), TRUST.digest(candidate.read_bytes()))
                self.assertEqual(run('rollback-guarded'), 'restored' if prior is not None else 'removed')
                self.assertEqual(signature.read_bytes() if signature.exists() else None, prior)
                self.assertFalse(list(self.module.glob('.module.sig.sls-*')))
                signature.unlink(missing_ok=True)

    def test_guarded_publication_does_not_replace_an_external_publication_since_backup(self):
        for prior in (b'original', None):
            with self.subTest(prior=prior):
                signature, candidate, run = self.guarded_signatures(prior)
                other = self.base / 'incoming.sig'
                other.write_bytes(prior or b'new external signature')
                other.replace(signature)
                inode = signature.stat().st_ino
                with self.assertRaises((OSError, TRUST.TrustError)): run('publish-guarded')
                self.assertEqual(signature.stat().st_ino, inode)
                self.assertEqual(signature.read_bytes(), prior or b'new external signature')
                signature.unlink()

    def test_guarded_rollback_preserves_external_writers_presence_and_identity(self):
        for prior in (b'original', None):
            for change in ('modified', 'identical-replacement', 'deleted', 'linked', 'fifo'):
                with self.subTest(prior=prior, change=change):
                    signature, candidate, run = self.guarded_signatures(prior)
                    run('publish-guarded')
                    if change == 'modified': signature.write_bytes(b'external publisher')
                    elif change == 'identical-replacement':
                        other = self.base / 'same-bytes'
                        other.write_bytes(candidate.read_bytes()); other.replace(signature)
                    else:
                        signature.unlink()
                        if change == 'linked': signature.symlink_to(candidate)
                        elif change == 'fifo': os.mkfifo(signature)
                    state = signature.lstat() if change != 'deleted' else None
                    for action in ('confirm','rollback-guarded'):
                        with self.assertRaises((OSError, TRUST.TrustError)): run(action)
                    if state is None: self.assertFalse(signature.exists())
                    else:
                        self.assertEqual(signature.lstat().st_ino, state.st_ino)
                        if change == 'modified': self.assertEqual(signature.read_bytes(), b'external publisher')
                    signature.unlink(missing_ok=True)

    def test_interrupted_site_signature_recovery_requires_both_approved_envelopes(self):
        stage=self.module/('.module.sig.sls-'+'a'*24)
        stage.mkdir(mode=0o700)
        (stage/'next').write_bytes(b'previous locally signed envelope')
        live=self.module/'module.sig'
        live.write_bytes(b'current locally signed envelope')
        report=self.base/'review-required.json'
        difference={'module':'dashboard','path':stage.name+'/next','reason':'unexpected file'}
        report.write_text(json.dumps({'schema':1,'approved':False,'differences':[difference]}))
        report.chmod(0o600)
        lock=self.base/'signer.lock'
        originals=(live.read_bytes(),live.stat().st_ino)
        with mock.patch.object(TRUST,'verified_site_signature',return_value=False):
            with self.assertRaises(TRUST.TrustError):
                TRUST.recover_staged_signatures(self.store,self.web,report,apply=True,lock=lock)
        self.assertTrue((stage/'next').is_file())
        with mock.patch.object(TRUST,'verified_site_signature',return_value=True) as verification:
            with self.assertRaises(TRUST.TrustError):self.check()
            self.assertEqual(TRUST.recover_staged_signatures(self.store,self.web,report,apply=False,lock=lock),1)
            self.assertFalse((self.store/'signature-quarantine').exists())
            self.assertTrue((stage/'next').is_file())
            self.assertEqual(TRUST.recover_staged_signatures(self.store,self.web,report,apply=True,lock=lock),1)
            self.assertGreaterEqual(verification.call_count,4)
        self.assertEqual((live.read_bytes(),live.stat().st_ino),originals)
        self.assertFalse(stage.exists())
        saved=self.store/'signature-quarantine'/('dashboard-'+stage.name[-24:])
        self.assertEqual((saved/'original/next').read_bytes(),b'previous locally signed envelope')
        self.assertTrue((saved/'receipt.json').is_file())
        self.check()

    def test_signature_residue_never_approves_an_unrelated_change(self):
        stage=self.module/('.module.sig.sls-'+'b'*24);stage.mkdir(mode=0o700)
        (stage/'next').write_bytes(b'pending');(self.module/'module.sig').write_bytes(b'current')
        report=self.base/'review-required.json'
        entry={'module':'dashboard','path':stage.name+'/next','reason':'unexpected file'}
        def review(rows):
            report.write_text(json.dumps({'schema':1,'approved':False,'differences':rows}));report.chmod(0o600)
            return TRUST.recover_staged_signatures(self.store,self.web,report,apply=True,lock=self.base/'lock')
        with mock.patch.object(TRUST,'verified_site_signature',return_value=True):
            for changes in ([{**entry,'path':'unreviewed.php'}],[{**entry,'path':stage.name+'/held'}],
                            [entry,{**entry,'reason':'missing file'}]):
                with self.subTest(changes=changes),self.assertRaises(TRUST.TrustError):review(changes)
            (self.module/'safe.php').write_bytes(b'changed settings')
            with self.assertRaises(TRUST.TrustError):review([entry])
            self.assertTrue((stage/'next').is_file())
            (self.module/'safe.php').write_bytes(self.files['safe.php'])
            (stage/'another').touch()
            with self.assertRaises(TRUST.TrustError):review([entry])
            self.assertTrue((stage/'next').is_file())
        self.assertFalse((self.store/'signature-quarantine').exists())

    def test_signature_quarantine_retries_after_native_ownership_maintenance(self):
        stage=self.module/('.module.sig.sls-'+'d'*24);stage.mkdir(mode=0o700)
        pending=stage/'next';pending.write_bytes(b'approved old envelope')
        live=self.module/'module.sig';live.write_bytes(b'approved current envelope')
        report=self.base/'review-required.json';report.write_text(json.dumps({'schema':1,'approved':False,
            'differences':[{'module':'dashboard','path':stage.name+'/next','reason':'unexpected file'}]}))
        report.chmod(0o600)
        def recover():
            return TRUST.recover_staged_signatures(self.store,self.web,report,apply=True,lock=self.base/'lock')
        with mock.patch.object(TRUST,'verified_site_signature',return_value=True):
            with mock.patch.object(TRUST,'rename_signature',side_effect=OSError('stopped before move')):
                with self.assertRaises(OSError):recover()
            self.assertEqual(pending.read_bytes(),b'approved old envelope')
            stage.chmod(0o775);pending.chmod(0o664);live.chmod(0o664)
            self.assertEqual(recover(),1)
            self.assertEqual(recover(),0)
        self.assertEqual(live.read_bytes(),b'approved current envelope')
        self.check()

    def test_signer_exit_while_preparing_a_replacement_preserves_the_approved_web_tree(self):
        signature, candidate, run = self.guarded_signatures(b'previous local signature')
        real_atomic=TRUST.atomic
        child=os.fork()
        if child==0:
            def stop_after_preparation(path,body):
                real_atomic(path,body)
                if path.name=='publication.json' and json.loads(body)['phase']=='changing':
                    os._exit(79)
            try:
                with mock.patch.object(TRUST,'atomic',side_effect=stop_after_preparation):
                    run('publish-guarded')
            finally:os._exit(2)
        _,status=os.waitpid(child,0)
        self.assertEqual(os.waitstatus_to_exitcode(status),79)
        self.assertEqual(signature.read_bytes(),b'previous local signature')
        self.assertEqual(TRUST.inventory_tree(self.module,'dashboard'),set(self.files))
        self.check()

    def test_cross_filesystem_successor_stays_unnamed_through_guarded_publish_and_rollback(self):
        with tempfile.TemporaryDirectory(dir='/dev/shm') as scratch:
            workspace=Path(scratch)
            self.assertNotEqual(workspace.stat().st_dev,self.module.stat().st_dev)
            signature,candidate,run=self.guarded_signatures(b'old',workspace=workspace)
            link=os.link
            def place(source,dest,**options):
                self.assertEqual(dest,'module.sig')
                self.assertRegex(source,r'^/proc/self/fd/[0-9]+$')
                self.assertFalse(list(self.module.glob('.module.sig.sls-*/next')))
                self.assertEqual(os.stat(source).st_nlink,0)
                return link(source,dest,**options)
            with mock.patch.object(TRUST.os,'link',side_effect=place) as placement:
                self.assertEqual(run('publish-guarded'),'published')
                self.assertEqual(run('confirm'),TRUST.digest(candidate.read_bytes()))
                self.assertEqual(run('rollback-guarded'),'restored')
            self.assertEqual(placement.call_count,2)
            self.assertEqual(signature.read_bytes(),b'old')
            self.check()

    def test_signature_rollover_at_claim_and_nonreplacing_install_preserves_newest_writer(self):
        for boundary in ('claim', 'install'):
            with self.subTest(boundary=boundary):
                signature, candidate, run = self.guarded_signatures(b'previous local signature')
                run('publish-guarded')
                real = TRUST.rename_signature
                raced = []
                def crossing(source_dir, source, dest_dir, dest):
                    if not raced and (source == 'module.sig' if boundary == 'claim' else dest == 'module.sig'):
                        external = self.base / 'external.sig'
                        external.write_bytes(b'newest independent signature')
                        external.replace(signature)
                        raced.append(signature.stat().st_ino)
                    real(source_dir, source, dest_dir, dest)
                with mock.patch.object(TRUST, 'rename_signature', side_effect=crossing):
                    with self.assertRaises((OSError, TRUST.TrustError)): run('rollback-guarded')
                self.assertEqual(signature.read_bytes(), b'newest independent signature')
                self.assertEqual([signature.stat().st_ino], raced)
                signature.unlink()

    def test_two_independent_updates_during_rollback_remain_recoverable(self):
        signature, candidate, run = self.guarded_signatures(b'original')
        run('publish-guarded')
        real = TRUST.rename_signature
        def crossing(source_dir, source, dest_dir, dest):
            body = b'first external writer' if source == 'module.sig' else b'newest external writer'
            external = self.base / 'incoming.sig'
            external.write_bytes(body)
            external.replace(signature)
            real(source_dir, source, dest_dir, dest)
        with mock.patch.object(TRUST, 'rename_signature', side_effect=crossing):
            with self.assertRaisesRegex(TRUST.TrustError, 'preserve displaced entry'): run('rollback-guarded')
        self.assertEqual(signature.read_bytes(), b'newest external writer')
        journal = json.loads((self.base / 'publication.json').read_text())
        self.assertEqual(journal['phase'], 'changing')
        stage = self.module / journal['stage']
        self.assertEqual(stage.stat().st_mode & 0o777, 0o700)
        self.assertEqual((stage / 'held').read_bytes(), b'first external writer')
        self.assertEqual((self.base / 'previous.sig').read_bytes(), b'original')

    def test_external_deletion_after_guarded_placement_is_preserved(self):
        signature, candidate, run = self.guarded_signatures(b'original')
        real = TRUST.rename_signature
        def remove_after_install(source_dir, source, dest_dir, dest):
            real(source_dir, source, dest_dir, dest)
            if dest == 'module.sig' and source != 'held':
                signature.unlink()
        with mock.patch.object(TRUST, 'rename_signature', side_effect=remove_after_install):
            with self.assertRaisesRegex(TRUST.TrustError, 'displaced entry'): run('publish-guarded')
        self.assertFalse(signature.exists())
        journal = json.loads((self.base / 'publication.json').read_text())
        self.assertEqual((self.module / journal['stage'] / 'held').read_bytes(), b'original')

    def test_late_write_through_open_descriptor_keeps_displaced_inode_and_evidence(self):
        signature, candidate, run = self.guarded_signatures(b'original')
        real = TRUST.rename_signature
        with signature.open('r+b', buffering=0) as writer:
            def change_displaced(source_dir, source, dest_dir, dest):
                real(source_dir, source, dest_dir, dest)
                if dest == 'module.sig' and source != 'held':
                    writer.write(b'external write to original open descriptor')
            with mock.patch.object(TRUST, 'rename_signature', side_effect=change_displaced):
                with self.assertRaisesRegex(TRUST.TrustError, 'displaced entry'): run('publish-guarded')
        journal = json.loads((self.base / 'publication.json').read_text())
        self.assertEqual(journal['phase'], 'changing')
        self.assertEqual((self.module / journal['stage'] / 'held').read_bytes(),
                         b'external write to original open descriptor')

    def test_vendor_signer_receipt_binds_protected_bytes_and_separates_native_output(self):
        module = self.web / 'admin/modules/framework'
        module.mkdir()
        xml = self.files['module.xml']
        (module / 'module.xml').write_bytes(xml)
        files = {'module.xml': {'sha256': TRUST.digest(xml), 'target': 'admin/modules/framework/module.xml'}}
        signature = module / 'module.sig'
        vendor = b'authenticated vendor signature from the package'
        expected = TRUST.digest(vendor)
        self.enroll({'schema': 1, 'module': 'framework', 'version': '1.0', 'files': files,
                     'source': {**self.data['source'], 'vendor_signature': {
                         'sha256': expected, 'stock_files_sha256': TRUST.file_table_digest(files)}}})
        program = '''source "$1"
MODULE=framework
TRUST_HELPER="$2"; TRUST_ROOT="$3"; FREEPBX_WEB_ROOT="$4"; mode="$5"; flag="$6"
acquire_signing_lock() { :; }
load_freepbx_metadata() { :; }
validate_freepbx_metadata() { :; }
verify_published_signature() {
  echo '{"status":129,"details":[]}'
  printf '%064d\\n' 0
  if [ "$mode" = changed ]; then printf 'replacement' >"$FREEPBX_WEB_ROOT/admin/modules/framework/module.sig"; fi
  [ "$mode" != failed ]
}
signer_storage() { echo unexpected-local-key-path >&2; exit 2; }
if [ "$flag" = digest ]; then run_signer framework --verified-digest; else run_signer framework; fi'''
        signer = ROOT / 'slsmassnotifyserver/bin/sign_sls_mass_notify_local_sig.sh'
        helper = self.base / 'sls_module_trust.py'
        helper.write_bytes(Path(SPEC.origin).read_bytes())
        helper.chmod(0o600)
        for mode, flag, succeeds in [('ok', 'default', True), ('ok', 'digest', True),
                                     ('changed', 'digest', False), ('failed', 'digest', False)]:
            with self.subTest(mode=mode, flag=flag):
                signature.write_bytes(vendor)
                result = subprocess.run(['bash', '-c', program, 'fixture', str(signer), str(helper),
                                         str(self.store), str(self.web), mode, flag],
                                        capture_output=True, text=True, timeout=12)
                self.assertEqual(result.returncode == 0, succeeds, result.stderr)
                diagnostic = '{"status":129,"details":[]}\n' + '0' * 64 + '\n'
                self.assertNotIn('unexpected-local-key-path', result.stderr)
                if flag == 'digest':
                    self.assertEqual(result.stdout, expected + '\n' if succeeds else '')
                    self.assertIn(diagnostic, result.stderr)
                else:
                    self.assertEqual(result.stdout, diagnostic)

    def test_signature_directory_swap_cannot_redirect_root_write(self):
        candidate = self.base / 'candidate.sig'
        candidate.write_bytes(b'candidate'); candidate.chmod(0o600)
        victim = self.base / 'external'
        victim.mkdir()
        (victim / 'module.sig').write_bytes(b'external original')
        original_replace = TRUST.os.replace
        def swapped(source, target, *args, **kwargs):
            held = self.module.parent / 'held'
            self.module.rename(held)
            self.module.symlink_to(victim, target_is_directory=True)
            return original_replace(source, target, *args, **kwargs)
        with mock.patch.object(TRUST.os, 'replace', side_effect=swapped):
            TRUST.signature_file('dashboard', self.web, 'publish', candidate, 'asterisk')
        self.assertEqual((victim / 'module.sig').read_bytes(), b'external original')
        self.assertEqual((self.module.parent / 'held/module.sig').read_bytes(), b'candidate')

    def test_added_python_bytecode_is_not_authorized(self):
        cache = self.module / '__pycache__'
        cache.mkdir()
        (cache / 'attack.cpython-311.pyc').write_bytes(b'executable compiled code')
        with self.assertRaises(TRUST.TrustError): self.check()

    def test_reviewed_spinner_link_requires_exact_target_and_authenticated_bytes(self):
        module = self.web / 'admin/modules/framework'; module.mkdir()
        (module / 'module.xml').write_bytes(b'<module/>')
        target = self.web / 'admin/modules/core/images/spinner.gif'
        target.parent.mkdir(parents=True); target.write_bytes(b'GIF89a fixture')
        link = self.web / 'admin/images/spinner.gif'
        link.parent.mkdir(); link.symlink_to(target)
        data = {'schema': 1, 'module': 'framework', 'version': '17.0', 'source': self.data['source'], 'files': {'module.xml': {'sha256': TRUST.digest(b'<module/>'), 'target': 'admin/modules/framework/module.xml'}, 'amp_conf/htdocs/admin/images/spinner.gif': {'sha256': TRUST.digest(target.read_bytes()), 'target': 'admin/images/spinner.gif', 'link_target': 'admin/modules/core/images/spinner.gif'}}}
        self.enroll(data)
        TRUST.check(self.store, 'framework', self.web)
        target.write_bytes(b'changed GIF')
        with self.assertRaises(TRUST.TrustError): TRUST.check(self.store, 'framework', self.web)
        link.unlink(); link.symlink_to(self.base / 'unreviewed')
        with self.assertRaises(TRUST.TrustError): TRUST.check(self.store, 'framework', self.web)
        data['files']['amp_conf/htdocs/admin/images/spinner.gif']['link_target'] = '../../etc/shadow'
        with self.assertRaises(TRUST.TrustError): self.enroll(data)

    def publisher_fixture(self, extra_files=0):
        private = self.base / 'fixture-private.pem'
        public = self.base / 'fixture-public.pem'
        subprocess.run(['/usr/bin/openssl', 'genpkey', '-algorithm', 'ED25519', '-out', str(private)], check=True, capture_output=True)
        subprocess.run(['/usr/bin/openssl', 'pkey', '-in', str(private), '-pubout', '-out', str(public)], check=True, capture_output=True)
        original = TRUST.PUBLIC_KEY
        TRUST.PUBLIC_KEY = public.read_bytes()
        self.addCleanup(setattr, TRUST, 'PUBLIC_KEY', original)
        archive = self.base / 'release.tgz'
        with tarfile.open(archive, 'w:gz') as tar:
            entries=[('module.xml', b'<module><rawname>slsmassnotifyserver</rawname><version>0.1.5-beta</version></module>'), ('bin/safe.py', b'print("immutable publisher source")\n')]
            entries.extend(('vendor/fixture-%04d.php' % index,b'<?php /* pinned fixture */') for index in range(extra_files))
            for name, body in entries:
                info = tarfile.TarInfo('slsmassnotifyserver/' + name)
                info.size = len(body)
                tar.addfile(info, io.BytesIO(body))
        manifest = self.base / 'release-manifest.json'
        manifest.write_text(json.dumps({'schema': 1, 'version': '0.1.5-beta', 'tag': 'slsmassnotifyserver-0.1.5-beta', 'package': 'slsmassnotifyserver-0.1.5-beta.tgz', 'package_sha256': TRUST.digest(archive.read_bytes())}))
        signature = self.base / 'release-manifest.sig'
        subprocess.run(['/usr/bin/openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', str(private), '-in', str(manifest), '-out', str(signature)], check=True, capture_output=True)
        return archive, manifest, signature

    def test_publisher_signature_creates_independent_immutable_generation(self):
        archive, manifest, signature = self.publisher_fixture()
        name = TRUST.enroll_sls(self.store, archive, manifest, signature)
        source = self.store / name / 'module/bin/safe.py'
        self.assertEqual(source.read_bytes(), b'print("immutable publisher source")\n')
        self.assertEqual(source.stat().st_mode & 0o777, 0o600)
        self.assertEqual(TRUST.enroll_sls(self.store, archive, manifest, signature), name)
        source.write_bytes(b'modified protected generation')
        with self.assertRaises(TRUST.TrustError): TRUST.enroll_sls(self.store, archive, manifest, signature)

    def test_same_archive_retains_both_signed_installer_manifests(self):
        archive, manifest, signature = self.publisher_fixture()
        older_body = manifest.read_bytes()
        older_signature = signature.read_bytes()
        old = self.store / TRUST.enroll_sls(self.store, archive, manifest, signature)
        updated = json.loads(older_body)
        updated['installer_sha256'] = '2' * 64
        manifest.write_text(json.dumps(updated))
        subprocess.run(['/usr/bin/openssl', 'pkeyutl', '-sign', '-rawin', '-inkey',
                        str(self.base / 'fixture-private.pem'), '-in', str(manifest),
                        '-out', str(signature)], check=True, capture_output=True)

        current = self.store / TRUST.enroll_sls(self.store, archive, manifest, signature)
        self.assertNotEqual(current, old)
        self.assertEqual((old / 'release-manifest.json').read_bytes(), older_body)
        self.assertEqual((old / 'release-manifest.sig').read_bytes(), older_signature)
        inventory, active = TRUST.load(self.store, 'slsmassnotifyserver')
        self.assertEqual(active, current)
        self.assertEqual(inventory['source']['release_manifest_sha256'], TRUST.digest(manifest.read_bytes()))
        self.assertEqual((active / 'release-manifest.json').read_bytes(), manifest.read_bytes())
        self.assertEqual(TRUST.enroll_sls(self.store, archive, manifest, signature), active.name)

        (active / 'release-manifest.json').write_bytes(older_body)
        with self.assertRaises(TRUST.TrustError):
            TRUST.publisher_manifest(*TRUST.load(self.store, 'slsmassnotifyserver'))
        with self.assertRaises(TRUST.TrustError):
            TRUST.enroll_sls(self.store, archive, manifest, signature)

    def test_legacy_publisher_inventory_remains_readable_after_enrollment(self):
        archive, manifest, signature = self.publisher_fixture()
        name = TRUST.enroll_sls(self.store, archive, manifest, signature)
        signed, current = TRUST.load(self.store, 'slsmassnotifyserver')
        del signed['source']['release_manifest_sha256']
        body = (json.dumps(signed, sort_keys=True, separators=(',', ':')) + '\n').encode()
        checksum = TRUST.digest(body)
        legacy = self.store / ('slsmassnotifyserver-' + checksum)
        current.rename(legacy)
        (legacy / 'inventory.json').write_bytes(body)
        pointer = self.store / 'slsmassnotifyserver.active.json'
        pointer.write_text(json.dumps({'generation': legacy.name, 'sha256': checksum}))
        self.assertEqual(TRUST.load(self.store, 'slsmassnotifyserver'), (signed, legacy))
        self.assertEqual(TRUST.publisher_manifest(signed, legacy), manifest.read_bytes())
        self.assertEqual(TRUST.enroll_sls(self.store, archive, manifest, signature), name)
        self.assertEqual(TRUST.load(self.store, 'slsmassnotifyserver')[1], current)
        self.assertEqual((legacy / 'inventory.json').read_bytes(), body)
        self.assertEqual((legacy / 'release-manifest.json').read_bytes(), manifest.read_bytes())

    def test_signed_dependency_payload_fits_but_member_limit_stays_enforced(self):
        archive, manifest, signature = self.publisher_fixture(extra_files=2998)
        generation = TRUST.enroll_sls(self.store, archive, manifest, signature)
        approved, _ = TRUST.load(self.store, 'slsmassnotifyserver')
        self.assertEqual(len(approved['files']), 3000)
        pointer = (self.store / 'slsmassnotifyserver.active.json').read_bytes()
        archive, manifest, signature = self.publisher_fixture(extra_files=4999)
        with self.assertRaisesRegex(TRUST.TrustError, 'too many members'):
            TRUST.enroll_sls(self.store, archive, manifest, signature)
        self.assertEqual((self.store / 'slsmassnotifyserver.active.json').read_bytes(), pointer)

    def test_publisher_wrong_signature_archive_and_identity_fail_without_activation(self):
        archive, manifest, signature = self.publisher_fixture()
        signature.write_bytes(b'x' * 64)
        with self.assertRaisesRegex(TRUST.TrustError, 'signature verification'):
            TRUST.enroll_sls(self.store, archive, manifest, signature)
        self.assertFalse((self.store / 'slsmassnotifyserver.active.json').exists())
        archive, manifest, signature = self.publisher_fixture()
        archive.write_bytes(archive.read_bytes() + b'corruption')
        with self.assertRaisesRegex(TRUST.TrustError, 'archive hash mismatch'):
            TRUST.enroll_sls(self.store, archive, manifest, signature)
        self.assertFalse((self.store / 'slsmassnotifyserver.active.json').exists())


if __name__ == '__main__':
    unittest.main()
