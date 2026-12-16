#!/usr/bin/python3
"""Check single and combined FreePBX carriers without extracting private files."""
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

from verify_freepbx_backup import verify


class RetainedBackup(unittest.TestCase):
    def create(self, *, combined=False, omit='', changed='', stub=False):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path = Path(temp.name)/'backup.tgz'
        module = 'slsmassnotifyserver'
        folder = '/tmp/slsmassnotify-backup-job-' + 'a'*32
        with tarfile.open(path, 'w:gz') as archive:
            def add(name, raw):
                info = tarfile.TarInfo(name)
                info.size = len(raw)
                archive.addfile(info, io.BytesIO(raw))

            records = {'tones': [], 'schedule': None}
            files = []
            for key, kind, name in [('config','config','protected-config.json'),
                                    ('key','config-key','protected-config-key.json'),
                                    ('operational','operational','operational-evidence.jsonl')]:
                payload = key.encode()
                if key != omit and not stub:
                    add('files'+folder+'/'+name, b'changed' if changed == key else payload)
                records[key] = dict(archive_name=name, type='slsmassnotify-'+kind, bytes=len(payload),
                                    sha256=hashlib.sha256(payload).hexdigest())
                files.append(dict(pathto=folder, filename=name, type='slsmassnotify-'+kind))
            data = dict(configs=dict(native_backup=dict(schema_version=1, module=module, files=records)), files=files)
            if not stub:
                add('modulejson/Slsmassnotifyserver.json',json.dumps(data).encode())
            manifest = dict(modules=[dict(module=module)]) if combined else dict(module=dict(rawname=module),moddata=data)
            add('metadata.json',json.dumps(manifest).encode())
        return path

    def test_retained_files_match(self):
        for combined in (True,False):
            path = self.create(combined=combined)
            self.assertEqual(verify(path),3)
            self.assertEqual(list(path.parent.iterdir()), [path])

    def test_incomplete_or_changed_archive_is_rejected(self):
        for options in [dict(stub=True),dict(omit='key'),dict(changed='config'),dict(omit='operational')]:
            with self.subTest(options=options), self.assertRaises(ValueError):
                verify(self.create(**options))


if __name__ == '__main__':
    unittest.main()
