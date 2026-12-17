#!/usr/bin/python3
"""Rebuild the standalone installer without invoking it or loading PBX state."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

TOOLS = Path(__file__).resolve().parent
RUNTIME = Path('slsmassnotifyserver/bin/sls_mass_notify')


class InstallerAssembly(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        tools = self.root / 'tools'
        tools.mkdir()
        for name in ('build_installer.py', 'install_release.sh'):
            shutil.copy2(TOOLS / name, tools / name)
        shutil.copytree(TOOLS / 'installer', tools / 'installer')
        (self.root / RUNTIME).mkdir(parents=True)
        for name in ('sls_resource_capacity.py', 'sls_apache_probe_inventory.py'):
            shutil.copy2(TOOLS.parent / RUNTIME / name, self.root / RUNTIME / name)
        self.script = tools / 'install_release.sh'

    def run_builder(self, *args):
        return subprocess.run([sys.executable, '-I', str(self.root / 'tools/build_installer.py'), *args],
                              cwd=self.root, capture_output=True, timeout=10)

    def test_reproduce_without_existing_output(self):
        expected = self.script.read_bytes()
        self.script.unlink()
        result = self.run_builder('--write')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.script.read_bytes(), expected)
        self.assertTrue(os.access(self.script, os.X_OK))
        first = self.script.stat()
        self.assertEqual(self.run_builder('--check').returncode, 0)
        self.assertEqual(self.script.stat().st_mtime_ns, first.st_mtime_ns)
        subprocess.run(['/bin/bash', '-n', self.script], timeout=10, check=True)

    def test_check_detects_drift_and_does_not_rewrite(self):
        for target in (self.script, self.root / RUNTIME / 'sls_resource_capacity.py',
                       self.root / RUNTIME / 'sls_apache_probe_inventory.py',
                       self.root / 'tools/installer/00-options.sh.in'):
            with self.subTest(target=target.name):
                before = target.read_bytes()
                target.write_bytes(before + b'# fixture edit\n')
                saved = self.script.read_bytes()
                self.assertNotEqual(self.run_builder('--check').returncode, 0)
                self.assertEqual(self.script.read_bytes(), saved)
                target.write_bytes(before)

    def test_incomplete_or_unexpected_inputs_preserve_previous_script(self):
        previous = self.script.read_bytes()
        extra = self.root / 'tools/installer/99-forgotten.sh.in'
        extra.write_bytes(b'ignored=1\n')
        self.assertNotEqual(self.run_builder('--write').returncode, 0)
        extra.unlink()
        apache = self.root / RUNTIME / 'sls_apache_probe_inventory.py'
        apache.write_bytes(apache.read_bytes() + b"# can\'t insert a quote in a single-quoted shell literal\n")
        self.assertNotEqual(self.run_builder('--write').returncode, 0)
        apache.unlink()
        self.assertNotEqual(self.run_builder('--write').returncode, 0)
        self.assertEqual(self.script.read_bytes(), previous)


if __name__ == '__main__':
    unittest.main()
