"""Production PHP exit classification and protected menu diagnostics."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
INSTALLER = (ROOT / 'tools/install_release.sh').read_text()
SECRET = 'local-exception-canary-must-stay-private'

class NativeMenuDiagnostics(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bootstrap = self.root / 'bootstrap.php'
        self.menu_function = INSTALLER.split('\nverify_framework_menu_registration() {', 1)[1].split('\nverify_install_cron() {', 1)[0].rstrip().removesuffix('}')
        self.menu_function = self.menu_function.replace('require "/etc/freepbx.conf";', 'require "' + str(self.bootstrap) + '";')

    def run_menu(self, mode):
        self.bootstrap.write_text('''<?php
namespace FreePBX\\modules { final class SlsFrameworkMenuDataException extends \\UnexpectedValueException {} }
namespace {
const SECRET = "local-exception-canary-must-stay-private";
function fail_local(){fwrite(STDERR,SECRET);echo SECRET;throw new \\RuntimeException(SECRET);}
if(getenv("MODE")==="bootstrap"){fail_local();}
if(getenv("MODE")==="early_success"){exit(0);}
class FreePBX {static function Create(){return new self();} function __get($name){
 if(getenv("MODE")==="lookup"){fail_local();}
 return new class {function verifyFrameworkMenuRegistration(){
   if(getenv("MODE")==="metadata"){fail_local();}
   if(getenv("MODE")==="data"){throw new \\FreePBX\\modules\\SlsFrameworkMenuDataException(SECRET);}
 }};}}
}
''')
        log = self.root/'protected.log'
        log.unlink(missing_ok=True)
        script = 'set -euo pipefail\nlog(){ echo "$*" >>"$LOG"; }\nverify_framework_menu_registration(){' + self.menu_function + '\n}\nverify_framework_menu_registration'
        run = subprocess.run(['bash','-c',script],capture_output=True,text=True,
                             env=dict(os.environ,MODE=mode,LOG=str(log)),timeout=10)
        text = (log.read_text() if log.exists() else '') + run.stdout + run.stderr
        self.assertNotIn(SECRET, text)
        return run.returncode, text

    def test_valid_registration(self):
        self.assertEqual(self.run_menu('ok')[0], 0)

    def test_each_failure_is_classified_and_persisted(self):
        for name,category in (('bootstrap','bootstrap'),('lookup','lookup'),('metadata','metadata'),('data','data'),('early_success','bootstrap')):
            with self.subTest(mode=name):
                code,text=self.run_menu(name)
                self.assertNotEqual(code,0)
                self.assertIn('framework_menu_'+category+'_failed',text)

    def test_normal_verification_invokes_classified_probe(self):
        verifier=INSTALLER.split('\nverify_install() {',1)[1].split('\n}\n',1)[0]
        self.assertIn('verify_framework_menu_registration ||',verifier)

if __name__=='__main__':unittest.main()
