#!/usr/bin/python3
"""Assemble the standalone installer from reviewed shell and module sources."""
import argparse
import os
from pathlib import Path
import stat
import subprocess
import tempfile

TOOLS = Path(__file__).resolve().parent
OUTPUT = TOOLS / 'install_release.sh'
PARTS = TOOLS / 'installer'
RUNTIME = TOOLS.parent / 'slsmassnotifyserver/bin/sls_mass_notify'
SECTIONS = (
    '00-options', '01-recovery', '02-native-commands', '03-prerequisites',
    '04-apache', '05-rollback', '06-coordination', '07-asterisk',
    '08-capacity', '09-platform', '10-release', '11-settings',
    '12-activation', '13-integration', '14-verification', '15-main',
)


def source(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= 2**20:
        raise ValueError(f'Expected a regular source file at {path}')
    data = path.read_bytes()
    if not data.endswith(b'\n') or b'\r' in data or b'\0' in data:
        raise ValueError(f'Expected LF-terminated source at {path}')
    return data


def assemble():
    parts = [PARTS / (name + '.sh.in') for name in SECTIONS]
    if set(PARTS.glob('*.sh.in')) != set(parts):
        raise ValueError('Installer sections do not match the reviewed list')
    script = b'\n'.join(source(path) for path in parts)
    inventory = source(RUNTIME / 'sls_apache_probe_inventory.py')
    if not inventory.startswith(b'#!/usr/bin/python3\n') or b"'" in inventory:
        raise ValueError('Apache inventory must fit its single-quoted shell argument')
    capacity = source(RUNTIME / 'sls_resource_capacity.py')
    if b'\nSLS_RESOURCE_CAPACITY_PY\n' in capacity:
        raise ValueError('Unexpected end of the capacity heredoc')
    for marker, body in ((b'@@APACHE_INVENTORY@@\n', inventory.partition(b'\n')[2]),
                         (b'@@RESOURCE_CAPACITY@@\n', capacity)):
        if script.count(marker) != 1:
            raise ValueError('Expected exactly one ' + marker.decode().strip())
        script = script.replace(marker, body)
    subprocess.run(['/bin/bash', '-n'], input=script, check=True, timeout=15, env={'PATH': '/usr/bin:/bin'})
    return script


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--check', action='store_true', help='check the tracked installer without writing')
    mode.add_argument('--write', action='store_true', help='regenerate tools/install_release.sh')
    args = parser.parse_args()
    script = assemble()
    if args.check:
        if source(OUTPUT) != script:
            raise ValueError('Installer drift. Review the inputs and run python3 -I tools/build_installer.py --write')
        return
    # Compose and syntax-check everything before replacing the previous copy.
    with tempfile.TemporaryDirectory(dir=TOOLS) as folder:
        candidate = Path(folder) / OUTPUT.name
        candidate.write_bytes(script)
        candidate.chmod(0o755)
        os.replace(candidate, OUTPUT)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise SystemExit(str(exc)) from exc
