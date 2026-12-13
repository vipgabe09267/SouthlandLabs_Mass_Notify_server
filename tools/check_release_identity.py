#!/usr/bin/python3
"""Bind compiled identities, the signed package, and installer release selection to module.xml."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import tarfile
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parents[1]
MODULE = 'slsmassnotifyserver'
VERSION = r'[0-9]{1,4}(?:\.[0-9]{1,4}){2}(?:-beta)?'
COMPONENTS = {
    'Slsmassnotifyserver.class.php': r"const MODULE_VERSION = '([^']+)';",
    'api/sls-mass-notify/index.php': r"'module_version'\s*=>\s*'([^']+)'",
    'bin/sls_mass_notify_update.sh': r'CURRENT_VERSION="\$\{SLS_MASS_NOTIFY_CURRENT_VERSION:-([^}]+)\}"',
    'views/help.php': r'The ([0-9.]+-beta) development revision',
    'views/other_settings.php': r'updates\[pinned_version\]"[^>]*? placeholder="([^"]+)"',
    'UpdatePolicy.php': r'Pin a release such as ([0-9.]+-beta),',
}
METADATA = {
    'docs/release-status.json': ('candidate_version',),
    'docs/openapi.json': ('info','version'),
    'docs/piper-sbom.cdx.json': ('metadata','component','version'),
}


PROBE_SOURCES = (
    'bin/sls_mass_notify/sls_apache_probe_inventory.py',
    'bin/sls_mass_notify/sls_install_doctor.py',
    'LocalWebProbe.php',
    'DesktopTransportProbe.php',
    'api/sipnotify/index.php',
    'api/sls-mass-notify/index.php',
)
CONFIG_READERS = (
    'api/sls-mass-notify/config-crypto.php',
    'bin/sls_mass_notify/sls_config_crypto.php',
    'bin/sls_mass_notify/sls_config_crypto.py',
)

# This helper decides which authenticated desktop stream or polling response
# satisfies installation. Review changes to it before signing a new package.
DESKTOP_TRANSPORT_SHA256 = 'fbb73c5f18a06666ec6929554034f4945a05bf661864c8915d86f5f588c66493'
RESOURCE_READER = 'bin/sls_mass_notify/sls_resource_capacity.py'
ADMIN_SOURCES = ('AdminWorkspace.php', 'bin/sls_mass_notify/sls_privileged_install.py',
                 'bin/sls_mass_notify/sls_installer_recovery.py')


def verify_admin_page(read_module, installer, page):
    """Pin the optional view through the signed installer and the authenticated module."""
    digest = hashlib.sha256(page).hexdigest().encode()
    if (not 0 < len(page) <= 14336 or b'<?' in page
            or any(token not in page for token in (b'@@NONCE@@',b'@@SECTIONS@@',b'@@LABEL@@',b'@@URL@@'))
            or re.findall(rb'^ADMIN_UI_SHA256="([a-f0-9]{64})"$',installer,re.M) != [digest]):
        raise ValueError('Optional administration page differs from the installer pin')
    for name in ADMIN_SOURCES:
        pattern = (rb"^    private const TEMPLATE_SHA256 = '([a-f0-9]{64})';$" if name.endswith('.php')
                   else rb"^ADMIN_UI_SHA256 = '([a-f0-9]{64})'$")
        if re.findall(pattern,read_module(name),re.M) != [digest]:
            raise ValueError('Optional administration page differs from ' + name)


def verify_configuration_readers(read_module, installer):
    crypto = read_module('api/sls-mass-notify/config-crypto.php')
    if read_module('bin/sls_mass_notify/sls_config_crypto.php') != crypto:
        raise ValueError('Installed and staged PHP configuration readers differ')
    reader_pins = {
        b'CONFIG_CRYPTO_PHP_SHA256': hashlib.sha256(crypto).hexdigest(),
        b'CONFIG_CRYPTO_BOOTSTRAP_SHA256': hashlib.sha256(read_module('bin/sls_mass_notify/sls_config_crypto.py')).hexdigest(),
        # Publisher-authenticated 0.2.0-beta. Recovery may find only this original cached reader.
        b'PUBLISHED_020_CONFIG_CRYPTO_SHA256': 'e944ceec47e3db62ae2071aac6d4368f40447764976d554ba4662c620b46a215',
    }
    for name, expected in reader_pins.items():
        found = re.findall(rb'^' + name + rb'="([0-9a-f]{64})"$', installer, re.M)
        if found != [expected.encode('ascii')]:
            raise ValueError('Installer configuration reader pin differs for ' + name.decode('ascii'))


def verify_probe_authority(read_module, installer):
    # Before activation the installer must carry its own sanitizer. Installed
    # diagnostics can only use a publisher-packaged copy of the same program.
    prefix = b"capture_local_web_probe_authority() {"
    start = b"| /usr/bin/python3 -I -c '\n"
    end = b"\n')\""
    capture = installer.partition(prefix)[2].partition(b'\n}\n')[0]
    program = capture.partition(start)[2].partition(end)
    if (not program[1] or read_module(PROBE_SOURCES[0]) != b'#!/usr/bin/python3\n' + program[0] + b'\n'):
        raise ValueError('Installed Apache authority parser differs from bootstrap')
    if hashlib.sha256(read_module('DesktopTransportProbe.php')).hexdigest() != DESKTOP_TRANSPORT_SHA256:
        raise ValueError('Desktop transport verification differs from its reviewed authority')
    helper = read_module('LocalWebProbe.php')
    digest = hashlib.sha256(helper).hexdigest().encode()
    bootstrap = installer.partition(b'authenticated_local_web_probe_program() {')[2].partition(b'\n}\n')[0]
    if (re.findall(rb"hashlib\.sha256\(source\)\.hexdigest\(\) != '([0-9a-f]{64})'",bootstrap) != [digest]
            or re.findall(rb"^PROBE_DIGEST = '([0-9a-f]{64})'$",read_module(PROBE_SOURCES[1]),re.M) != [digest]):
        raise ValueError('Installed route authority digest differs from bootstrap')
    # The legacy Apache aliases dispatch through the exact public and module
    # copies of these endpoints. Check the current pins alongside prior release
    # pins retained for rollback so a new endpoint cannot ship unrecognized.
    for name, constant in (('api/sipnotify/index.php', b'CURRENT_DESKTOP_INDEX_SHA256'),
                           ('api/sls-mass-notify/index.php', b'CURRENT_CONTROL_INDEX_SHA256')):
        index = read_module(name)
        pinned = re.findall(rb"^[ \t]*private const "+constant+rb" = '([a-f0-9]{64})';$", helper, re.M)
        if not 0 < len(index) <= 131072 or pinned != [hashlib.sha256(index).hexdigest().encode()]:
            raise ValueError('Legacy dispatcher authority differs from ' + name)


def source_version(root):
    value = ET.fromstring((root / MODULE / 'module.xml').read_bytes()).findtext('version')
    if not isinstance(value, str) or not re.fullmatch(VERSION, value):
        raise ValueError('Invalid module.xml release identity')
    return value


def verify(version, read_module, installer):
    if not re.fullmatch(VERSION, version):
        raise ValueError('Invalid candidate release identity')
    xml = ET.fromstring(read_module('module.xml'))
    if xml.findtext('rawname') != MODULE or xml.findtext('version') != version:
        raise ValueError('Invalid packaged module.xml identity')
    for path, pattern in COMPONENTS.items():
        if re.findall(pattern, read_module(path).decode()) != [version]:
            raise ValueError('Compiled release identity differs in ' + path)
    for path, fields in METADATA.items():
        item = json.loads(read_module(path))
        for field in fields:
            item = item.get(field) if isinstance(item, dict) else None
        if item != version:
            raise ValueError('Package metadata identity differs in ' + path)
    verify_configuration_readers(read_module, installer)
    verify_probe_authority(read_module, installer)
    marker = b"<<'SLS_RESOURCE_CAPACITY_PY'\n"
    end = b'\nSLS_RESOURCE_CAPACITY_PY\n'
    embedded, boundary, _ = installer.partition(marker)[2].partition(end)
    if installer.count(marker) != 1 or not boundary or embedded + b'\n' != read_module(RESOURCE_READER):
        raise ValueError('Packaged resource reader differs from the standalone installer')
    match = re.findall(r'^INSTALLER_RELEASE_VERSION="([^"]+)"$', installer.decode(), re.M)
    if match != [version]:
        raise ValueError('Standalone installer release identity differs')


def verify_package(root, package, version):
    if package.name != MODULE + '-' + version + '.tgz':
        raise ValueError('Package filename release identity differs')
    needed = {'module.xml', *COMPONENTS, *METADATA, *PROBE_SOURCES, *CONFIG_READERS, *ADMIN_SOURCES, RESOURCE_READER}
    body = {}
    with tarfile.open(package, 'r|gz') as archive:
        for index, member in enumerate(archive):
            if index >= 10000 or member.offset_data + member.size > 256 * 1024 * 1024:
                raise ValueError('Release identity archive exceeds inspection bounds')
            prefix = MODULE + '/'
            path = member.name[len(prefix):] if member.name.startswith(prefix) else ''
            if Path(path).name in ('sll-admin.html','admin-ui.html'):
                raise ValueError('The optional administration page must stay outside the module archive')
            if path in needed:
                if path in body or not member.isfile() or not 0 < member.size <= 8 * 1024 * 1024:
                    raise ValueError('Unsafe or duplicate package release identity member')
                body[path] = archive.extractfile(member).read(member.size)
    if set(body) != needed:
        raise ValueError('Missing packaged release identity member')
    installer = (root / 'tools/install_release.sh').read_bytes()
    verify(version, body.__getitem__, installer)
    page = package.parent / 'sll-admin.html'
    if page.is_symlink() or not page.is_file() or page.stat().st_size > 14336:
        raise ValueError('Stage the optional administration page next to the archive before signing')
    verify_admin_page(body.__getitem__, installer, page.read_bytes())


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--package', type=Path)
    args = parser.parse_args()
    version = source_version(ROOT)
    if args.package:
        verify_package(ROOT, args.package, version)
    else:
        verify(version, lambda path:(ROOT / MODULE / path).read_bytes(), (ROOT/'tools/install_release.sh').read_bytes())
        verify_admin_page(lambda path:(ROOT / MODULE / path).read_bytes(),
                          (ROOT/'tools/install_release.sh').read_bytes(),(ROOT/'tools/sll-admin.html').read_bytes())
    print('Installer and module release identities agree on ' + version + '.')
