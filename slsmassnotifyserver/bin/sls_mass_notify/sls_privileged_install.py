#!/usr/bin/python3
"""Fixed SLL installation operations; no FreePBX/PHP bootstrap runs as root.

Executable and web bytes come only from the authenticated, protected SLL
release generation. Configuration supplies a bounded retention integer and an optional verified IANA
timezone, never commands, paths, service names or executable contents. No operations run on import.
"""
from __future__ import annotations

import argparse
from collections import deque
from contextlib import contextmanager, nullcontext
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path

import types
import pwd
import re
import selectors
import signal
import time
import stat
import subprocess
import sys
from urllib.parse import urlsplit

# -I ignores PYTHONDONTWRITEBYTECODE. Authenticated source generations must never
# acquire interpreter-generated files when importing the adjacent trust helper.
sys.dont_write_bytecode = True

DATA = '/var/lib/asterisk/SLS_Mass_Notifications_Plugin'
RUNTIME = '/usr/local/bin/sls_mass_notify'
WEB = '/var/www/html'
CONFIG = DATA + '/mass-notifications.config'
SERVICE = 'sls-mass-notify-phone-events.service'
SERVICE_PATH = '/etc/systemd/system/' + SERVICE
APACHE_PATH = '/etc/apache2/conf-available/sls-mass-notify.conf'
ADMIN_UI_PATH = '/etc/sls-mass-notify/admin-ui.html'
ADMIN_UI_SHA256 = '22feaa7b87a67f758f4858eca6e781a88f3dd869f173ab3ddb87d83f25e505b4'
LOGROTATE_PATH = '/etc/logrotate.d/sls-mass-notify'
SIGNER_PATH = '/usr/local/sbin/sign_sls_mass_notify_local_sig.sh'
CONSOLE_PATH = '/usr/local/bin/slsconsole'
# Exact historical implementations already recognized by both shell adapters.
# This permits replacement during an authenticated upgrade, never execution or
# trust in a locally modified wrapper. The new implementation comes from the
# authenticated candidate voice-installer heredoc below.
LEGACY_PIPER_WRAPPER_SHA256 = frozenset({
    'a2f9671cb1f69acc055a88f58b9fb610578f5efea43a047938b16ed8634f4d56',
    '97792a8e4ca9f3f48be0be0c24202921008807da030ac85438b58034f21130e4',
    '4c6c0dfe69c1b59b8650c0c5a9d38adf5a9c6cbe311c283a929a7fc5580015c0',
})
CRON_LINES = (
    '* * * * * /usr/bin/python3 -I /usr/local/bin/sls_mass_notify/sls_cron_runner.py maintenance >/dev/null 2>&1',
    '17 * * * * /usr/bin/python3 -I /usr/local/bin/sls_mass_notify/sls_cron_runner.py update >/dev/null 2>&1',
)
UNIT = '''# Managed by SLS Mass Notify Server
[Unit]
Description=SLL Mass Notify Server phone outcome collector
After=network.target asterisk.service freepbx.service
StartLimitIntervalSec=0

[Service]
Type=simple
User=asterisk
Group=asterisk
UMask=0027
CPUAccounting=yes
MemoryAccounting=yes
IOAccounting=yes
CPUWeight=50
IOWeight=50
ExecStart=/usr/bin/python3 -I /usr/local/bin/sls_mass_notify/sls_phone_events.py
Restart=on-failure
RestartSec=5
TimeoutStopSec=10
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/asterisk/SLS_Mass_Notifications_Plugin
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
RestrictSUIDSGID=yes
LockPersonality=yes

[Install]
WantedBy=multi-user.target
'''
APACHE = '''# SLL Mass Notify Server
<DirectoryMatch "^/var/www/html/admin/modules/\\.sls-mass-notify-recovery(?:\\.[A-Za-z0-9]{6,12})?(?:/|$)">
    Require all denied
    AllowOverride None
    Options -Indexes
</DirectoryMatch>
<Directory /var/www/html/api/sipnotify>
    Require all granted
    Options -Indexes
    AllowOverride All
    SetEnvIfNoCase Authorization "^(.*)$" HTTP_AUTHORIZATION=$1
</Directory>
<Directory /var/www/html/api/sls-mass-notify>
    Require all granted
    Options -Indexes
    AllowOverride All
    SetEnvIfNoCase Authorization "^(.*)$" HTTP_AUTHORIZATION=$1
</Directory>
<Directory /var/www/html/mass-notify>
    Require all granted
    Options -Indexes -MultiViews
    AllowOverride All
</Directory>
<Directory /var/www/html/sls_mass_notify>
    Require all granted
    Options -Indexes -MultiViews
    AllowOverride None
    RewriteEngine On
    RewriteRule ^assets/[A-Za-z0-9_.-]+\\.(?:png|jpg|svg|ico)$ - [END]
    RewriteRule ^([A-Za-z0-9][A-Za-z0-9_.-]{0,179}\\.(?:png|xml))$ /api/sls-mass-notify/media.php?file=$1 [END,QSA]
    RewriteRule ^ - [F,END]
</Directory>
'''


ADMIN_ALIAS = 'AliasMatch "^/sll-admin/?$" "/var/www/html/mass-notify/index.php"\n'
# Keep the UI choice in the same atomic, recoverable template as the alias.
BOTH_MARKER = '# SLL admin UI: both\n'
DEDICATED_APACHE = (APACHE + ADMIN_ALIAS).encode()
BOTH_APACHE = (APACHE + ADMIN_ALIAS + BOTH_MARKER).encode()
ADMIN_TEMPLATES = {'freepbx': APACHE.encode(), 'dedicated': DEDICATED_APACHE, 'both': BOTH_APACHE}


# Exact shipped Apache configuration from the supported tagged releases.
# A retained branding-only variant uses the same reviewed routing policy.
PREVIOUS_APACHE_SHA256 = {
    '43a77b85762961fdbe24ec35dc30f86834411a52465d323da2647698c0441855',
    'c21cb2809282c668afc8fcba44895262502a0e220e4ae68e07b49b5da6e453da',
    '5cad4bbc2930296e46eee5ea79e040d1f655c95f6b10563d6271c7dfceff5125',
    '23dd9491278059e35661c52f01f8b3cb6ac8aeb866245822d619becbbe9e769f',
}


def reviewed_apache_configuration(body):
    return body in ADMIN_TEMPLATES.values() or hashlib.sha256(body).hexdigest() in PREVIOUS_APACHE_SHA256


class InstallError(RuntimeError):
    pass


def load_trust():
    path = Path(__file__).with_name('sls_module_trust.py')
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_nlink != 1 or info.st_size > 256 * 1024:
            raise InstallError('unsafe root trust helper')
        body = bytearray()
        while len(body) <= 256 * 1024:
            chunk = os.read(descriptor, 65536)
            if not chunk: break
            body.extend(chunk)
        after = os.fstat(descriptor)
        if len(body) != info.st_size or (info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise InstallError('root trust helper changed during inspection')
    finally: os.close(descriptor)
    module = types.ModuleType('_sls_root_module_trust'); module.__file__ = str(path)
    exec(compile(body, str(path), 'exec'), module.__dict__)
    return module


def protect_entrypoint():
    """Check before importing another root program; no web-writable parents."""
    for path in (Path(__file__).absolute(), Path(__file__).absolute().with_name('sls_module_trust.py')):
        for item in [path] + list(path.parents)[:-1]:
            info = item.lstat()
            if (stat.S_ISLNK(info.st_mode) or info.st_uid != 0
                    or info.st_mode & 0o022 and not (item != path and info.st_mode & stat.S_ISVTX)):
                raise InstallError('privileged installer or parent is writable outside root')
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise InstallError('privileged installer helper is not a single-link regular file')


class Files:
    """Descriptor-relative fixed destination operations; prefix is test-only."""
    def __init__(self, prefix=Path('/')):
        self.prefix = Path(prefix)
        if not self.prefix.is_absolute():
            raise InstallError('filesystem root must be absolute')
        self.account = pwd.getpwnam('asterisk')

    @staticmethod
    def mount_id(descriptor):
        """Return the kernel mount identity for an already opened object."""
        try:
            with open(f'/proc/self/fdinfo/{descriptor}', encoding='ascii') as details:
                for line in details:
                    if line.startswith('mnt_id:'):
                        value = line.split(':', 1)[1].strip()
                        if value.isdigit(): return int(value)
        except (OSError, ValueError) as error:
            raise InstallError('unable to verify managed mount boundary') from error
        raise InstallError('unable to verify managed mount boundary')

    def path(self, path):
        path = Path(path)
        if not path.is_absolute() or '..' in path.parts:
            raise InstallError('noncanonical destination')
        return self.prefix.joinpath(*path.parts[1:])

    def directory(self, path, *, create=False, own_new_leaf=False):
        target = self.path(path)
        protected = str(path).startswith(('/usr/', '/etc/'))
        if own_new_leaf and (protected or not create):
            raise InstallError('service ownership requires an unprotected creation target')
        parts = target.parts[1:]
        fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            for depth, part in enumerate(parts, start=1):
                created = False
                if create:
                    try:
                        os.mkdir(part, 0o755, dir_fd=fd)
                        created = True
                    except FileExistsError: pass
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                os.close(fd); fd = child
                info = os.fstat(fd)
                if protected and (info.st_uid != 0 or info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX):
                    raise InstallError('privileged destination ancestor is writable outside root: ' + str(target))
                if created:
                    if info.st_uid != os.geteuid():
                        raise InstallError('new destination ancestor changed ownership: ' + str(target))
                    # mkdir applies the caller's private umask. Honor the
                    # declared traversal mode only for ancestors we created;
                    # existing platform/private directories retain their mode.
                    if own_new_leaf and depth == len(parts):
                        os.fchown(fd, self.account.pw_uid, self.account.pw_gid)
                    os.fchmod(fd, 0o755)
            result, fd = fd, -1
            return result
        finally:
            if fd >= 0: os.close(fd)

    def metadata(self, path):
        parent = self.directory(str(Path(path).parent))
        try:
            try: return os.stat(Path(path).name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError: return None
        finally: os.close(parent)

    def mkdir(self, path, mode, user=False):
        fd = self.directory(path, create=True)
        try:
            info = os.fstat(fd)
            if info.st_uid not in ((0, self.account.pw_uid) if user else (0,)):
                raise InstallError('unexpected directory owner: ' + path)
            os.fchown(fd, self.account.pw_uid if user else 0, self.account.pw_gid if user else 0)
            os.fchmod(fd, mode)
        finally: os.close(fd)

    @staticmethod
    def regular(info):
        return stat.S_ISREG(info.st_mode) and info.st_nlink == 1

    def read(self, path, limit=64 * 1024 * 1024):
        parent = self.directory(str(Path(path).parent)); fd = -1
        try:
            fd = os.open(Path(path).name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
            info = os.fstat(fd); current = os.stat(Path(path).name, dir_fd=parent, follow_symlinks=False)
            if not self.regular(info) or info.st_size > limit or (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino):
                raise InstallError('unsafe or oversized file: ' + path)
            with os.fdopen(fd, 'rb') as stream:
                fd = -1; body = stream.read(limit + 1); after = os.fstat(stream.fileno())
            if len(body) > limit or (info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                raise InstallError('file changed during read: ' + path)
            return body
        finally:
            if fd >= 0: os.close(fd)
            os.close(parent)

    def write(self, path, body, mode, *, user=False, preserve=False, reviewed=None, expected=None):
        parent = self.directory(str(Path(path).parent), create=True)
        name = Path(path).name; temporary = None; fd = -1
        try:
            try: existing = os.stat(name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError: existing = None
            if expected is not None:
                actual=(existing.st_dev,existing.st_ino,existing.st_size,existing.st_mtime_ns,existing.st_ctime_ns,existing.st_nlink,
                        existing.st_uid,existing.st_gid,stat.S_IMODE(existing.st_mode)) if existing else None
                if actual!=expected.get('identity'):
                    raise InstallError('configuration changed after protected preparation: '+path)
            if existing is not None:
                if reviewed is not None and (existing.st_uid,existing.st_gid,stat.S_IMODE(existing.st_mode))!=(0,0,0o644):
                    raise InstallError('refusing unexpected managed configuration ownership or permissions: '+path)
                if not self.regular(existing) or existing.st_uid not in (0, self.account.pw_uid):
                    raise InstallError('refusing unsafe existing destination: ' + path)
                if preserve: return
                if reviewed is not None and not reviewed(self.read(path)):
                    raise InstallError('refusing unrelated or independently edited configuration: ' + path)
            proposed = '.sls-install-' + os.urandom(12).hex()
            fd = os.open(proposed, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=parent)
            temporary = proposed
            with os.fdopen(fd, 'wb') as stream:
                fd = -1; stream.write(body); stream.flush()
                os.fchown(stream.fileno(), self.account.pw_uid if user else 0, self.account.pw_gid if user else 0)
                os.fchmod(stream.fileno(), mode); os.fsync(stream.fileno())
            if reviewed is not None and existing is None:
                # Publish without replacing a file created after admission.
                os.link(temporary,name,src_dir_fd=parent,dst_dir_fd=parent,follow_symlinks=False)
                os.unlink(temporary,dir_fd=parent)
            else:
                if reviewed is not None:
                    current=os.stat(name,dir_fd=parent,follow_symlinks=False)
                    if ((existing.st_dev,existing.st_ino,existing.st_ctime_ns) !=
                            (current.st_dev,current.st_ino,current.st_ctime_ns)):
                        raise InstallError('configuration changed during installation: ' + path)
                os.replace(temporary, name, src_dir_fd=parent, dst_dir_fd=parent)
            temporary = None; os.fsync(parent)
        finally:
            if fd >= 0: os.close(fd)
            if temporary is not None:
                try: os.unlink(temporary, dir_fd=parent)
                except FileNotFoundError: pass
            os.close(parent)

    def touch(self, path):
        try: self.secure_file(path, 0o640, user=True)
        except FileNotFoundError:
            self.write(path, b'', 0o640, user=True, preserve=True)
            self.secure_file(path, 0o640, user=True)

    def secure_file(self, path, mode, *, user=False):
        parent = self.directory(str(Path(path).parent)); fd = -1
        try:
            fd = os.open(Path(path).name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
            info = os.fstat(fd); current = os.stat(Path(path).name, dir_fd=parent, follow_symlinks=False)
            if (not self.regular(info) or info.st_uid not in (0, self.account.pw_uid)
                    or (info.st_dev, info.st_ino, info.st_nlink) != (current.st_dev, current.st_ino, current.st_nlink)):
                raise InstallError('unsafe file permission target: ' + path)
            os.fchown(fd, self.account.pw_uid if user else 0, self.account.pw_gid if user else 0)
            os.fchmod(fd, mode)
        finally:
            if fd >= 0: os.close(fd)
            os.close(parent)

    def sound_link(self, path):
        parent = self.directory(str(Path(path).parent), create=True)
        name = Path(path).name
        try:
            try: info = os.stat(name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError: info = None
            if info is not None:
                if not stat.S_ISLNK(info.st_mode) or os.readlink(name, dir_fd=parent) != DATA + '/sounds':
                    raise InstallError('refusing unrelated Asterisk sound path: ' + path)
            else:
                os.symlink(DATA + '/sounds', name, dir_fd=parent)
            os.chown(name, self.account.pw_uid, self.account.pw_gid, dir_fd=parent, follow_symlinks=False)
        finally: os.close(parent)

    def cleanup_legacy_links(self):
        """Unlink only named obsolete aliases; never inspect their targets."""
        try:
            parent = self.directory(DATA + '/links')
        except FileNotFoundError:
            return
        try:
            info = os.fstat(parent)
            if info.st_uid not in (0, self.account.pw_uid) or info.st_mode & 0o022:
                raise InstallError('legacy alias directory has unsafe ownership or permissions')
            for name in ('freepbx-module-nwsalerts', 'dashboard-announcement-section.php',
                         'dashboard-announcement-view.php', 'dedicated-sounds', 'live-nws-poller',
                         'manual-nws-test', 'mass-notify-api', 'visual-sip-notify-sender', 'web-assets'):
                try: entry = os.stat(name, dir_fd=parent, follow_symlinks=False)
                except FileNotFoundError: continue
                if stat.S_ISLNK(entry.st_mode):
                    os.unlink(name, dir_fd=parent)
            os.fsync(parent)
        finally:
            os.close(parent)

    def piper_compatibility(self, *, apply=False):
        """Inspect only the three-entry compatibility alias; never adopt a venv.

        A service-owned legacy alias is replaced with a newly constructed tree.
        Original metadata is retained in root-private migration storage. The
        real executable environment remains subject to separate strict checks.
        """
        try:
            parent = self.directory(DATA + '/piper')
        except FileNotFoundError:
            return
        handles = []
        stage = None
        try:
            parent_info = os.fstat(parent)
            if parent_info.st_uid not in (0, self.account.pw_uid) or parent_info.st_mode & 0o022:
                raise InstallError('unsafe Piper state parent; preserve it and correct its ownership/permissions')
            try:
                before = os.stat('venv', dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                return
            record = {}
            directories = []
            def inspect(fd, name, relative):
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, self.account.pw_uid)
                        or info.st_gid not in (0, self.account.pw_gid) or info.st_mode & 0o7022
                        or info.st_dev != parent_info.st_dev):
                    raise InstallError('Piper compatibility path is not the supported wrapper-only layout: ' + relative)
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                handles.append(child)
                opened = os.fstat(child)
                if (info.st_dev, info.st_ino, info.st_ctime_ns) != (opened.st_dev, opened.st_ino, opened.st_ctime_ns):
                    raise InstallError('Piper compatibility directory changed during inspection')
                directories.append((fd, name, child, info))
                record[relative] = {'uid': info.st_uid, 'gid': info.st_gid, 'mode': stat.S_IMODE(info.st_mode)}
                return child
            venv = inspect(parent, 'venv', 'venv')
            if set(os.listdir(venv)) != {'bin'}:
                raise InstallError('Piper compatibility venv must contain only bin/piper -> /usr/local/bin/piper; unknown contents were preserved')
            binary = inspect(venv, 'bin', 'venv/bin')
            if set(os.listdir(binary)) != {'piper'}:
                raise InstallError('Piper compatibility bin must contain only the known piper symlink; unknown contents were preserved')
            link = os.stat('piper', dir_fd=binary, follow_symlinks=False)
            if (not stat.S_ISLNK(link.st_mode) or link.st_nlink != 1 or link.st_dev != parent_info.st_dev
                    or link.st_uid not in (0, self.account.pw_uid) or link.st_gid not in (0, self.account.pw_gid)
                    or os.readlink('piper', dir_fd=binary) != '/usr/local/bin/piper'):
                raise InstallError('Piper compatibility link target is unrecognized; it was not followed or changed')
            record['venv/bin/piper'] = {'uid': link.st_uid, 'gid': link.st_gid, 'target': '/usr/local/bin/piper'}
            if not apply or all(info.st_uid == info.st_gid == 0 and stat.S_IMODE(info.st_mode) == 0o755 for _, _, _, info in directories) and link.st_uid == link.st_gid == 0:
                return
            self.mkdir('/var/lib/sls-mass-notify-piper-migrations', 0o700)
            body = (json.dumps({'schema': 1, 'layout': record}, sort_keys=True) + '\n').encode()
            self.write('/var/lib/sls-mass-notify-piper-migrations/' + hashlib.sha256(body).hexdigest() + '.json', body, 0o600, preserve=True)
            stage = '.sls-compat-' + os.urandom(12).hex()
            os.mkdir(stage, 0o700, dir_fd=parent)
            staging = os.open(stage, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            try:
                os.mkdir('bin', 0o755, dir_fd=staging)
                newbin = os.open('bin', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=staging)
                try:
                    os.symlink('/usr/local/bin/piper', 'piper', dir_fd=newbin)
                    os.fchmod(newbin, 0o755)
                    os.fsync(newbin)
                finally:
                    os.close(newbin)
                os.fchmod(staging, 0o755)
                os.fsync(staging)
                for fd, name, child, info in directories:
                    current = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    if (info.st_dev, info.st_ino, info.st_ctime_ns) != (current.st_dev, current.st_ino, current.st_ctime_ns):
                        raise InstallError('Piper compatibility layout changed before migration')
                current = os.stat('piper', dir_fd=binary, follow_symlinks=False)
                if (link.st_dev, link.st_ino, link.st_ctime_ns) != (current.st_dev, current.st_ino, current.st_ctime_ns) or os.readlink('piper', dir_fd=binary) != '/usr/local/bin/piper':
                    raise InstallError('Piper compatibility link changed before migration')
                libc = ctypes.CDLL(None, use_errno=True)
                rename = libc.renameat2
                rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
                rename.restype = ctypes.c_int
                if rename(parent, b'venv', parent, stage.encode(), 2):
                    raise OSError(ctypes.get_errno(), 'Piper compatibility exchange failed')
                moved = os.stat(stage, dir_fd=parent, follow_symlinks=False)
                if (moved.st_dev, moved.st_ino) != (before.st_dev, before.st_ino):
                    raise InstallError('Piper compatibility path changed during migration; retain the installer recovery snapshot')
                # Remove only validated names through the already held descriptors.
                os.unlink('piper', dir_fd=binary)
                os.rmdir('bin', dir_fd=venv)
                os.rmdir(stage, dir_fd=parent)
                stage = None
                os.fsync(parent)
            finally:
                os.close(staging)
        finally:
            if stage is not None:
                # A failed exchange may leave a bounded alias behind. Remove
                # only the known three-entry layout, without following links.
                cleanup = os.open(stage, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
                try:
                    if set(os.listdir(cleanup)) == {'bin'}:
                        cleanup_bin = os.open('bin', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=cleanup)
                        try:
                            if (set(os.listdir(cleanup_bin)) == {'piper'}
                                    and stat.S_ISLNK(os.stat('piper', dir_fd=cleanup_bin, follow_symlinks=False).st_mode)
                                    and os.readlink('piper', dir_fd=cleanup_bin) == '/usr/local/bin/piper'):
                                os.unlink('piper', dir_fd=cleanup_bin)
                        finally: os.close(cleanup_bin)
                        os.rmdir('bin', dir_fd=cleanup)
                    if not os.listdir(cleanup): os.rmdir(stage, dir_fd=parent)
                finally: os.close(cleanup)
            for descriptor in reversed(handles):
                os.close(descriptor)
            os.close(parent)

    def state_metadata(self, descriptor, mode):
        """Do not change ctime when the requested metadata is already correct."""
        info = os.fstat(descriptor)
        if (info.st_uid, info.st_gid) != (self.account.pw_uid, self.account.pw_gid):
            os.fchown(descriptor, self.account.pw_uid, self.account.pw_gid)
        if stat.S_IMODE(os.fstat(descriptor).st_mode) != mode:
            os.fchmod(descriptor, mode)

    @staticmethod
    def collector_entry(name):
        """Return only the fixed collector writer mutex and temporary layout."""
        if name in ('phone-admission.json', 'phone-admission.lock', '.phone-admission-required'):
            return 'phone-admission.lock', b'', False
        if re.fullmatch(r'\.phone-admission-[a-f0-9]{32}', name):
            return 'phone-admission.lock', b'', True
        for cache in ('phone-collector-heartbeat.json', 'phone-collector-display.json'):
            temporary = re.fullmatch(r'\.' + re.escape(cache) + r'\.[a-f0-9]{32}\.tmp', name) is not None
            if name in (cache, cache + '.lock') or temporary:
                return cache + '.lock', b'SLS_JSON_V1\n', temporary
        return None

    @contextmanager
    def collector_mutex(self, parent, name, marker, root_mount):
        """Lease the existing permanent writer inode; never invent a lost lock."""
        try:
            lock = os.open(name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        except FileNotFoundError:
            raise InstallError('collector state is missing its permanent mutex: ' + name) from None
        try:
            before = os.fstat(lock)
            def checked():
                info = os.fstat(lock)
                named = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if (not self.regular(info) or info.st_uid not in (0, self.account.pw_uid)
                        or info.st_gid not in (0, self.account.pw_gid)
                        or stat.S_IMODE(info.st_mode) not in (0o600, 0o640, 0o644)
                        or info.st_size > len(marker)
                        or (info.st_dev, info.st_ino) != (before.st_dev, before.st_ino)
                        or (info.st_dev, info.st_ino) != (named.st_dev, named.st_ino)
                        or self.mount_id(lock) != root_mount):
                    raise InstallError('unsafe collector writer mutex: ' + name)
            checked()
            deadline = time.monotonic() + 5
            while True:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise InstallError('collector writer mutex remained busy: ' + name) from None
                    time.sleep(.01)
            checked()
            if not marker.startswith(os.read(lock, len(marker) + 1)):
                raise InstallError('collector writer mutex marker is malformed: ' + name)
            self.state_metadata(lock, 0o640)
            yield
            checked()
        finally:
            os.close(lock)

    def secure_tree(self, path, *, public=False):
        """Repair only ordinary SLL state; never traverse dependency links."""
        root = self.directory(path)
        root_mount = self.mount_id(root)
        visited = 0
        restore_staging = '.sll-native-restore' if str(path) == DATA and not public else None
        private_roots = ('event-log-recovery', 'sms', 'recovery-archives', 'enterprise-state',
                         'control-idempotency', 'enterprise-operations', 'enterprise-integrations',
                         'enterprise-cluster', 'enterprise-floorplans', 'incidents/archive', 'sounds/voicemail')
        private_markers = {'.enterprise-state-required', '.control-idempotency-required',
                           '.enterprise-operations-required', '.enterprise-integrations-required',
                           '.enterprise-cluster-required.json', '.incident-replay-required',
                           '.audit-separation-required', 'incidents/admission.lock',
                           'incidents/.archive-required'}
        def private(relative):
            return relative in private_markers or relative.startswith('.freepbx-restore-stage-') or any(
                relative == name or relative.startswith(name + '/') for name in private_roots)
        def visit(fd, relative=''):
            nonlocal visited
            info = os.fstat(fd)
            if info.st_uid not in (0, self.account.pw_uid):
                raise InstallError('unexpected state directory owner: ' + relative)
            for name in os.listdir(fd):
                visited += 1
                if visited > 25000:
                    raise InstallError('SLL state exceeds safe entry limit')
                rel = relative + '/' + name if relative else name
                collector = self.collector_entry(name) if not public and str(path) == DATA and not relative else None
                lease = self.collector_mutex(fd, collector[0], collector[1], root_mount) if collector else nullcontext()
                with lease:
                    try:
                        before = os.stat(name, dir_fd=fd, follow_symlinks=False)
                        if collector and not self.regular(before):
                            raise InstallError('unsafe collector state entry: ' + rel)
                        if not public and rel == 'piper/venv':
                            if not stat.S_ISDIR(before.st_mode) or before.st_uid != 0 or before.st_gid != 0 or before.st_mode & 0o022:
                                raise InstallError('unsafe Piper compatibility directory')
                            continue
                        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
                        if stat.S_ISDIR(before.st_mode): flags |= os.O_DIRECTORY
                        elif not self.regular(before):
                            raise InstallError('unsafe SLL state entry: ' + rel)
                        child = os.open(name, flags, dir_fd=fd)
                        try:
                            opened = os.fstat(child)
                            current = os.stat(name, dir_fd=fd, follow_symlinks=False)
                            if ((opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
                                    or (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino)
                                    or opened.st_uid not in (0, self.account.pw_uid)):
                                raise InstallError('SLL state changed during permission repair: ' + rel)
                            if self.mount_id(child) != root_mount:
                                raise InstallError('SLL state crosses a managed mount boundary: ' + rel)
                            if rel == restore_staging:
                                if not stat.S_ISDIR(opened.st_mode):
                                    raise InstallError('native restore staging is not a directory')
                                # FreePBX Backup may drop uid without installing the service groups.
                                # New restore inodes must inherit the canonical gid. Leave any active
                                # transaction or retained recovery evidence inside entirely alone.
                                self.state_metadata(child, 0o2700)
                                continue
                            if stat.S_ISDIR(opened.st_mode): visit(child, rel)
                            else:
                                if not self.regular(opened): raise InstallError('unsafe SLL state file: ' + rel)
                                mode = 0o644 if public or rel.startswith(('sounds/', 'piper/voices/')) else 0o640
                                if not public and private(rel):
                                    mode = 0o600
                                self.state_metadata(child, mode)
                        finally: os.close(child)
                    except FileNotFoundError:
                        # A failed writer closes its mutex before unlinking its
                        # uncommitted temporary. No canonical/unknown/public
                        # name receives this exception.
                        if not collector or not collector[2]:
                            raise
            mode = 0o755 if public or relative not in ('', 'sipnotify', 'config-backups', 'piper', 'cron-diagnostics') else 0o750
            if not public and private(relative):
                mode = 0o700
            self.state_metadata(fd, mode)
        try:
            if restore_staging:
                try: os.mkdir(restore_staging, 0o700, dir_fd=root)
                except FileExistsError: pass
            visit(root)
        finally: os.close(root)

    def prune(self, path, expected, *, preserve=()):
        root = self.directory(path)
        root_mount = self.mount_id(root)
        count = 0
        def visit(fd, prefix=''):
            nonlocal count
            for name in os.listdir(fd):
                count += 1
                if count > 20000: raise InstallError('managed directory exceeds safe inventory limit')
                rel = prefix + name
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if not prefix and name in preserve:
                    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                        raise InstallError('preserved dependency directory is unsafe: ' + rel)
                    continue
                if stat.S_ISDIR(info.st_mode):
                    child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                    try:
                        opened = os.fstat(child)
                        if ((opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)
                                or self.mount_id(child) != root_mount):
                            raise InstallError('managed runtime crosses a mount boundary: ' + rel)
                        visit(child, rel + '/')
                    finally: os.close(child)
                    if not any(item.startswith(rel + '/') for item in expected):
                        current = os.stat(name, dir_fd=fd, follow_symlinks=False)
                        if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
                            raise InstallError('managed runtime changed before pruning: ' + rel)
                        os.rmdir(name, dir_fd=fd)
                elif not self.regular(info):
                    raise InstallError('unsafe managed runtime entry: ' + rel)
                elif rel not in expected:
                    child = os.open(name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
                    try:
                        opened = os.fstat(child)
                        if ((opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)
                                or self.mount_id(child) != root_mount):
                            raise InstallError('managed runtime crosses a mount boundary: ' + rel)
                        current = os.stat(name, dir_fd=fd, follow_symlinks=False)
                        if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
                            raise InstallError('managed runtime changed before pruning: ' + rel)
                    finally: os.close(child)
                    os.unlink(name, dir_fd=fd)
        try: visit(root)
        finally: os.close(root)


PRIVATE_INSTALL_TEMP = '/var/spool/sls-mass-notify-installer-tmp'


def _private_spool_parent(root):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    root = Path(root)
    if root.resolve() != root:
        raise ValueError('private installer workspace IO root is not canonical')
    descriptor = os.open(root, flags)
    try:
        for component in ('var', 'spool'):
            before = os.fstat(descriptor)
            if before.st_uid != 0 or before.st_mode & 0o022:
                raise ValueError('unsafe private installer workspace ancestor')
            named = os.stat(component, dir_fd=descriptor, follow_symlinks=False)
            child = os.open(component, flags, dir_fd=descriptor)
            opened = os.fstat(child)
            if (named.st_dev, named.st_ino, named.st_uid, named.st_gid, named.st_mode) != (opened.st_dev, opened.st_ino, opened.st_uid, opened.st_gid, opened.st_mode):
                os.close(child)
                raise ValueError('private installer workspace ancestor changed')
            os.close(descriptor)
            descriptor = child
        parent = os.fstat(descriptor)
        if parent.st_uid != 0 or parent.st_mode & 0o022:
            raise ValueError('unsafe private installer workspace parent')
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def private_install_temporary_state(root=Path('/'), *, allow_missing=False):
    """Read only the fixed scratch role; root is an IO root for namespace fixtures."""
    account = pwd.getpwnam('asterisk')
    if account.pw_uid <= 0 or account.pw_gid <= 0:
        raise ValueError('private installer workspace requires a nonroot native account')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    stamp = lambda info: {key: getattr(info, 'st_' + key) for key in ('dev', 'ino', 'uid', 'gid', 'mode')}
    descriptor = _private_spool_parent(root)
    leaf = None
    try:
        parent = os.fstat(descriptor)
        if parent.st_uid != 0 or parent.st_mode & 0o022:
            raise ValueError('unsafe private installer workspace parent')
        name = Path(PRIVATE_INSTALL_TEMP).name
        try:
            leaf = os.open(name, flags, dir_fd=descriptor)
        except FileNotFoundError:
            if not allow_missing:
                raise
        identity = None
        if leaf is not None:
            info = os.fstat(leaf)
            if (info.st_uid != 0 or info.st_gid != account.pw_gid
                    or stat.S_IMODE(info.st_mode) != 0o710
                    or stamp(info) != stamp(os.stat(name, dir_fd=descriptor, follow_symlinks=False))):
                raise ValueError('private installer workspace must be root:native-primary-GID mode0710')
            identity = stamp(info)
        capacity = os.fstatvfs(leaf if leaf is not None else descriptor)
        if stamp(parent) != stamp(os.fstat(descriptor)):
            raise ValueError('private installer workspace parent changed')
        return {'path': PRIVATE_INSTALL_TEMP, 'exists': leaf is not None,
                'uid': account.pw_uid, 'gid': account.pw_gid, 'identity': identity, 'parent_identity': stamp(parent),
                'allocation_unit': max(4096, capacity.f_frsize),
                'available_bytes': capacity.f_bavail * capacity.f_frsize,
                'available_inodes': capacity.f_favail if capacity.f_files else None,
                'read_only': bool(capacity.f_flag & os.ST_RDONLY)}
    finally:
        if leaf is not None:
            os.close(leaf)
        os.close(descriptor)


def protected_ca_bundle(value):
    """Resolve CA aliases through root-controlled directories, including their link targets."""
    source = Path(value)
    if not source.is_absolute():
        raise ValueError
    current = Path('/')
    pending = deque(source.parts[1:])
    links = 0
    while pending:
        component = pending.popleft()
        if component == '..':
            current = current.parent
            continue
        candidate = current / component
        info = candidate.lstat()
        if info.st_uid != 0:
            raise ValueError
        if stat.S_ISLNK(info.st_mode):
            links += 1
            if links > 40:
                raise ValueError
            target = candidate.readlink()
            if target.is_absolute():
                current = Path('/')
            parts = target.parts[1:] if target.is_absolute() else target.parts
            pending.extendleft(reversed(parts))
            continue
        if pending and (not stat.S_ISDIR(info.st_mode)
                        or (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX)):
            raise ValueError
        current = candidate
    info = current.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
            or not 0 < info.st_size <= 16 * 1024 * 1024):
        raise ValueError
    descriptor = os.open(current, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        opened = os.fstat(descriptor)
        if ((opened.st_dev, opened.st_ino, opened.st_ctime_ns)
                != (info.st_dev, info.st_ino, info.st_ctime_ns)):
            raise ValueError
    finally:
        os.close(descriptor)
    return str(current)


def operator_download_environment():
    proxies = ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy')
    bypass = ('NO_PROXY', 'no_proxy')
    certificates = ('SSL_CERT_FILE', 'PIP_CERT', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE')
    result = {}
    for name in (*proxies, *bypass, *certificates):
        value = os.environ.get(name)
        if not value:
            continue
        try:
            if (len(os.fsencode(value)) > (16384 if name in bypass else 8192)
                    or any(ord(char) < 32 or ord(char) == 127 for char in value)):
                raise ValueError
            if name in certificates:
                value = protected_ca_bundle(value)
            elif name in proxies:
                proxy = urlsplit(value)
                if (proxy.scheme not in ('http', 'https') or not proxy.hostname
                        or proxy.port == 0 or any(char.isspace() for char in value)):
                    raise ValueError
        except (OSError, ValueError):
            # URL parsing and filesystem errors can contain proxy passwords or private paths.
            raise InstallError('Invalid installer download setting ' + name) from None
        result[name] = value
    return result


def runner(arguments, *, timeout=30, input=None, allowed=(0,), network=False):
    """Bound stdout/stderr while a command runs, including failure/timeout paths."""
    if type(network) is not bool or (network and os.geteuid() != 0):
        raise InstallError('Protected download settings require an explicit root operation')
    temporary = os.environ.get('TMPDIR', '/tmp')
    if temporary not in ('/tmp', '/var/tmp', PRIVATE_INSTALL_TEMP):
        raise InstallError('unsupported protected installation workspace')
    if temporary == PRIVATE_INSTALL_TEMP:
        try:
            private_install_temporary_state()
        except (OSError, ValueError, KeyError) as error:
            raise InstallError('unsafe fixed private installation workspace') from error
    else:
        for path in (Path(temporary), *Path(temporary).parents):
            info = path.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                    or (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX)):
                raise InstallError('unsafe protected installation workspace')
    download = operator_download_environment() if network else {}
    process = subprocess.Popen(arguments, stdin=subprocess.PIPE if input is not None else subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
                               env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8', 'TMPDIR': temporary,
                                    'ORT_DISABLE_TELEMETRY': '1', **download})
    output = {'stdout': bytearray(), 'stderr': bytearray()}
    deadline = time.monotonic() + timeout
    pending = memoryview(input or b'')
    try:
        with selectors.DefaultSelector() as selector:
            for label in ('stdout', 'stderr'):
                stream = getattr(process, label)
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ, label)
            if process.stdin is not None:
                os.set_blocking(process.stdin.fileno(), False)
                if pending: selector.register(process.stdin, selectors.EVENT_WRITE, 'stdin')
                else: process.stdin.close()
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0: raise subprocess.TimeoutExpired(arguments, timeout)
                for key, event in selector.select(min(remaining, 1)):
                    if key.data == 'stdin':
                        try: pending = pending[os.write(key.fd, pending[:65536]):]
                        except BrokenPipeError: pending = pending[:0]
                        if not pending:
                            selector.unregister(key.fileobj); key.fileobj.close()
                        continue
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        selector.unregister(key.fileobj); key.fileobj.close(); continue
                    if len(output[key.data]) + len(chunk) > 1024 * 1024:
                        raise InstallError('system command exceeded 1 MiB ' + key.data + ' limit: ' + Path(arguments[0]).name)
                    output[key.data].extend(chunk)
            remaining = deadline - time.monotonic()
            if remaining <= 0: raise subprocess.TimeoutExpired(arguments, timeout)
            code = process.wait(timeout=remaining)
    except BaseException:
        try: os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError: pass
        try: process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try: os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError: pass
            process.wait()
        raise
    finally:
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream is not None and not stream.closed: stream.close()
    result = subprocess.CompletedProcess(arguments, code, bytes(output['stdout']), bytes(output['stderr']))
    if code not in allowed:
        if download:
            # Clients can print credentials in several encodings. Report the fixed
            # phase and exit status without relaying client-controlled error text.
            phase = 'Piper runtime' if '--runtime-only' in arguments else 'Piper dependencies'
            raise InstallError(f'{phase} failed with exit {code} using operator download settings')
        detail = result.stderr.decode('utf-8', 'replace').strip()[-500:]
        raise InstallError(f'{Path(arguments[0]).name} failed with exit {code}: {detail}')
    return result


class PrivilegedInstall:
    def __init__(self, trust, trust_root, *, files=None, run=runner, cron_lock=None, admin_ui=None):
        self.admin_ui = admin_ui
        self.trust = trust; self.trust_root = Path(trust_root)
        self.files = files or Files(); self.run = run
        data, generation = trust.load(self.trust_root, 'slsmassnotifyserver')
        if data['source']['kind'] != 'publisher-ed25519':
            raise InstallError('SLL privileged installation requires a publisher-verified generation')
        self.data = data; self.source = generation / 'module'
        actual = trust.inventory_tree(self.source, 'slsmassnotifyserver')
        if actual != set(data['files']):
            raise InstallError('immutable publisher generation has missing or additional code')
        self.contents = {}
        for name, entry in data['files'].items():
            body = trust.read(self.source / name, 64 * 1024 * 1024, protected=True)
            if trust.digest(body) != entry['sha256']:
                raise InstallError('immutable publisher generation changed: ' + name)
            self.contents[name] = body
        required = ('bin/sls_mass_notify_maintenance.sh', 'bin/sls_mass_notify_update.sh',
                    'bin/sls_mass_notify/sls_cron_runner.py', 'bin/sls_mass_notify/sls_installer_recovery.py',
                    'bin/slsconsole', 'bin/sls_mass_notify/sls_console.py', 'bin/sls_mass_notify/sls_runtime_state.php',
                    'bin/sls_mass_notify_install_piper_voices.sh', 'bin/sign_sls_mass_notify_local_sig.sh',
                    'bin/sls_mass_notify/sls_phone_events.py', 'bin/sls_mass_notify/sls_voicemail.py',
                    'api/sipnotify/index.php', 'api/sls-mass-notify/index.php')
        missing = [name for name in required if name not in self.contents]
        if missing: raise InstallError('authenticated generation is incomplete: ' + ', '.join(missing))
        self._crypto = None
        self._recovery = None
        self.cron_lock = cron_lock

    @property
    def recovery(self):
        """Compile the authenticated standalone coordinator, never a cache."""
        if self._recovery is None:
            name='bin/sls_mass_notify/sls_installer_recovery.py'
            module=types.ModuleType('_sls_authenticated_installer_recovery')
            module.__file__=str(self.source/name)
            exec(compile(self.contents[name],module.__file__,'exec'),module.__dict__)
            self._recovery=module
        return self._recovery

    @property
    def crypto(self):
        """Compile verified publisher bytes, never an adjacent file or bytecode."""
        if self._crypto is None:
            name = 'bin/sls_mass_notify/sls_config_crypto.py'
            if name not in self.contents:
                raise InstallError('authenticated generation lacks configuration encryption support')
            module = types.ModuleType('_sls_authenticated_config_crypto')
            module.__file__ = str(self.source / name)
            exec(compile(self.contents[name], module.__file__, 'exec'), module.__dict__)
            self._crypto = module
        return self._crypto

    def copies(self):
        result = []
        for name, body in sorted(self.contents.items()):
            if name == 'bin/sign_sls_mass_notify_local_sig.sh':
                result.append((name, SIGNER_PATH, 0o755, False, False))
            elif name == 'bin/slsconsole':
                result.append((name, CONSOLE_PATH, 0o755, False, False))
            elif name.startswith('bin/sls_mass_notify/'):
                result.append((name, RUNTIME + '/' + name[len('bin/sls_mass_notify/'):], 0o755, False, False))
            elif name.startswith('bin/') and '/' not in name[4:]:
                result.append((name, RUNTIME + '/' + name[4:], 0o755, False, False))
            elif name.startswith(('api/sipnotify/', 'api/sls-mass-notify/')):
                result.append((name, WEB + '/' + name, 0o644, True, False))
            elif name.startswith('portal/'):
                result.append((name, WEB + '/mass-notify/' + name[len('portal/'):], 0o644, True, False))
            elif name.startswith('assets/'):
                result.append((name, WEB + '/sls_mass_notify/' + name, 0o644, True, False))
            elif name.startswith('sounds/'):
                result.append((name, DATA + '/' + name, 0o644, True, True))
        return result

    def copy_directories(self):
        """Only authenticated payload parents, with explicit traversal modes.

        mkdir's mode is reduced by the installer's umask. Preparing each known
        ancestor also repairs pre-existing root:root 0750 API package folders
        without changing unrelated web, system or protected-state directories.
        """
        directories = {}
        for source, target, _, user, _ in self.copies():
            if source in ('bin/sign_sls_mass_notify_local_sig.sh', 'bin/slsconsole'):
                continue
            if source.startswith('api/'):
                root = Path(WEB, 'api', source.split('/')[1])
            elif source.startswith('portal/'):
                root = Path(WEB, 'mass-notify')
            elif source.startswith('assets/'):
                root = Path(WEB, 'sls_mass_notify')
            elif source.startswith('sounds/'):
                root = Path(DATA, 'sounds')
            else:
                root = Path(RUNTIME)
            parent = Path(target).parent
            if not parent.is_relative_to(root):
                raise InstallError('payload directory escaped its managed root')
            while True:
                directories[str(parent)] = user
                if parent == root:
                    break
                parent = parent.parent
        return sorted(directories.items(), key=lambda row: (len(Path(row[0]).parts), row[0]))

    def retention(self):
        try: raw = self.files.read(CONFIG, 3 * 1024 * 1024)
        except FileNotFoundError: return 90
        data = self.crypto.decode_config(raw)
        if not isinstance(data, dict): raise InstallError('protected configuration root is invalid')
        value = data.get('log_retention_days', 90)
        if isinstance(value, bool) or not isinstance(value, (str, int)) or not re.fullmatch(r'[0-9]{1,4}', str(value)):
            raise InstallError('log retention must be an integer in the protected configuration')
        days = int(value)
        if not 1 <= days <= 365: raise InstallError('log retention is outside the supported day range')
        return days

    def timezone(self):
        """Apply only an explicitly saved, valid IANA zone; never restart PBX services."""
        from zoneinfo import ZoneInfo, available_timezones
        self.admit()
        info = self.files.metadata(CONFIG)
        account = pwd.getpwnam('asterisk')
        if info is None or not self.files.regular(info) or info.st_nlink != 1 or info.st_uid != account.pw_uid or stat.S_IMODE(info.st_mode) != 0o640:
            raise InstallError('timezone requires the protected current configuration')
        value = self.crypto.decode_config(self.files.read(CONFIG, self.crypto.MAX_FILE_BYTES)).get('pbx_timezone')
        if not isinstance(value, str) or value not in available_timezones():
            raise InstallError('select an existing IANA timezone in the setup wizard')
        ZoneInfo(value)
        self.run(['/usr/bin/timedatectl', 'set-timezone', value], timeout=30)

    def rotation(self):
        return self.recovery.rotation_body(self.retention())

    def root_cron(self, *, apply=False):
        recovery=self.recovery
        try:
            with (self.cron_lock or recovery.native_cron_lock)(('root',)) as lease:
                def read():
                    if lease is not None:lease.check()
                    result=self.run(['/usr/bin/crontab','-u','root','-l'],allowed=(0,1))
                    if lease is not None:lease.check()
                    if (not isinstance(result.stdout,bytes) or not isinstance(result.stderr,bytes)
                            or len(result.stdout)>1024*1024 or len(result.stderr)>65536
                            or result.returncode not in (0,1)
                            or result.returncode==0 and result.stderr
                            or result.returncode==1 and (result.stdout or result.stderr.strip()!=b'no crontab for root')):
                        raise InstallError('unable to read root crontab safely')
                    def raw_reader():
                        inspected=self.run(['/usr/bin/env','LC_ALL=C','VISUAL=/usr/bin/cat','EDITOR=/usr/bin/cat',
                                            '/usr/bin/crontab','-u','root','-e'],timeout=15,allowed=(0,1))
                        if lease is not None:lease.check()
                        return inspected
                    return recovery.native_cron_listing(result.stdout,raw_reader)
                before=read()
                kept=b''.join(line for line in before.splitlines(keepends=True)
                              if not recovery.sls_cron_job(line.rstrip(b'\r\n'),'root'))
                if kept and not kept.endswith(b'\n'):kept+=b'\n'
                after=kept+b'\n'.join(line.encode() for line in CRON_LINES)+b'\n'
                if len(after)>1024*1024:raise InstallError('root cron replacement exceeds its bounded inspection size')
                if apply and before!=after:
                    if read()!=before:
                        raise InstallError('root crontab changed before installation; preserve the current table and retry')
                    if lease is not None:lease.check()
                    result=self.run(['/usr/bin/crontab','-u','root','-'],input=after)
                    if result.returncode or result.stdout or result.stderr:
                        raise InstallError('root cron replacement returned unexpected diagnostics')
                    if read()!=after:raise InstallError('root cron replacement readback differs')
                return before.decode('latin1')
        except recovery.RecoveryError as error:
            raise InstallError('unable to coordinate or classify root crontab: '+str(error)) from error

    def prepare(self, configuration_snapshot=None, admin_ui_asset=None):
        # Source authentication completes in __init__ before any mutation.
        self.preflight()
        page = self.admin_page(admin_ui_asset)
        days=self.retention()
        observed={}
        if configuration_snapshot is not None:
            recovery=self.recovery.Recovery(configuration_snapshot,prefix=self.files.prefix)
            observed=recovery.bind_managed_configuration(days, hashlib.sha256(self.apache_body()).hexdigest())
        self.files.piper_compatibility(apply=True)
        for path in (DATA, DATA + '/sipnotify', DATA + '/sipnotify/history', DATA + '/config-backups', DATA + '/piper', DATA + '/cron-diagnostics'):
            self.files.mkdir(path, 0o750, user=True)
        self.files.mkdir(DATA + '/event-log-recovery', 0o700, user=True)
        self.files.mkdir(DATA + '/sounds/voicemail', 0o700, user=True)
        # FreePBX can start without a language pack. Create the shared directory
        # before custom/ so it belongs to Asterisk only when we created it.
        os.close(self.files.directory('/var/lib/asterisk/sounds/en', create=True, own_new_leaf=True))
        for path in (DATA + '/sounds', DATA + '/sounds/tones', DATA + '/sounds/tts', DATA + '/piper/voices',
                     WEB + '/sls_mass_notify', WEB + '/sls_mass_notify/assets', WEB + '/api/sipnotify', WEB + '/api/sls-mass-notify', WEB + '/mass-notify',
                     '/var/lib/asterisk/sounds/en/custom'):
            self.files.mkdir(path, 0o755, user=True)
        self.files.mkdir(RUNTIME, 0o755)
        for path in ('/var/log/sls_mass_notify.log', '/var/log/sls_mass_notify_events.jsonl', '/var/log/sls_mass_notify_push.log', DATA + '/sipnotify/sipnotify_events.jsonl'):
            self.files.touch(path)
        try: self.files.secure_file(CONFIG, 0o640, user=True)
        except FileNotFoundError: pass
        self.files.sound_link('/var/lib/asterisk/sounds/SLS_Mass_Notifications_Plugin')
        self.files.sound_link('/var/lib/asterisk/sounds/en/SLS_Mass_Notifications_Plugin')
        copies = self.copies()
        for path, user in self.copy_directories():
            self.files.mkdir(path, 0o755, user=user)
        for source, target, mode, user, preserve in copies:
            self.files.write(target, self.contents[source], mode, user=user, preserve=preserve)
        for base in (RUNTIME, WEB + '/api/sipnotify', WEB + '/api/sls-mass-notify', WEB + '/mass-notify', WEB + '/sls_mass_notify/assets'):
            expected = {target[len(base) + 1:] for _, target, _, _, _ in copies if target.startswith(base + '/')}
            self.files.prune(base, expected, preserve=('piper',) if base == RUNTIME else ())
        self.files.cleanup_legacy_links()
        self.files.secure_tree(DATA)
        self.files.secure_tree(WEB + '/sls_mass_notify', public=True)
        self.install_admin_page(page, observed.get(ADMIN_UI_PATH))
        for path,body,review in self.managed_configuration(days):
            self.files.write(path,body,0o644,reviewed=review,expected=observed.get(path))
        self.admit()

    def apache_body(self):
        if self.admin_ui is not None:
            if self.admin_ui not in ADMIN_TEMPLATES:
                raise InstallError('unknown administration interface')
            return ADMIN_TEMPLATES[self.admin_ui]
        try:
            installed = self.files.read(APACHE_PATH, 16384)
        except FileNotFoundError:
            return APACHE.encode()
        return installed if installed in ADMIN_TEMPLATES.values() else APACHE.encode()

    @staticmethod
    def reviewed_page(body):
        return hashlib.sha256(body).hexdigest() == ADMIN_UI_SHA256

    def replaceable_page(self, body):
        return self.reviewed_page(body) or hashlib.sha256(body).hexdigest() in self.recovery.PREVIOUS_ADMIN_UI_SHA256

    def existing_admin_page(self, *, outgoing=False):
        try:
            info = self.files.metadata(ADMIN_UI_PATH)
        except FileNotFoundError:
            return None
        if info is None:
            return None
        review = self.replaceable_page if outgoing else self.reviewed_page
        if (not self.files.regular(info) or (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (0, 0, 0o644)
                or not review(self.files.read(ADMIN_UI_PATH, 14336))):
            raise InstallError('refusing independently edited or unrecognized administration page')
        return info

    def admin_page(self, asset=None):
        if self.apache_body() == APACHE.encode():
            if asset is not None:
                raise InstallError('native-only installations cannot install the optional page')
            return None
        if asset is None:
            if self.existing_admin_page() is None:
                raise InstallError('missing optional administration page, use the matching signed installer')
            body = self.files.read(ADMIN_UI_PATH, 14336)
        else:
            body = self.trust.read(asset, 14336)
        if not self.reviewed_page(body):
            raise InstallError('optional administration page does not match the authenticated release')
        return body

    def install_admin_page(self, page, expected):
        if page is not None:
            self.files.write(ADMIN_UI_PATH, page, 0o644, reviewed=self.replaceable_page, expected=expected)
            return
        info = self.existing_admin_page(outgoing=True)
        if info is None:
            return
        if self.admin_ui != 'freepbx':
            raise InstallError('unexpected optional page, select a mode explicitly using the signed installer')
        parent = self.files.directory(str(Path(ADMIN_UI_PATH).parent))
        try:
            name = Path(ADMIN_UI_PATH).name
            current = os.stat(name, dir_fd=parent, follow_symlinks=False)
            identity = self.recovery.Recovery.observed_identity
            if identity(current) != identity(info) or (expected is not None and identity(current) != expected.get('identity')):
                raise InstallError('optional administration page changed before removal')
            os.unlink(name, dir_fd=parent)
            os.fsync(parent)
        finally:
            os.close(parent)

    def verify_admin_page(self):
        if (self.existing_admin_page() is not None) != (self.apache_body() != APACHE.encode()):
            raise InstallError('optional administration page does not match the installed interface')

    def managed_configuration(self, days):
        return ((SERVICE_PATH,UNIT.encode(),self.recovery.SUPPORTED_UNITS.__contains__),
                (APACHE_PATH,self.apache_body(),reviewed_apache_configuration),
                (LOGROTATE_PATH,self.recovery.rotation_body(days),self.recovery.reviewed_rotation))

    def preflight(self):
        self.existing_admin_page(outgoing=True)
        for path,_,review in self.managed_configuration(self.retention()):
            try: body=self.files.read(path,128*1024)
            except FileNotFoundError: continue
            info=self.files.metadata(path)
            if (info is None or (info.st_uid,info.st_gid,stat.S_IMODE(info.st_mode))!=(0,0,0o644)
                    or not review(body)):
                raise InstallError('refusing unrelated or independently edited native configuration: '+path)
        # Unknown actual SLL execution must be reviewed before replacing any
        # static runtime or integration. This inspection never changes cron.
        self.root_cron()
        self.files.piper_compatibility()
        try: wrapper = self.files.metadata('/usr/local/bin/piper')
        except FileNotFoundError: wrapper = None
        if wrapper is not None:
            if stat.S_ISLNK(wrapper.st_mode) and wrapper.st_uid == 0 and wrapper.st_gid == 0 and wrapper.st_nlink == 1:
                parent = self.files.directory('/usr/local/bin')
                try: target = os.readlink('piper', dir_fd=parent)
                finally: os.close(parent)
                if target not in (RUNTIME + '/piper/venv/bin/piper', DATA + '/piper/venv/bin/piper'):
                    raise InstallError('Piper wrapper link is unrecognized; it was not followed or changed')
                return True
            if (not self.files.regular(wrapper) or wrapper.st_uid != 0 or wrapper.st_gid != 0 or wrapper.st_mode & 0o7022):
                raise InstallError('Piper wrapper must be a root-owned regular SLL wrapper; no existing executable was followed')
            script = self.contents['bin/sls_mass_notify_install_piper_voices.sh']
            match = re.search(rb"expected=\"\$\(cat <<'EOF'\n(.*?)\nEOF\n\)\"", script, re.S)
            if match is None:
                raise InstallError('Piper wrapper differs from its authenticated SLL implementation; preserve it and review before upgrading')
            wrapper_body = self.files.read('/usr/local/bin/piper', 16384)
            if (wrapper_body != match.group(1) + b'\n'
                    and hashlib.sha256(wrapper_body).hexdigest() not in LEGACY_PIPER_WRAPPER_SHA256):
                raise InstallError('Piper wrapper differs from its authenticated SLL implementation; preserve it and review before upgrading')
        return True

    def admit(self):
        """Verify only root-executable package files, without executing any."""
        for source, target, mode, user, _ in self.copies():
            if user: continue
            info = self.files.metadata(target)
            if (info is None or not self.files.regular(info) or info.st_uid != 0 or info.st_gid != 0
                    or stat.S_IMODE(info.st_mode) != mode or self.files.read(target) != self.contents[source]):
                raise InstallError('root runtime differs from authenticated release: ' + target)

    def dependencies(self, offline_assets=None, *, resource_profile=None):
        self.admit()
        # Existing authenticated root script performs dependency/hash/voice
        # checks and private compatibility-path repair. No PHP is loaded.
        script = RUNTIME + '/sls_mass_notify_install_piper_voices.sh'
        assets=[]
        if resource_profile is not None:
            if resource_profile not in ('lite', 'standard'):
                raise InstallError('Invalid dependency resource profile')
            assets.extend(('--resource-profile', resource_profile))
        if offline_assets is not None:
            offline_assets=Path(offline_assets)
            for directory in (offline_assets, offline_assets/'wheels', offline_assets/'voices'):
                descriptor=self.trust.directory(directory,protected=True)
                os.close(descriptor)
            assets.extend(('--wheelhouse',str(offline_assets/'wheels'),'--voice-cache',str(offline_assets/'voices')))
        online = offline_assets is None
        self.run(['/bin/bash', script, '--runtime-only', '--workers-paused',*assets], timeout=930, network=online)
        self.run(['/bin/bash', script, '--workers-paused',*assets], timeout=1830, network=online)

    def activate(self):
        self.verify_admin_page()
        self.admit()
        if self.files.read(SERVICE_PATH) != UNIT.encode() or self.files.read(APACHE_PATH) != self.apache_body():
            raise InstallError('protected service configuration differs; run the prepare phase first')
        self.run(['/usr/sbin/a2enmod', 'rewrite', 'setenvif'])
        self.run(['/usr/sbin/a2enconf', 'sls-mass-notify'])
        self.run(['/usr/sbin/apache2ctl', 'configtest'])
        self.run(['/usr/bin/systemctl', 'reload', 'apache2'])
        for args in (['daemon-reload'], ['enable', SERVICE], ['restart', SERVICE]):
            self.run(['/usr/bin/systemctl', *args])
        self.root_cron(apply=True)

    def verify(self):
        self.verify_admin_page()
        self.admit()
        for path, user in self.copy_directories():
            descriptor = self.files.directory(path)
            try:
                info = os.fstat(descriptor)
                expected = (self.files.account.pw_uid, self.files.account.pw_gid) if user else (0, 0)
                if (info.st_uid, info.st_gid) != expected or stat.S_IMODE(info.st_mode) != 0o755:
                    raise InstallError('managed payload directory ownership or traversal mode differs: ' + path)
            finally:
                os.close(descriptor)
        for path, body in ((SERVICE_PATH, UNIT.encode()), (APACHE_PATH, self.apache_body()), (LOGROTATE_PATH, self.rotation())):
            info = self.files.metadata(path)
            if info is None or not self.files.regular(info) or info.st_uid != 0 or info.st_mode & 0o022 or self.files.read(path) != body:
                raise InstallError('protected integration file failed verification: ' + path)
        config = self.files.metadata(CONFIG)
        if config is None or not self.files.regular(config) or config.st_uid != self.files.account.pw_uid or stat.S_IMODE(config.st_mode) != 0o640:
            raise InstallError('central configuration ownership/permissions are not protected')
        cron = self.root_cron().splitlines()
        owned=[line for line in cron if self.recovery.sls_cron_job(line.encode('latin1'),'root')]
        if sorted(owned)!=sorted(CRON_LINES):
            raise InstallError('root maintenance/update schedule is missing, duplicated, or contains an extra legacy job')
        for args in (['is-enabled', '--quiet', SERVICE], ['is-active', '--quiet', SERVICE]):
            self.run(['/usr/bin/systemctl', *args])
        self.run(['/usr/sbin/apache2ctl', 'configtest'])
        self.files.write('/etc/sls-mass-notify/build-identity.json', json.dumps({
            'schema': 1, 'module_version': self.data['version'], 'generation': self.source.parent.name,
            'inventory_sha256': hashlib.sha256(self.trust.read(self.source.parent / 'inventory.json', self.trust.MAX_MANIFEST, protected=True)).hexdigest(),
        }, separators=(',', ':')).encode(), 0o644)
        return True

    def plan(self):
        return {'generation': self.source.parent.name, 'module_version': self.data['version'],
                'managed_package_files': len(self.copies()), 'protected_configuration': [SERVICE_PATH, APACHE_PATH, LOGROTATE_PATH],
                'root_cron': list(CRON_LINES), 'configuration_rewritten': False, 'php_bootstrap': False,
                'phases': ['prepare', 'dependencies', 'unprivileged FreePBX installation', 'activate', 'unprivileged FreePBX reload', 'approved-inventory signing', 'verify', 'unprivileged integration verification']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--configuration-snapshot',type=Path,help='Original protected static snapshot for transactional preparation.')
    parser.add_argument('--trust-root', type=Path, default=Path('/var/lib/sls-mass-notify-trust'))
    parser.add_argument('phase', choices=('plan', 'preflight', 'prepare', 'admit', 'dependencies', 'activate', 'verify', 'timezone'))
    parser.add_argument('--apply', action='store_true', help='required for prepare/dependencies/activate')
    parser.add_argument('--offline-assets',type=Path,help='Root-protected directory containing hash-locked wheels and pinned voices; dependencies phase only.')
    parser.add_argument('--admin-ui', choices=tuple(ADMIN_TEMPLATES), help='Administration interface selected by the release installer.')
    parser.add_argument('--admin-ui-asset', type=Path, help='Optional publisher-pinned HTTPS view for the prepare phase.')
    parser.add_argument('--resource-profile', choices=('standard', 'lite'), help='Selected installation profile for speech dependency storage checks.')
    args = parser.parse_args()
    if os.geteuid() != 0: raise InstallError('protected installation operations require root')
    protect_entrypoint()
    trust = load_trust()
    action = PrivilegedInstall(trust, args.trust_root, admin_ui=args.admin_ui)
    if args.configuration_snapshot is not None and args.phase != 'prepare': raise InstallError('--configuration-snapshot is only valid during prepare')
    if args.admin_ui_asset is not None and args.phase != 'prepare': raise InstallError('--admin-ui-asset is only valid during prepare')
    if args.offline_assets is not None and args.phase != 'dependencies': raise InstallError('--offline-assets is only supported by the dependencies phase')
    if args.resource_profile is not None and args.phase != 'dependencies':
        raise InstallError('--resource-profile is only supported by the dependencies phase')
    if args.phase in ('prepare', 'dependencies', 'activate', 'timezone') and not args.apply:
        raise InstallError('mutating phase requires --apply; use plan to review fixed operations')
    if args.phase == 'plan':
        print(json.dumps(action.plan(), indent=2))
    elif args.phase == 'prepare':
        action.prepare(configuration_snapshot=args.configuration_snapshot, admin_ui_asset=args.admin_ui_asset)
        print(json.dumps({'ok':True,'phase':args.phase,'generation':action.source.parent.name}))
    elif args.phase == 'dependencies':
        action.dependencies(args.offline_assets, resource_profile=args.resource_profile)
        print(json.dumps({'ok':True,'phase':args.phase,'generation':action.source.parent.name}))
    else:
        getattr(action, args.phase)()
        print(json.dumps({'ok': True, 'phase': args.phase, 'generation': action.source.parent.name}))


if __name__ == '__main__':
    try: main()
    except (InstallError, OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        print('SLL protected installation: ' + str(error), file=sys.stderr)
        raise SystemExit(1)
