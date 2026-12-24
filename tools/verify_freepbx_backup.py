#!/usr/bin/python3
"""Check retained SLL payloads in an unencrypted FreePBX 17 tar.gz, without extracting files."""
import argparse
from datetime import datetime
import gzip
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tarfile
import time
import zlib

MODULE = 'slsmassnotifyserver'
MODULE_JSON = 'modulejson/Slsmassnotifyserver.json'
MIB = 1024 * 1024
PAYLOADS = {
    'config': ('config', 'protected-config.json'),
    'key': ('config-key', 'protected-config-key.json'),
    'operational': ('operational', 'operational-evidence.jsonl'),
    'schedule': ('schedule', 'schedule-executions.json'),
    'sms': ('sms', 'sms-ledger.jsonl'),
}


def require(condition):
    if not condition:
        raise ValueError('Incomplete or inconsistent SLL backup')


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


class Reader:
    """Bound both skipped unrelated data and extended tar headers."""
    def __init__(self, source):
        self.source = source
        self.remaining = 8 * 1024 * MIB

    def read(self, size):
        require(0 <= size <= 8 * MIB)
        block = self.source.read(size)
        self.remaining -= len(block)
        require(self.remaining >= 0)
        return block


def inventory(stream):
    manifests = {}
    observed = {}
    with tarfile.open(fileobj=stream, mode='r|') as archive:
        for index, member in enumerate(archive):
            require(index < 100000 and 0 <= member.size <= stream.remaining)
            name = member.name.removeprefix('./')
            if name in ('metadata.json', MODULE_JSON):
                require(name not in manifests and member.isfile() and member.size <= 4 * MIB)
                manifests[name] = json.loads(archive.extractfile(member).read(), object_pairs_hook=unique)
            elif name.startswith('files/') and '/slsmassnotify-backup-' in name and not member.isdir():
                require(member.isfile() and not member.sparse and 0 < member.size <= 128 * MIB)
                require(len(observed) < 105 and name not in observed and '..' not in name.split('/'))
                observed[name] = (member.size, hashlib.file_digest(archive.extractfile(member), 'sha256').hexdigest())
    # Consume through the gzip checksum even if tar ended on its first zero block.
    while stream.read(MIB):
        pass
    return manifests, observed


def verify(path, *, parent=None, expected=None, max_age=None):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    with os.fdopen(descriptor, 'rb') as source:
        initial = os.fstat(descriptor)
        if expected is not None:
            require(os.path.samestat(initial, expected) and initial.st_ctime_ns == expected.st_ctime_ns)
        require(stat.S_ISREG(initial.st_mode) and 0 < initial.st_size <= 8 * 1024 * MIB)
        with gzip.GzipFile(fileobj=source, mode='rb') as stream:
            manifests, observed = inventory(Reader(stream))
        final = os.fstat(descriptor)
        require(initial.st_size == final.st_size and initial.st_ctime_ns == final.st_ctime_ns)
        require(os.path.samestat(final, os.stat(path, dir_fd=parent, follow_symlinks=False)))
    require(set(manifests) == {'metadata.json', MODULE_JSON})
    master = manifests['metadata.json']
    if 'modules' in master:
        require(sum(item.get('module') == MODULE for item in master['modules']) == 1)
    else:
        require(master['module']['rawname'] == MODULE)
    data = manifests[MODULE_JSON]
    manifest = data['configs']['native_backup']
    require(manifest['module'] == MODULE and type(manifest['schema_version']) is int and manifest['schema_version'] == 1)
    if max_age is not None:
        now = time.time()
        created = datetime.fromisoformat(manifest['created_at'])
        require(created.tzinfo is not None)
        require(-60 <= now-created.timestamp() <= max_age and -60 <= now-initial.st_mtime <= max_age)
    files = manifest['files']
    require(set(files) <= set(PAYLOADS) | {'tones'} and len(files['tones']) <= 100)
    expected = {}

    def include(item, kind, name):
        require(name == item['archive_name'] and '/' not in name and name not in expected)
        require(item['type'] == 'slsmassnotify-' + kind and type(item['bytes']) is int)
        expected[name] = (item['type'], item['bytes'], item['sha256'])

    for key, (kind, name) in PAYLOADS.items():
        if key in ('sms', 'schedule') and files.get(key) is None:
            continue
        include(files[key], kind, name)
    for tone in files['tones']:
        name = tone['archive_name']
        require(name.startswith('tone--') and name.endswith('.wav'))
        include(tone, 'tone', name)
    require(len(observed) == len(expected) == len(data['files']))
    for entry in data['files']:
        name = entry['filename']
        require(name in expected)
        kind, size, digest = expected.pop(name)
        stored = 'files/' + entry['pathto'].strip('/') + '/' + name
        require(entry['type'] == kind and observed.get(stored) == (size, digest))
    return len(observed)


def latest(directory, max_age):
    """Monitor one backup job. Never fall back to an older archive on failure."""
    parent = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        before = os.fstat(parent)
        newest = None
        tied = False
        with os.scandir(parent) as entries:
            for index, entry in enumerate(entries):
                require(index < 10000)
                if not entry.name.lower().endswith(('.tgz','.tar.gz')):
                    continue
                metadata = entry.stat(follow_symlinks=False)
                require(stat.S_ISREG(metadata.st_mode))
                if newest is None or metadata.st_mtime_ns > newest[1].st_mtime_ns:
                    newest = (entry.name, metadata)
                    tied = False
                elif metadata.st_mtime_ns == newest[1].st_mtime_ns:
                    tied = True
        require(newest is not None and not tied)
        count = verify(newest[0],parent=parent,expected=newest[1],max_age=max_age)
        after = os.stat(directory, follow_symlinks=False)
        require(os.path.samestat(before,after) and before.st_ctime_ns == after.st_ctime_ns)
        return count
    finally:
        os.close(parent)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', nargs='?', type=Path)
    parser.add_argument('--latest',type=Path,help='Inspect the newest .tgz or .tar.gz in a single job directory.')
    parser.add_argument('--max-age-hours',type=int,help='Maximum age of both the file and the SLL snapshot.')
    args=parser.parse_args()
    if (args.archive is None) == (args.latest is None):
        parser.error('Choose an archive or --latest DIRECTORY.')
    if args.latest is not None and args.max_age_hours is None:
        parser.error('Use --max-age-hours with --latest.')
    if args.max_age_hours is not None and not 1 <= args.max_age_hours <= 24*366:
        parser.error('Choose a positive maximum age up to 366 days.')
    age = args.max_age_hours * 3600 if args.max_age_hours else None
    try:
        count = latest(args.latest,age) if args.latest is not None else verify(args.archive,max_age=age)
    except (ValueError, OSError, EOFError, TypeError, KeyError, AttributeError, OverflowError, RecursionError, zlib.error, tarfile.TarError):
        sys.exit('No verified SLL backup. Check the archive age, format, backup log and retained files.')
    print(f'Verified {count} SLL payload sizes and SHA-256 hashes. Test restore on an isolated PBX.')
