#!/usr/bin/python3
"""Check retained SLL payloads in an unencrypted FreePBX 17 tar.gz, without extracting files."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tarfile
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


def verify(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as source:
        initial = os.fstat(descriptor)
        require(stat.S_ISREG(initial.st_mode) and 0 < initial.st_size <= 8 * 1024 * MIB)
        with gzip.GzipFile(fileobj=source, mode='rb') as stream:
            manifests, observed = inventory(Reader(stream))
        final = os.fstat(descriptor)
        require(initial.st_size == final.st_size and initial.st_ctime_ns == final.st_ctime_ns)
    require(set(manifests) == {'metadata.json', MODULE_JSON})
    master = manifests['metadata.json']
    if 'modules' in master:
        require(sum(item.get('module') == MODULE for item in master['modules']) == 1)
    else:
        require(master['module']['rawname'] == MODULE)
    data = manifests[MODULE_JSON]
    manifest = data['configs']['native_backup']
    require(manifest['module'] == MODULE and manifest['schema_version'] == 1)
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


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path)
    try:
        count = verify(parser.parse_args().archive)
    except (ValueError, OSError, EOFError, TypeError, KeyError, AttributeError, RecursionError, zlib.error, tarfile.TarError):
        sys.exit('No verified SLL backup. Check the archive format, backup log and retained files.')
    print(f'Verified {count} SLL payload sizes and SHA-256 hashes. Test restore on an isolated PBX.')
