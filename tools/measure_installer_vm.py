#!/usr/bin/python3
"""Sample resource use while a signed installer runs in a marked disposable PBX."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time


DATA = Path('/var/lib/asterisk/SLS_Mass_Notifications_Plugin')
LEASE_PATHS = {
    'maintenance': Path('/run/lock/sls-mass-notify-maintenance.lock'),
    'schedule_worker': DATA/'schedule-worker.lock',
    'weather_dispatch_worker': DATA/'weather-dispatch-worker.lock',
}
TEMPORARY_ROOTS = (Path('/tmp'), Path('/var/tmp'), Path('/var/spool/sls-mass-notify-installer-tmp'))


def held_leases(lines):
    identities = set()
    for entry in lines.splitlines():
        fields = entry.split()
        if len(fields) < 6 or fields[1:4] != ['FLOCK', 'ADVISORY', 'WRITE']:
            continue
        identity = re.fullmatch(r'([a-fA-F0-9]+):([a-fA-F0-9]+):([0-9]+)', fields[5])
        if identity:
            major, minor, inode = identity.groups()
            identities.add((int(major, 16), int(minor, 16), int(inode)))
    return identities


def busy_percent(before, after):
    total = after[0] - before[0]
    idle = after[1] - before[1]
    return 100 * (total - idle) / total if 0 <= idle <= total and total > 0 else None


def cpu_ticks():
    fields = Path('/proc/stat').read_text().splitlines()[0].split()
    values = [int(value) for value in fields[1:9]]
    return sum(values), values[3] + values[4]


def memory_used_kib():
    meminfo = Path('/proc/meminfo').read_text()
    total, available = (int(re.search(r'^' + field + r':\s+([0-9]+)', meminfo, re.M)[1])
                        for field in ('MemTotal', 'MemAvailable'))
    return total - available


def free_bytes():
    usage = os.statvfs('/')
    return usage.f_bavail * usage.f_frsize


def temporary_bytes():
    # Only include SLL installer workspaces. As directories can disappear
    # during measurement, a failed sample does not replace a valid peak.
    paths = [str(path) for root in TEMPORARY_ROOTS for path in root.glob('sls-*') if path.is_dir() and not path.is_symlink()]
    if not paths:
        return 0
    if len(paths) > 128:
        return None
    try:
        result = subprocess.run(['/usr/bin/du', '-B1', '-s', '-x', '--', *paths],
                                capture_output=True, timeout=3, check=True)
        return sum(int(row.split(b'\t', 1)[0]) for row in result.stdout.splitlines())
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def measure(command):
    start = last = time.monotonic()
    disk = minimum_free = free_bytes()
    cpu = cpu_ticks()
    busy_peak = memory_peak = temporary_peak = 0
    leases = {name: 0.0 for name in LEASE_PATHS}
    samples = good_temp_samples = 0
    next_temporary = start
    child = subprocess.Popen(command, stdin=subprocess.DEVNULL)
    try:
        while child.poll() is None:
            time.sleep(1)
            now = time.monotonic()
            snapshot = cpu_ticks()
            usage = busy_percent(cpu, snapshot)
            if usage is not None:
                busy_peak = max(busy_peak, usage)
            cpu = snapshot
            memory_peak = max(memory_peak, memory_used_kib())
            minimum_free = min(minimum_free, free_bytes())
            locked = held_leases(Path('/proc/locks').read_text())
            for name, path in LEASE_PATHS.items():
                try:
                    info = path.stat()
                except FileNotFoundError:
                    continue
                if (os.major(info.st_dev), os.minor(info.st_dev), info.st_ino) in locked:
                    leases[name] += now - last
            if now >= next_temporary:
                measured = temporary_bytes()
                if measured is not None:
                    temporary_peak = max(temporary_peak, measured)
                    good_temp_samples += 1
                next_temporary = now + 10
            samples += 1
            last = now
    finally:
        code = child.wait()
    metrics = {
        'elapsed_seconds': round(time.monotonic() - start, 2),
        'samples': samples,
        'peak_guest_cpu_percent': round(busy_peak, 1),
        'peak_guest_used_kib': memory_peak,
        'peak_root_free_space_decrease_bytes': disk - minimum_free,
        'installer_workspace_samples': good_temp_samples,
        'peak_sampled_workspace_bytes': temporary_peak if good_temp_samples else None,
        'sampled_exclusive_lease_seconds': {name: round(seconds, 1) for name, seconds in leases.items()},
    }
    return code, metrics


if __name__ == '__main__':
    if Path('/etc/sls-qualification-vm').read_text().strip() != 'SLS_DISPOSABLE_QUALIFICATION_ONLY':
        raise SystemExit('A marked disposable guest is required.')
    if len(sys.argv) != 2:
        raise SystemExit('Supply the prepared guest installation command.')
    status, metrics = measure(['/bin/bash', '-c', sys.argv[1]])
    with open('/root/sls-qualification-metrics.json', 'w') as stream:
        json.dump(metrics, stream)
    raise SystemExit(status)
