#!/usr/bin/python3
"""Bounded, credential-free inspection of the local FreePBX web response."""
from __future__ import annotations

import http.client
import json
import math
import re
import socket
import ssl
import sys
import threading
import time

sys.dont_write_bytecode = True
MAX_BODY = 1048576


def qualified_targets(raw):
    rows = json.loads(raw)
    if not isinstance(rows, list) or not 1 <= len(rows) <= 32:
        raise ValueError('Invalid qualified Apache route count')
    for row in rows:
        if not isinstance(row, list) or len(row) != 4:
            raise ValueError('Incomplete qualified Apache route')
        scheme, address, port, host = row
        if (scheme not in ('http', 'https') or address not in ('127.0.0.1', '::1')
                or type(port) is not int or not 1 <= port <= 65535 or not isinstance(host, str)
                or not re.fullmatch(r'(?=.{1,253}$)[a-z0-9.-]+', host)):
            raise ValueError('Invalid qualified Apache route')
    return rows


class LoopbackHTTP(http.client.HTTPConnection):
    def __init__(self, address, port, timeout, deadline):
        super().__init__(address, port, timeout=timeout)
        self.deadline = deadline
        self.auto_open = 0
        self._socket_lock = threading.Lock()
        self._expired = threading.Event()
        self._owned_sockets = []

    def phase_timeout(self):
        remaining = self.deadline - time.monotonic()
        if self._expired.is_set() or remaining <= 0:
            raise TimeoutError('Local web probe exceeded its total deadline')
        return min(self.timeout, remaining)

    def expire(self):
        with self._socket_lock:
            self._expired.set()
            # HTTPConnection may clear self.sock after headers while the
            # response file still owns its descriptor. Keep the actual sockets
            # so the guardian also interrupts that buffered body read.
            for active in self._owned_sockets:
                try: active.shutdown(socket.SHUT_RDWR)
                except OSError: pass
                try: active.close()
                except OSError: pass

    def connect(self):
        with self._socket_lock:
            self.phase_timeout()
            self.sock = socket.socket(socket.AF_INET6 if self.host == '::1' else socket.AF_INET,
                                      socket.SOCK_STREAM)
            self._owned_sockets.append(self.sock)
        self.sock.settimeout(self.phase_timeout())
        self.sock.connect((self.host, self.port))
        self.sock.settimeout(self.phase_timeout())


class LoopbackTLS(LoopbackHTTP):
    def __init__(self, address, port, host, timeout, deadline):
        # This identifies a local web handler; it does not certify the public
        # certificate chain. No credentials, DNS, proxies or redirects are used.
        super().__init__(address, port, timeout, deadline)
        self._context = ssl._create_unverified_context()
        self.server_name = host

    def connect(self):
        super().connect()
        with self._socket_lock:
            self.phase_timeout()
            # No handshake I/O occurs while the guardian is excluded. Publish
            # the wrapped socket before the first blocking TLS operation.
            self.sock = self._context.wrap_socket(self.sock, server_hostname=self.server_name,
                                                 do_handshake_on_connect=False)
            self._owned_sockets.append(self.sock)
        self.sock.settimeout(self.phase_timeout())
        self.sock.do_handshake()
        self.sock.settimeout(self.phase_timeout())


def read_response(scheme, address, port, host, path, accept, deadline, limit, statuses):
    """One credential-free loopback response under its caller's original deadline."""
    if (scheme not in ('http', 'https') or address not in ('127.0.0.1', '::1')
            or type(port) is not int or not 1 <= port <= 65535
            or not isinstance(host, str) or not re.fullmatch(r'(?=.{1,253}$)[a-z0-9.-]+', host)
            or not isinstance(path, str) or not re.fullmatch(r'/[A-Za-z0-9/_?&=.-]{1,511}', path)
            or accept not in ('text/html', 'application/json')
            or type(deadline) not in (int, float) or not math.isfinite(deadline)
            or not 0 < deadline - time.monotonic() <= 30
            or type(limit) is not int or not 1 <= limit <= MAX_BODY
            or not isinstance(statuses, tuple) or not 1 <= len(statuses) <= 8
            or any(type(status) is not int or not 100 <= status <= 599 for status in statuses)):
        raise ValueError('Invalid bounded local web request')
    connection = (LoopbackTLS(address, port, host, .8, deadline) if scheme == 'https'
                  else LoopbackHTTP(address, port, .8, deadline))
    response = timer = None
    try:
        timer = threading.Timer(deadline - time.monotonic(), connection.expire)
        timer.daemon = True
        timer.start()
        connection.connect()
        connection.sock.settimeout(connection.phase_timeout())
        host_header = host if port == {'http': 80, 'https': 443}[scheme] else f'{host}:{port}'
        connection.request('GET', path, headers={'Host': host_header, 'Accept': accept,
                                                 'User-Agent': 'SLL-Mass-Notify-Installer', 'Connection': 'close'})
        response = connection.getresponse()
        connection.phase_timeout()
        raw = response.read(limit + 1) if response.status in statuses else b''
        connection.phase_timeout()
        return response.status, raw
    finally:
        if timer is not None: timer.cancel()
        connection.expire()
        if response is not None: response.close()
        connection.close()


def probe(candidates, timeout=4):
    deadline = time.monotonic() + timeout
    failure = {'available': False, 'ok': False, 'failure_code': 'freepbx_web_probe_unavailable', 'authenticated': False}
    limited = healthy = loader_failure = None
    timed_out = False
    for scheme, address, port, host in candidates:
        if address not in ('127.0.0.1', '::1') or scheme not in ('http', 'https') or type(port) is not int or not 1 <= port <= 65535:
            continue
        if not isinstance(host, str) or not re.fullmatch(r'(?=.{1,253}$)[a-z0-9.-]+', host):
            continue
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            status, raw = read_response(scheme, address, port, host, '/admin/config.php',
                                        'text/html', deadline, MAX_BODY, (200,500,503))
            if status in (301, 302, 303, 307, 308, 401, 403):
                limited = {'available': True, 'ok': True, 'http_status': status, 'access_limited': True, 'authenticated': False}
                continue
            if status not in (200,500,503):
                continue
            if len(raw) > MAX_BODY:
                failure = {'available': True, 'ok': False, 'http_status': status, 'failure_code': 'freepbx_web_response_oversized', 'authenticated': False}
                continue
            prefix = ' '.join(re.sub(r'<[^>]{0,512}>', ' ', raw[:16384].decode('utf-8', 'replace')).lower().split())
            if re.search(r'\bscript error:.{0,200}ioncube.{0,200}(?:loader|encoded)', prefix):
                loader_failure = {'available': True, 'ok': False, 'http_status': status, 'failure_code': 'freepbx_vendor_loader_unavailable', 'authenticated': False}
                continue
            if status in (500, 503):
                failure = {'available': True, 'ok': False, 'http_status': status,
                           'failure_code': 'freepbx_web_http_' + str(status), 'authenticated': False}
                continue
            html = raw.lower()
            # A cohost's generic HTTP 200 must not mask a later broken PBX.
            # Native Framework login IDs survive branding and translation.
            native_marker = re.search(br'\bid\s*=\s*[\"\'](?:loginform|login_admin|fpbx-container)[\"\']', html)
            if re.search(br'<!doctype\s+html\b|<html(?:\s|>)', html) and native_marker:
                if time.monotonic() >= deadline: break
                healthy = {'available': True, 'ok': True, 'http_status': 200, 'authenticated': False}
                continue
            failure = {'available': True, 'ok': False, 'http_status': 200, 'failure_code': 'freepbx_web_response_not_identified', 'authenticated': False}
        except TimeoutError:
            timed_out = True
        except (OSError, ValueError, http.client.HTTPException):
            pass
    if loader_failure:
        return {**loader_failure, 'conflicting': healthy is not None}
    if healthy:
        if time.monotonic() >= deadline:
            return {'available': False, 'ok': False, 'failure_code': 'freepbx_web_probe_timeout', 'authenticated': False}
        return healthy
    if not failure['available'] and limited is None and (timed_out or time.monotonic() >= deadline):
        failure['failure_code'] = 'freepbx_web_probe_timeout'
    return failure if failure['available'] or limited is None else limited


def main():
    installer_status = sys.argv[1:] == ['--installer-status']
    if len(sys.argv) != 1 and not installer_status:
        raise SystemExit('Supply qualified loopback routes on stdin. The only optional argument is --installer-status.')
    raw = sys.stdin.buffer.read(262145)
    if len(raw) > 262144:
        raise SystemExit('The native Apache virtual-host inventory exceeds its inspection bound.')
    try:
        candidates = qualified_targets(raw)
    except (ValueError, UnicodeError):
        raise SystemExit('Invalid qualified Apache route inventory') from None
    value = probe(candidates)
    if installer_status:
        print('ready' if value['ok'] else value['failure_code'])
        return 0 if value['ok'] else 1
    print(json.dumps(value, sort_keys=True))
    if not value['ok']:
        print('FreePBX web readiness failed: ' + value['failure_code'] + '. Check the served PHP handler and vendor ionCube loader before installing SLL; no web response body or credentials were logged.', file=sys.stderr)
    return 0 if value['ok'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
