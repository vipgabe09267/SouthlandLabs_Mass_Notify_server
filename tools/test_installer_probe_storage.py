#!/usr/bin/env python3
"""Verify private installer probe storage with fixture-only AMI/HTTP commands."""

import json
import os
import pwd
import stat
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
INSTALLER = Path(os.environ.get(
    "SLS_INSTALLER_UNDER_TEST", ROOT / "tools/install_release.sh"
)).resolve()
SOURCE = INSTALLER.read_text(encoding="utf-8")
LEGACY_NAMES = (
    "sls-mass-notify-ami-health.json", "sls-mass-notify-ami-health.err",
    "sls-mass-notify-pjsip-contacts.out", "sls-sipnotify-api.out",
    "sls-sipnotify-stream-api.out", "sls-control-api.out",
)


class InstallerProbeStorage(unittest.TestCase):
    def setUp(self):
        # Refuse to execute an old helper that could touch a predictable real
        # /tmp path even when its network commands are replaced by fixtures.
        for name in LEGACY_NAMES:
            self.assertNotIn("/tmp/" + name, SOURCE)
        self.temporary = tempfile.TemporaryDirectory(prefix="sls-probe-storage-test-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.log = self.base / "installer.log"
        self.trace = self.base / "trace"
        self.log.write_text("")
        self.trace.write_text("")
        self.sentinel = self.base / "sentinel"
        self.sentinel.write_text("do not change\n")
        for name in LEGACY_NAMES:
            (self.base / name).symlink_to(self.sentinel)

    def run_helper(self, body, **overrides):
        environment = {
            key: value for key, value in os.environ.items()
            if not key.startswith("SLS_") and key not in {"GITHUB_TOKEN", "BASH_ENV", "ENV"}
        }
        environment.update(FIXTURE_ROOT=str(self.base), FAKE_AMI="ok", FAKE_HTTP="401",
                           FAKE_CONTACTS="ok", FAKE_TEMP="ok")
        environment.update(overrides)
        prefix = r'''
source "$1"
# Native Apache authority is a separate, real-parser fixture. This suite
# exercises response allocation/status/redaction using inert transports.
capture_local_web_probe_authority() { :; }
authenticated_local_web_probe_program() { printf "%s" "namespace FreePBX\\modules;"; }
/usr/bin/env() {
  [[ "${1:-}" = -i ]] || return 96
  shift
  while [[ "${1:-}" = *=* ]]; do
    case "${1%%=*}" in
      PATH|HOME|USER|LOGNAME|LANG|LC_ALL|CONFIG_PATH|SLS_CONFIG_CRYPTO_PHP|SLS_INIT_DEPLOYMENT_PROFILE|SLS_INIT_PHONE_CAPACITY|SLS_MASS_NOTIFY_MODULE|SLS_NATIVE_INSTALL_ACTION|SLS_NATIVE_INSTALL_MODULE|SLS_NATIVE_REGISTRY_MODULE|SLS_RECOVERY_AMI_NAMES|SLS_MASS_NOTIFY_DEFER_SIGNING|SLS_MASS_NOTIFY_PRESERVE_PENDING) shift ;;
      *) return 96 ;;
    esac
  done
  if [[ "${1:-}" = /usr/sbin/runuser ]]; then
    shift
    runuser "$@"
  else
    [[ "${fixture_runtime_account_entered:-0}" = 1 ]] || return 96
    fixture_runtime_command "$@"
  fi
}
LOG_FILE="$FIXTURE_ROOT/installer.log"
INSTALL_LOG_OUTPUT="$LOG_FILE"
mktemp() {
  [ "$FAKE_TEMP" = "ok" ] || return 1
  [ "$1" = "-d" ] || return 91
  /usr/bin/mktemp -d "$FIXTURE_ROOT/probe.XXXXXX"
}
function /usr/bin/timeout {
  printf 'ami\n' >>"$FIXTURE_ROOT/trace"
  if [ "$FAKE_AMI" = "fail" ]; then
    printf 'fixture AMI authorization failed\n' >&2
    return 3
  elif [ "$FAKE_AMI" = "invalid" ]; then
    printf '{}\n'
  elif [ "$FAKE_AMI" = "paging_missing" ]; then
    printf '%s\n' '{"status":"ok","ami":"authenticated","ping":"pong","pjsip_show_contacts":"authorized_empty","pjsip_notify":"authorized","live_paging_actions":{"PlayDTMF":"authorized","Setvar":"authorized","Getvar":"authorized"}}'
  else
    printf '%s\n' '{"status":"ok","ami":"authenticated","ping":"pong","pjsip_show_contacts":"authorized_empty","pjsip_notify":"authorized","live_paging_actions":{"MuteAudio":"authorized","PlayDTMF":"authorized","Setvar":"authorized","Getvar":"authorized"}}'
  fi
}
asterisk() {
  case "$*" in
    '-rx manager reload') printf 'reload\n' >>"$FIXTURE_ROOT/trace" ;;
    '-rx pjsip show contacts')
      printf 'contacts\n' >>"$FIXTURE_ROOT/trace"
      if [ "$FAKE_CONTACTS" = "fail" ]; then
        printf 'fixture CLI inventory failure\n' >&2
        return 4
      fi
      printf 'No objects found.\n'
      ;;
    *) return 92 ;;
  esac
}
refresh_module_install() { printf 'refresh\n' >>"$FIXTURE_ROOT/trace"; }
sleep() { :; }
php() { :; }
runuser() {
  [[ "$1 $2 $3" == '-u asterisk --' ]] || return 95
  shift 3
  local fixture_runtime_account_entered=1
  if [[ "${1:-}" = /usr/bin/env ]]; then "$@"; else fixture_runtime_command "$@"; fi
}
# These tests exercise temporary output, protocol validation and redaction.
# Substitute the native account boundary before its external Python supervisor;
# process/lease/deadline and real account transitions have separate fixtures.
sls_runtime_account() {
  [[ "${1:-}" = bounded || "${1:-}" = supervised ]] || return 96
  shift
  runuser -u asterisk -- "$@"
}
fixture_runtime_command() {
  [[ "${fixture_runtime_account_entered:-0}" = 1 ]] || return 96
  if [[ "$#" -eq 12 && "${10}" == api && "${11}" == "" && "${12}" == capture &&
        "$1 $2 $3 $4 $5 $6" == '/usr/bin/timeout --signal=TERM --kill-after=2 30 /usr/bin/php -r' ]]; then
    printf 'http:%s\n' "$8" >>"$FIXTURE_ROOT/trace"
    if [[ "${FAKE_FRAME:-}" == oversized ]]; then
      /usr/bin/python3 -I -c 'import sys;sys.stdout.buffer.write(b"200\n"+b"x"*262145)'
    else
      printf '%s\nprivate response body\n' "$FAKE_HTTP"
    fi
    return
  fi
  if [[ "$#" -eq 7 && "$1 $2 $3 $4 $5 $6" == '/usr/bin/timeout --signal=TERM --kill-after=2 60 /usr/bin/php -r' ]]; then
    # This storage/status fixture substitutes only the bounded PHP execution
    # boundary. The independent deadline fixture executes real GNU timeout.
    shift 4
  fi
  if [[ "$*" == '/usr/bin/timeout --signal=TERM --kill-after=2 15 /usr/bin/python3 /usr/local/bin/sls_mass_notify/sls_notify.py --ami-health-json' ]]; then
    # The real account wrapper now puts timeout behind absolute runuser.
    # Dispatch only this exact read-only AMI probe to the inert timeout double.
    "$@"
  elif [[ "$#" -eq 3 && "$1 $2" == '/usr/bin/php -r' ]]; then
    printf 'media-policy\n' >>"$FIXTURE_ROOT/trace"
    [ "${FAKE_MEDIA:-ok}" = ok ] || { printf 'Fixture media route cannot read protected configuration.\n' >&2; return 1; }
  else
    return 95
  fi
}

'''
        result = subprocess.run(
            ["/bin/bash", "--noprofile", "--norc", "-c", prefix + body,
             "fixture", str(INSTALLER)],
            env=environment, cwd="/", capture_output=True, text=True, timeout=8,
            check=False,
        )
        self.assertEqual(list(self.base.glob("probe.*")), [], "Private probe directory leaked")
        self.assertEqual(self.sentinel.read_text(), "do not change\n")
        self.assertTrue(all((self.base / name).is_symlink() for name in LEGACY_NAMES))
        return result

    def desktop_probe(self, stream, poll=None, enabled=True, corrupt_password=False, legacy=False, corrupt_config=False):
        fixture = self.base / 'desktop-responses.json'
        fixture.write_text(json.dumps({'stream': stream, 'poll': poll or []}))
        probe = self.base / 'LocalWebProbe.php'
        probe.write_text('''<?php
namespace FreePBX\\modules;
require_once ''' + json.dumps(str(ROOT / 'slsmassnotifyserver/api/sls-mass-notify/security.php')) + ''';
final class SlsLocalWebProbe {
    public static function responses($host, $path, $headers, $timeout) {
        if ($host !== "pbx.example.test" || $timeout !== 8
            || ($headers[0] ?? "") !== "Authorization: Basic " . base64_encode("fixture-client:fixture-password")) {
            throw new \\RuntimeException("Unexpected fixture authentication or probe bounds.");
        }
        file_put_contents(getenv("DESKTOP_PROBE_TRACE"), $path . "\\n", FILE_APPEND);
        $stream = $path === "/api/sipnotify/desktop/stream?stream_seconds=1";
        if (!$stream && $path !== "/api/sipnotify/desktop?last_event_id=&limit=1") {
            throw new \\RuntimeException("Unapproved fixture URL.");
        }
        if (($headers[1] ?? "") !== ($stream ? "Accept: text/event-stream" : "Accept: application/json")) {
            throw new \\RuntimeException("Unexpected fixture transport.");
        }
        $fixture = json_decode(file_get_contents(getenv("DESKTOP_PROBE_RESPONSES")), true, 32, JSON_THROW_ON_ERROR);
        $observations = $fixture[$stream ? "stream" : "poll"];
        if (is_string($observations)) { throw new \\RuntimeException($observations); }
        return $observations;
    }
}
''')
        block = SOURCE.split('verify_desktop_transport() {', 1)[1].split('\nverify_media_access() {', 1)[0]
        program = block.split("php -r '\n", 1)[1].split("\n' ", 1)[0]
        config = self.base / 'desktop-config.json'
        program = program.replace('/var/lib/asterisk/SLS_Mass_Notifications_Plugin/mass-notifications.config', str(config))
        program = program.replace('/usr/local/bin/sls_mass_notify/sls_config_crypto.php',
                                  str(ROOT / 'slsmassnotifyserver/bin/sls_mass_notify/sls_config_crypto.php'))
        program = program.replace('/var/www/html/admin/modules/slsmassnotifyserver/LocalWebProbe.php', str(probe))
        program = program.replace('/var/www/html/admin/modules/slsmassnotifyserver/DesktopTransportProbe.php',
                                  str(ROOT / 'slsmassnotifyserver/DesktopTransportProbe.php'))
        program = program.replace('/var/www/html/admin/modules/slsmassnotifyserver/DesktopTransportProbe.php',
                                  str(ROOT / 'slsmassnotifyserver/DesktopTransportProbe.php'))
        program = program.replace('/var/www/html/admin/modules/slsmassnotifyserver/api/sls-mass-notify/security.php',
                                  str(ROOT / 'slsmassnotifyserver/api/sls-mass-notify/security.php'))
        setup = r'''
        $key = str_repeat("K", 32); $iv = str_repeat("I", 12); $tag = "";
        $cipher = openssl_encrypt("fixture-password", "aes-256-gcm", $key, OPENSSL_RAW_DATA, $iv, $tag);
        $settings = ["public_pbx_host"=>"pbx.example.test", "desktop_auth_key"=>base64_encode($key),
            "desktop_clients"=>[["client_id"=>"device-a", "name"=>"Fixture desktop", "username"=>"fixture-client",
                "enabled"=>$argv[2] === "1", "password_enc"=>$argv[3] === "1" ? "corrupt" : "v1:" . base64_encode($iv . $tag . $cipher)]]];
        if ($argv[4] === "1") { unset($settings["desktop_clients"][0]["client_id"]); }
        $bytes = $argv[5] === "1" ? "private-corrupt-config" : json_encode($settings, JSON_THROW_ON_ERROR);
        file_put_contents($argv[1], $bytes); chmod($argv[1], 0600);
        '''
        self.trace.write_text('')
        result = subprocess.run(['php', '-r', setup + program, str(config), '1' if enabled else '0',
                                 '1' if corrupt_password else '0', '1' if legacy else '0', '1' if corrupt_config else '0'],
                                env={**os.environ, 'DESKTOP_PROBE_RESPONSES': str(fixture),
                                     'DESKTOP_PROBE_TRACE': str(self.trace)},
                                capture_output=True, text=True, timeout=5)
        self.desktop_diagnostic = result.stdout
        if result.returncode in (0, 3, 4):
            self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, '')
        return result.returncode, self.trace.read_text().splitlines()

    @staticmethod
    def sse_handshake(client='device-a'):
        return {'status': 200, 'headers': ['Content-Type: text/event-stream; charset=utf-8'],
                'body': 'event: authenticated\ndata: ' + json.dumps({
                    'ok': True, 'transport': 'live_sse', 'protocol_version': 2,
                    'client_id': client, 'name': 'Fixture desktop', 'ack_path': '/api/sipnotify/desktop/ack'}) + '\n\n'}

    @staticmethod
    def stream_fallback():
        return {'status': 429, 'headers': ['Content-Type: application/json'],
                'body': json.dumps({'ok': False, 'error': 'stream_capacity_reached',
                    'reason': 'php_fpm_worker_pool', 'fallback': {'transport': 'json_poll',
                    'path': '/api/sipnotify/desktop', 'cursor_parameter': 'last_event_id',
                    'poll_interval_seconds': 5}})}

    @staticmethod
    def polling_baseline():
        return {'status': 200, 'headers': ['Content-Type: application/json; charset=utf-8',
                                         'Cache-Control: no-cache, no-store, must-revalidate'],
                'body': json.dumps({'ok': True, 'transport': 'json_poll', 'client': {'client_id': 'device-a'},
                    'events': [], 'count': 0, 'has_more': False, 'limit': 1, 'last_event_id': '@sls:empty',
                    'cursor_parameter': 'last_event_id', 'poll_interval_seconds': 5})}

    def test_desktop_stream_handshake_still_requires_authenticated_sse(self):
        status, calls = self.desktop_probe([self.sse_handshake()])
        self.assertEqual(status, 0)
        self.assertEqual(calls, ['/api/sipnotify/desktop/stream?stream_seconds=1'])

    def test_capacity_and_polling_require_the_actual_json_content_type_header(self):
        for value, accepted in (('content-type:application/json', True),
                                ('CoNtEnT-TyPe:\tAPPLICATION/JSON ; charset=UTF-8', True),
                                ('X-Content-Type: application/json', False),
                                ('X-Debug: Content-Type: application/json', False),
                                ('Content-Type: application/jsonp', False),
                                ('Content-Type: application/json+other', False)):
            for changed in ('stream', 'poll'):
                with self.subTest(header=value, phase=changed):
                    stream = self.stream_fallback()
                    poll = self.polling_baseline()
                    (stream if changed == 'stream' else poll)['headers'][0] = value
                    status, calls = self.desktop_probe([stream], [poll])
                    self.assertEqual(status, 4 if accepted else 1)
                    self.assertEqual(len(calls), 2 if accepted or changed == 'poll' else 1)

    def test_desktop_failure_reports_only_fixed_phase_cause_and_numbers(self):
        bad_identity = self.sse_handshake('private-account-must-never-appear')
        bad_poll = self.polling_baseline()
        bad_poll['body'] = bad_poll['body'].replace('"count": 0', '"count": 9')
        def observed(status, kind='', body='private-response-body', error=''):
            return dict(status=status, headers=['Content-Type: ' + kind], body=body,
                        port=50121, transport_error=error)
        for stream, poll, report in (
                ([], [], 'stream no_qualified_route 0 0 0'),
                ('apache_inventory_changed', [], 'stream authority_changed 0 0 0'),
                ('private-token-from-exception', [], 'stream transport_unavailable 0 0 0'),
                ([observed(0, error='unreachable')], [], 'stream connect_failed 50121 0 1'),
                ([observed(0, error='timeout')], [], 'stream timeout 50121 0 1'),
                ([observed(0, error='response_limit')], [], 'stream response_limit 50121 0 1'),
                ([self.sse_handshake(), observed(0, error='budget_exhausted')], [], 'stream budget_exhausted 50121 0 2'),
                ([observed(301)], [], 'stream redirected 50121 301 1'),
                ([observed(401)], [], 'stream unauthorized 50121 401 1'),
                ([observed(403)], [], 'stream forbidden 50121 403 1'),
                ([observed(404)], [], 'stream not_found 50121 404 1'),
                ([observed(500)], [], 'stream http_error 50121 500 1'),
                ([observed(200, 'text/html')], [], 'stream content_type_mismatch 50121 200 1'),
                ([observed(200, 'text/event-stream', ': connected\n\n')], [], 'stream handshake_missing 50121 200 1'),
                ([observed(200, 'text/event-stream', 'event: authenticated\ndata: {broken}\n\n')], [], 'stream handshake_malformed 50121 200 1'),
                ([dict(bad_identity, port=50121)], [], 'stream identity_mismatch 50121 200 1'),
                ([self.stream_fallback()], [], 'poll no_qualified_route 0 0 1'),
                ([self.stream_fallback()], [observed(200, 'application/json')], 'poll cache_policy_mismatch 50121 200 2'),
                ([self.stream_fallback()], [dict(bad_poll, port=50121, body='private-json')], 'poll invalid_json 50121 200 2'),
                ([self.stream_fallback()], [dict(bad_poll, port=50121)], 'poll polling_mismatch 50121 200 2')):
            with self.subTest(report=report):
                self.assertEqual(self.desktop_probe(stream, poll)[0], 1)
                self.assertEqual(self.desktop_diagnostic, report + '\n')
        self.assertEqual(self.desktop_probe([], corrupt_password=True)[0], 1)
        self.assertEqual(self.desktop_diagnostic, 'credentials credential_unavailable 0 0 0\n')
        self.assertEqual(self.desktop_probe([], corrupt_config=True), (1, []))
        self.assertEqual(self.desktop_diagnostic, 'config config_unavailable 0 0 0\n')

    def test_desktop_diagnostic_filters_untrusted_output_before_protected_logging(self):
        for payload, expected in (
                ('stream forbidden 50121 403 1\n', 'phase=stream cause=forbidden port=50121 http=403 attempts=1'),
                ('stream private-token 50121 403 1\n', 'cause=probe_process_failed'),
                ('stream forbidden 99999 403 1\n', 'cause=probe_process_failed'),
                ('stream forbidden 80 999 1\n', 'cause=probe_process_failed'),
                ('stream forbidden 80 403 9999\n', 'cause=probe_process_failed'),
                ('stream forbidden 80 403 1\nprivate-token\n', 'cause=probe_process_failed'),
                ('private-token' * 4000, 'cause=probe_process_failed')):
            with self.subTest(expected=expected, length=len(payload)):
                self.log.write_text('')
                result = self.run_helper('''exec {INSTALL_LOG_FD}>>"$LOG_FILE"
fixture_runtime_command() { printf '%s' "$DIAGNOSTIC_FIXTURE"; printf 'private-token stderr\\n' >&2; return 1; }
verify_desktop_transport
''', DIAGNOSTIC_FIXTURE=payload)
                self.assertEqual(result.returncode, 1)
                self.assertIn(expected, self.log.read_text())
                self.assertNotIn('private-token', self.log.read_text() + result.stdout + result.stderr)

    def test_desktop_process_deadline_and_authority_failure_report_the_failed_stage(self):
        for failure, phase in (
                ('fixture_runtime_command() { return 124; }', 'phase=process cause=outer_deadline'),
                ('capture_local_web_probe_authority() { return 1; }', 'phase=authority cause=inventory_unavailable')):
            with self.subTest(phase=phase):
                result = self.run_helper(failure + '\nverify_desktop_transport')
                self.assertEqual(result.returncode, 1)
                self.assertIn(phase, result.stdout)

    def test_desktop_storage_failure_is_classified_across_all_listeners(self):
        failure={'status':503, 'headers':['Content-Type: application/json'],
                 'body':json.dumps({'ok':False,'error':'rate_limit_storage_unavailable',
                                    'reason':'state_invalid','retryable':True})}
        valid=self.sse_handshake()
        for group in ([failure],[valid,failure],[failure,valid],[self.stream_fallback(),failure]):
            with self.subTest(group=group):
                self.assertEqual(self.desktop_probe(group)[0], 6)
        self.assertEqual(self.desktop_probe([self.stream_fallback()], [self.polling_baseline(),failure])[0],6)
        unrelated=dict(failure,body='<html>Unavailable</html>')
        self.assertEqual(self.desktop_probe([unrelated,valid])[0],0)

    def test_sse_payload_binds_the_authenticated_event_to_the_selected_device(self):
        self.assertEqual(self.desktop_probe([self.sse_handshake('unrelated-device')])[0],1)
        valid=self.sse_handshake()
        split=dict(valid,body='event: authenticated\ndata: {}\n\nevent: sibling\ndata: '+valid['body'].split('data: ',1)[1])
        self.assertEqual(self.desktop_probe([split])[0],1)
        wrong=dict(valid,body=valid['body'].replace('"ok": true','"ok": false'))
        self.assertEqual(self.desktop_probe([wrong])[0],1)
        exhausted={'status':0,'body':'','headers':[],'transport_error':'budget_exhausted'}
        self.assertEqual(self.desktop_probe([valid,exhausted])[0],1)

    def test_signed_desktop_event_with_cursor_and_retry_in_same_frame(self):
        from_body=self.sse_handshake()
        actual='retry: 1000\nid: @sls:empty\n'+from_body['body']
        for separator in ('\n','\r\n','\r'):
            with self.subTest(separator=separator):
                row=dict(from_body,body=actual.replace('\n',separator))
                self.assertEqual(self.desktop_probe([row])[0],0)

    def test_eventsource_data_stays_in_its_first_complete_dispatched_event(self):
        row=self.sse_handshake()
        body=row['body']
        metadata=': heartbeat\n\nretry: 1000\nid: @sls:empty\n'
        multi=body.replace(' "transport"', '\ndata: "transport"', 1)
        self.assertEqual(self.desktop_probe([dict(row,body=metadata+multi)])[0],0)
        for invalid in (body.rstrip('\n')+'\n','event: other\ndata: {}\n\n'+body,
                        'event: authenticated\ndata: {}\n\n'+body,
                        body.replace('data: ', 'event: other\ndata: ', 1),
                        body.replace('data: ', 'data: {"ok":true}\ndata: ', 1)):
            with self.subTest(case=invalid[:40]):
                self.assertEqual(self.desktop_probe([dict(row,body=invalid)])[0],1)

    def test_legacy_account_without_client_id_binds_to_its_saved_name(self):
        hello=self.sse_handshake('')
        self.assertEqual(self.desktop_probe([hello],legacy=True)[0],0)
        other=dict(hello,body=hello['body'].replace('Fixture desktop','Other desktop'))
        self.assertEqual(self.desktop_probe([other],legacy=True)[0],1)
        unknown=self.polling_baseline()
        body=json.loads(unknown['body'])
        body['client']={'client_id':'','name':'Fixture desktop'}
        unknown['body']=json.dumps(body)
        self.assertEqual(self.desktop_probe([self.stream_fallback()],[unknown],legacy=True)[0],4)

    def test_storage_response_produces_a_protected_category_and_fixed_remediation(self):
        result=self.run_helper('''fixture_runtime_command() { return 6; }
if verify_desktop_transport; then exit 80; fi
printf '%s\n' "$INSTALL_ERROR_CATEGORY"
''')
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('desktop_rate_storage_unavailable',result.stdout)
        self.assertIn('HTTP 503',result.stdout)

    def test_desktop_fpm_and_full_stream_capacity_verify_authenticated_cursor_polling(self):
        for reason in ('php_fpm_worker_pool', None):
            with self.subTest(reason=reason):
                stream = self.stream_fallback()
                if reason is None:
                    body = json.loads(stream['body']); body.pop('reason'); stream['body'] = json.dumps(body)
                status, calls = self.desktop_probe([stream], [self.polling_baseline()])
                self.assertEqual(status, 4)
                self.assertEqual(calls, ['/api/sipnotify/desktop/stream?stream_seconds=1',
                                         '/api/sipnotify/desktop?last_event_id=&limit=1'])

    def test_desktop_probe_never_substitutes_polling_for_failed_auth_or_stalled_sse(self):
        for code, content_type, body in ((401, 'application/json', '{}'), (500, 'application/json', '{}'),
                (429, 'application/json', '{"ok":false,"error":"rate_limited"}'),
                (200, 'text/event-stream', ': stalled\n'), (200, 'text/html', 'event: authenticated "transport":"live_sse"')):
            with self.subTest(status=code, body=body):
                status, calls = self.desktop_probe([{'status': code, 'headers': ['Content-Type: ' + content_type], 'body': body}],
                                                    [self.polling_baseline()])
                self.assertEqual(status, 1)
                self.assertEqual(len(calls), 1)

    def test_desktop_polling_fallback_requires_exact_safe_contract(self):
        for field, value in (('transport', 'html'), ('path', 'https://attacker.invalid/'),
                             ('cursor_parameter', 'offset'), ('poll_interval_seconds', True)):
            with self.subTest(field=field):
                stream = self.stream_fallback(); body = json.loads(stream['body'])
                body['fallback'][field] = value; stream['body'] = json.dumps(body)
                status, calls = self.desktop_probe([stream], [self.polling_baseline()])
                self.assertEqual((status, len(calls)), (1, 1))
        for raw in ('[]', '{"ok":false,"ok":true}', '{"error":'):
            stream = self.stream_fallback(); stream['body'] = raw
            status, calls = self.desktop_probe([stream], [self.polling_baseline()])
            self.assertEqual((status, len(calls)), (1, 1))

    def test_desktop_polling_rejects_wrong_identity_history_and_malformed_baselines(self):
        for field, value in (('ok', False), ('client', {'client_id': 'another-device'}),
                ('transport', 'live_sse'), ('events', [{'id': 'old-alert'}]), ('count', 1),
                ('has_more', True), ('limit', 100), ('last_event_id', ''), ('last_event_id', 'bad\ncursor'),
                ('last_event_id', 'x' * 2049), ('poll_interval_seconds', 5.0)):
            with self.subTest(field=field, value=str(value)[:50]):
                poll = self.polling_baseline(); body = json.loads(poll['body']); body[field] = value
                poll['body'] = json.dumps(body)
                status, calls = self.desktop_probe([self.stream_fallback()], [poll])
                self.assertEqual((status, len(calls)), (1, 2))
        for raw in ('[]', '{"ok":true,"ok":false}', '{"ok":'):
            poll = self.polling_baseline(); poll['body'] = raw
            status, calls = self.desktop_probe([self.stream_fallback()], [poll])
            self.assertEqual((status, len(calls)), (1, 2))

    def test_polling_does_not_hide_an_identified_peer_returning_another_client(self):
        other=self.polling_baseline()
        other['body']=other['body'].replace('device-a','device-b')
        for responses in ([other,self.polling_baseline()],[self.polling_baseline(),other]):
            self.assertEqual(self.desktop_probe([self.stream_fallback()],responses)[0],1)

    def test_desktop_polling_requires_success_json_and_uncached_response(self):
        for code, headers in ((401, ['Content-Type: application/json', 'Cache-Control: no-store']),
                (429, ['Content-Type: application/json', 'Cache-Control: no-store']),
                (500, ['Content-Type: application/json', 'Cache-Control: no-store']),
                (200, ['Content-Type: text/html', 'Cache-Control: no-store']),
                (200, ['Content-Type: application/json']),
                (200, ['Content-Type: application/json', 'Cache-Control: max-age=60'])):
            with self.subTest(status=code, headers=headers):
                poll = self.polling_baseline(); poll.update(status=code, headers=headers)
                status, calls = self.desktop_probe([self.stream_fallback()], [poll])
                self.assertEqual((status, len(calls)), (1, 2))

    def test_desktop_probe_disabled_or_invalid_credentials_start_no_transport(self):
        for enabled, corrupt, expected in ((False, False, 3), (True, True, 1)):
            status, calls = self.desktop_probe([], enabled=enabled, corrupt_password=corrupt)
            self.assertEqual((status, calls), (expected, []))

    def test_desktop_polling_success_is_reported_without_false_sse_claim(self):
        result = self.run_helper('''fixture_runtime_command() {
  [[ "$#" -eq 7 && "$1 $2 $3 $4 $5 $6" == '/usr/bin/timeout --signal=TERM --kill-after=2 60 /usr/bin/php -r' ]] || return 95
  return 4
}
verify_desktop_transport
''')
        self.assertEqual(result.returncode, 0)
        self.assertIn('JSON polling authentication and live cursor baseline verified', result.stdout)
        self.assertNotIn('live SSE authentication handshake verified', result.stdout)

    def test_ami_success_preserves_parent_exit_trap_and_cleans_files(self):
        result = self.run_helper("""
trap 'printf "parent trap\\n" >>"$FIXTURE_ROOT/trace"' EXIT
verify_ami_with_repair
""")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.trace.read_text().splitlines(), ["ami", "parent trap"])

    def test_ami_failed_command_retries_and_logs_before_cleanup(self):
        result = self.run_helper("verify_ami_with_repair\n", FAKE_AMI="fail")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(self.trace.read_text().splitlines().count("ami"), 3)
        self.assertEqual(self.trace.read_text().splitlines().count("refresh"), 3)
        self.assertIn("fixture AMI authorization failed", self.log.read_text())
        self.assertIn("failed after automatic repair", result.stdout)

    def test_invalid_ami_schema_cannot_pass(self):
        result = self.run_helper("verify_ami_with_repair\n", FAKE_AMI="invalid")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.trace.read_text().splitlines().count("ami"), 3)
        self.assertIn("AMI health result is incomplete", self.log.read_text())

    def test_cli_inventory_success_and_failure_clean_private_output(self):
        for mode in ("ok", "fail"):
            with self.subTest(mode=mode):
                result = self.run_helper("verify_pjsip_contact_inventory\n", FAKE_CONTACTS=mode)
                self.assertEqual(result.returncode, 0 if mode == "ok" else 1, result.stderr)
                if mode == "fail":
                    self.assertIn("fixture CLI inventory failure", self.log.read_text())
                    self.assertIn(str(self.log), result.stdout)

    def test_each_api_route_uses_private_output_and_accepts_expected_status(self):
        for path, pattern, codes, status in (
            ("/api/sipnotify/desktop", "^(401|429)$", "401/429", "401"),
            ("/api/sipnotify/desktop/stream", "^(401|429)$", "401/429", "429"),
            ("/api/sipnotify/desktop/page", "^(401|429)$", "401/429", "401"),
            ("/api/sls-mass-notify/", "^(401|403|405|429)$", "401/403/405/429", "403"),
            ("/api/sls-mass-notify/sms-callback.php", "^405$", "405", "405"),
        ):
            with self.subTest(path=path):
                result = self.run_helper(
                    f"verify_local_api_route '{path}' '{pattern}' '{codes}' 'Fixture API'\n",
                    FAKE_HTTP=status,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotIn("private response body", self.log.read_text() + result.stdout)

    def test_api_failure_reports_route_and_status_without_response_body(self):
        result = self.run_helper(
            "verify_local_api_route /api/sipnotify/desktop '^(401|429)$' '401/429' 'Desktop API'\n",
            FAKE_HTTP="500",
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("/api/sipnotify/desktop, got 500", result.stdout)
        self.assertNotIn("private response body", result.stdout + result.stderr + self.log.read_text())

    def test_overflow_and_malformed_response_frame_cannot_certify_an_api_route(self):
        for mode, code in (('oversized', '200'), ('ordinary', '200x')):
            with self.subTest(mode=mode):
                result = self.run_helper("verify_local_api_route /api/sls-mass-notify/ '^200$' '200' 'Status API'",
                                         FAKE_FRAME=mode, FAKE_HTTP=code)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('got 000', result.stdout)
                self.assertNotIn('private response body', result.stdout + result.stderr + self.log.read_text())

    def test_all_helpers_stop_without_probes_if_temp_allocation_fails(self):
        for command in (
            "verify_ami_with_repair", "verify_pjsip_contact_inventory",
            "verify_local_api_route /api/sipnotify/desktop '^(401|429)$' '401/429' 'Desktop API'",
        ):
            with self.subTest(command=command):
                result = self.run_helper(command + "\n", FAKE_TEMP="fail")
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("Unable to create private", result.stdout)
                self.assertEqual(self.trace.read_text(), "")

    def test_media_policy_probe_runs_unprivileged_and_reports_failures(self):
        result = self.run_helper('verify_media_access\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.trace.read_text(), 'media-policy\n')
        result = self.run_helper('verify_media_access\n', FAKE_MEDIA='failed')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Fixture media route cannot read protected configuration.', self.log.read_text())
        self.assertIn('Generated-media access enforcement could not be verified', result.stdout)

    def test_missing_caller_ready_action_cannot_pass_authenticated_health(self):
        result = self.run_helper("verify_ami_with_repair\n", FAKE_AMI="paging_missing")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("live-paging authorization", self.log.read_text())

    def test_media_probe_rejects_writable_metadata_before_attempting_render(self):
        call = 'verify_generated_media_directory /var/www/html/sls_mass_notify'
        self.assertGreater(SOURCE.index('media_probe="/var/www/html/sls_mass_notify/installer-render-check'), SOURCE.index(call))
        script = 'source "$1"; sls_as_asterisk(){ /usr/sbin/runuser -u asterisk -- "$@"; }; verify_generated_media_directory "$2"'
        account = pwd.getpwnam('asterisk')
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            parent.chmod(0o755)
            media = parent / 'media'
            media.mkdir(mode=0o755)
            os.chown(media, account.pw_uid, account.pw_gid)
            for mode in (0o775, 0o755):
                media.chmod(mode)
                result = subprocess.run(['bash','-c',script,'fixture',str(INSTALLER),str(media)],capture_output=True,timeout=5)
                self.assertEqual(result.returncode == 0, mode == 0o755, result.stderr)
                self.assertEqual(stat.S_IMODE(media.stat().st_mode), mode)
            media.rmdir()
            result = subprocess.run(['bash','-c',script,'fixture',str(INSTALLER),str(media)],capture_output=True,timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(media.exists())

    def test_media_snapshot_reads_only_bounded_regular_input(self):
        script='source "$1"; sls_supervised_as_asterisk(){ /usr/bin/env "$@"; }; snapshot_install_media "$2"'
        good=self.base/'generated-media'
        good.write_bytes(b'bounded generated fixture')
        for name in ('regular','empty','oversize','directory','symlink','fifo'):
            with self.subTest(name=name):
                sample=good
                if name!='regular':
                    sample=self.base/name
                    if name=='empty':sample.touch()
                    elif name=='oversize':sample.write_bytes(b'x'*262145)
                    elif name=='directory':sample.mkdir()
                    elif name=='symlink':sample.symlink_to(good)
                    else:os.mkfifo(sample)
                proc=subprocess.run(['/bin/bash','-c',script,'fixture',str(ROOT/'tools/install_release.sh'),str(sample)],
                    capture_output=True,timeout=4)
                self.assertEqual(proc.returncode==0,name=='regular',proc.stderr)
                self.assertEqual(proc.stdout,good.read_bytes() if name=='regular' else b'')

    def test_render_probe_accepts_only_exact_bytes_or_explicit_policy_denial(self):
        block = SOURCE.split('  verify_media_access || { rm -f "$media_probe" "$media_fetch"; exit 1; }', 1)[1]
        block = block.split('  log "Verifying Asterisk PJSIP contact inventory', 1)[0]
        config = self.base / 'fixture.config'
        block = block.replace('/var/lib/asterisk/SLS_Mass_Notifications_Plugin/mass-notifications.config', str(config))
        block = block.replace(
            '/usr/local/bin/sls_mass_notify/sls_config_crypto.py',
            str(ROOT / 'slsmassnotifyserver/bin/sls_mass_notify/sls_config_crypto.py'),
        )
        for code, body, restricted, expected in (
            ('200', 'fixture-image', False, 0), ('200', 'wrong-image', False, 1),
            ('403', '{"ok":false,"error":"media_network_denied"}', True, 0),
            ('403', '{"ok":false,"error":"media_network_denied"}', False, 1),
            ('403', 'Apache denied this path', True, 1), ('404', 'missing', False, 1),
        ):
            with self.subTest(code=code, restricted=restricted, body=body):
                import json
                config.write_text(json.dumps({'media_access': {'network_restricted': restricted}}))
                config.chmod(0o600)
                (self.base / 'media.png').write_text('fixture-image')
                (self.base / 'http-body').write_text(body)
                script = '''
media_probe="$FIXTURE_ROOT/media.png"
media_fetch="$FIXTURE_ROOT/fetch"
local_web_probe() { cat "$FIXTURE_ROOT/http-body" >"$2"; printf '%s' "$FAKE_HTTP"; }
sls_supervised_as_asterisk() {
  case "$5" in
    /usr/bin/python3) command /usr/bin/env "$@" ;;
    /usr/bin/identify) printf '480 272 8 sRGB None' ;;
    *) return 96 ;;
  esac
}
'''
                result = self.run_helper(script + block, FAKE_HTTP=code)
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                self.assertFalse((self.base / 'media.png').exists())
                self.assertFalse((self.base / 'fetch').exists())

    def test_final_verification_calls_private_helpers_and_keeps_media_temp_reserved(self):
        self.assertIn("verify_pjsip_contact_inventory || exit 1", SOURCE)
        self.assertCountEqual(re.findall(r"^  verify_local_api_route (/api/[^ ]+) ", SOURCE, re.M), [
            "/api/sipnotify/desktop", "/api/sipnotify/desktop/stream", "/api/sipnotify/desktop/page",
            "/api/sls-mass-notify/", "/api/sls-mass-notify/sms-callback.php",
        ])
        render_call = '  if ! sls_as_asterisk convert '
        self.assertIn(render_call, SOURCE)
        media = SOURCE.split('  media_probe="', 1)[1].split(render_call, 1)[0]
        self.assertIn('media_fetch="$(mktemp "$INSTALL_TEMP_ROOT/sls-mass-notify-render-fetch.XXXXXX")"', media)
        self.assertNotRegex(media, r'rm[^\n]*\$media_fetch')


class NativeWeatherProbeStorage(unittest.TestCase):
    def setUp(self):
        if os.environ.get('SLS_TEST_NAMESPACE') != 'entered' or any(
            os.environ.get('SLS_TEST_PARENT_' + label + '_NS') in
            (None, '', os.readlink('/proc/self/ns/' + kind))
            for label, kind in [('MOUNT', 'mnt'), ('NET', 'net'), ('PID', 'pid')]
        ):
            self.fail('Real native-user fixtures require the private isolation wrapper')
        self.account = pwd.getpwnam('asterisk')
        self.temporary = tempfile.TemporaryDirectory(prefix='sls-native-weather-probe-', dir='/tmp')
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.base.chmod(0o755)
        self.spool = self.base/'private-installer-spool'
        self.spool.mkdir(mode=0o710)
        os.chown(self.spool, 0, self.account.pw_gid)
        self.spool.chmod(0o710)
        self.log = self.base/'installer.log'
        self.log.touch(mode=0o600)

    def test_generated_image_snapshot_and_identity_run_under_the_producing_account(self):
        target=self.spool/'generated.png'
        os.chown(self.spool,self.account.pw_uid,self.account.pw_gid)
        script=r'''source "$1"
sls_supervised_as_asterisk(){ /usr/sbin/runuser -u asterisk -- "$@"; }
/usr/sbin/runuser -u asterisk -- /usr/bin/convert -size 480x272 'xc:#991b1b' -font DejaVu-Sans-Bold -fill white -gravity center -pointsize 24 -annotate +0+0 'SLL render test' -colorspace sRGB -depth 8 -interlace none -strip "PNG24:$2"
snapshot_install_media "$2" > "$3"
sls_supervised_as_asterisk /usr/bin/timeout --signal=TERM --kill-after=1 5 /usr/bin/identify -limit memory 16MiB -limit map 32MiB -limit disk 0 -format '%w %h %[bit-depth] %[colorspace] %[interlace]' png:- <"$3"
'''
        snapshot=self.base/'snapshot'
        p=subprocess.run(['bash','-c',script,'fixture',str(INSTALLER),str(target),str(snapshot)],
                         capture_output=True,text=True,timeout=10)
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertIn(p.stdout,['480 272 8 sRGB None','480 272 8 RGB None'])
        self.assertEqual(snapshot.read_bytes(),target.read_bytes())

    def native_shell(self, body):
        harness = r'''
source "$1"
INSTALL_TEMP_ROOT="$2"; export TMPDIR="$INSTALL_TEMP_ROOT"
LOG_FILE="$3"; INSTALL_LOG_OUTPUT="$LOG_FILE"
'''
        return subprocess.run(['/bin/bash', '-c', harness + body, 'fixture', str(INSTALLER),
                               str(self.spool), str(self.log)], cwd='/',
                              capture_output=True, text=True, timeout=25)

    def test_execute_only_spool_allows_kernel_read_but_protected_reader_refuses(self):
        config = self.spool/'disabled.config'
        config.write_text('{"enabled":"0","xweather":{"enabled":"0"}}\n')
        os.chown(config, self.account.pw_uid, self.account.pw_gid)
        config.chmod(0o640)
        kernel = self.native_shell(r'''
sls_supervised_as_asterisk /usr/bin/timeout --signal=TERM --kill-after=2 5 /usr/bin/test -r "$INSTALL_TEMP_ROOT/disabled.config"
''')
        self.assertEqual(kernel.returncode, 0, kernel.stdout + kernel.stderr)
        actual = self.native_shell(r'''
sls_supervised_as_asterisk /usr/bin/timeout --signal=TERM --kill-after=2 15 /usr/bin/env \
 CONFIG_FILE="$INSTALL_TEMP_ROOT/disabled.config" DATA_DIR="$INSTALL_TEMP_ROOT" \
 LOG="$INSTALL_TEMP_ROOT/weather.log" RUNTIME_DIR=/usr/local/bin/sls_mass_notify \
 /usr/local/bin/sls_mass_notify/sls_mass_notify_weather_poll.sh
''')
        self.assertNotEqual(actual.returncode, 0)
        self.assertIn('Weather queue failed: ConfigCryptoError', actual.stdout + actual.stderr)
        self.assertEqual(sorted(p.name for p in self.spool.iterdir()), ['disabled.config'])
        self.assertEqual(stat.S_IMODE(self.spool.stat().st_mode), 0o710)

    def test_weather_probe_refuses_unsafe_temporary_parent_without_changing_it(self):
        self.assertTrue("<<'PYSLSWEATHERPROBE'" in SOURCE,
                      'The runtime-readable weather probe needs its own guarded scratch creator')
        code = SOURCE.split("<<'PYSLSWEATHERPROBE'\n", 1)[1].split('\nPYSLSWEATHERPROBE', 1)[0]
        target = self.base/'temporary-parent'
        target.mkdir(mode=0o1777); target.chmod(0o1777)
        sentinel = target/'preserved'; sentinel.write_text('preserve')
        aliases = self.base/'temporary-alias'; aliases.symlink_to(target, target_is_directory=True)
        for label, path, mode, owner in (
            ('not-sticky', target, 0o777, (0, 0)),
            ('native-owned', target, 0o1777, (self.account.pw_uid, self.account.pw_gid)),
            ('symlink', aliases, 0o1777, (0, 0)),
        ):
            with self.subTest(label=label):
                os.chown(target, *owner); target.chmod(mode)
                before = target.lstat()
                fixture = code.replace("'/tmp'", repr(str(path)))
                actual = subprocess.run(['/usr/bin/python3', '-I', '-c', fixture],
                                        capture_output=True, text=True, timeout=5)
                self.assertNotEqual(actual.returncode, 0)
                after = target.lstat()
                self.assertEqual((after.st_ino, after.st_uid, after.st_gid, after.st_mode),
                                 (before.st_ino, before.st_uid, before.st_gid, before.st_mode))
                self.assertEqual(sentinel.read_text(), 'preserve')
                self.assertEqual(sorted(x.name for x in target.iterdir()), ['preserved'])
        os.chown(target, 0, 0)

    def test_disabled_weather_probe_succeeds_with_private_installer_spool(self):
        block = SOURCE.split('  scheduler_probe="', 1)[1].split('  if [ ! -x /usr/sbin/sendmail ]; then', 1)[0]
        block = '  scheduler_probe="' + block
        before = self.spool.stat()
        actual = self.native_shell(block)
        self.assertEqual(actual.returncode, 0, actual.stdout + actual.stderr)
        self.assertNotIn('ConfigCryptoError', actual.stdout + actual.stderr)
        after = self.spool.stat()
        self.assertEqual((after.st_uid, after.st_gid, stat.S_IMODE(after.st_mode)),
                         (before.st_uid, before.st_gid, 0o710))
        self.assertEqual(list(self.spool.iterdir()), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
