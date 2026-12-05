#!/usr/bin/env python3
"""Render the real composer beside native-sized Dashboard cards in Chromium."""
import base64
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / 'slsmassnotifyserver'
if (os.environ.get('SLS_TEST_NAMESPACE') != 'entered'
        or os.environ.get('SLS_TEST_PARENT_NET_NS') in (None, '', os.readlink('/proc/self/ns/net'))):
    raise SystemExit('Use the isolated fixture runner; no browser was started.')
driver = os.environ.get('SLS_UI_PYTHON_PATH')
browser = os.environ.get('SLS_UI_CHROMIUM')
jquery = os.environ.get('SLS_UI_JQUERY')
if not driver or not browser or not jquery or not Path(browser).is_file() or not Path(jquery).is_file():
    raise SystemExit('Local Chromium, driver and jQuery are required; no downloads or production browsing occurred.')
sys.path.insert(0, driver)
from playwright.sync_api import sync_playwright


class DashboardWidgetFit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory(prefix='sll-dashboard-fit-')
        cls.addClassCleanup(temporary.cleanup)
        cls.base = Path(temporary.name)
        (cls.base / 'jquery.js').write_bytes(Path(jquery).read_bytes())
        # The native Dashboard wrapper and standard form geometry are inert
        # presentation fixtures. The SLL metadata, markup and scripts are real.
        php = r'''<?php
function load_view($path,$variables=[]){extract($variables);ob_start();include $path;return ob_get_clean();}
$route=parse_url($_SERVER['REQUEST_URI'],PHP_URL_PATH);
if($route==='/jquery.js'){header('Content-Type: application/javascript');readfile(__DIR__.'/jquery.js');return;}
if($route==='/modules/slsmassnotifyserver/views/audience_source_picker.js'){
 header('Content-Type: application/javascript');readfile(MODULE.'/views/audience_source_picker.js');return;
}
if($route==='/fixture-login' || $route==='/config.php'){
 file_put_contents(__DIR__.'/requests.jsonl',json_encode([$route,$_SERVER['REQUEST_METHOD'],$_POST,$_GET])."\n",FILE_APPEND);
 if($route==='/fixture-login'){header('Content-Type: text/html');echo '<!DOCTYPE html><title>Private login fixture</title>';return;}
 if($_SERVER['REQUEST_METHOD']==='POST'){
  $responses=json_decode(file_get_contents(__DIR__.'/responses.json'),true);
  $response=array_shift($responses);
  file_put_contents(__DIR__.'/responses.json',json_encode($responses));
  if(!$response){http_response_code(500);return;}
  if(isset($response['location'])){header('Location: '.$response['location']);}
  http_response_code($response['status']);header('Content-Type: '.$response['type']);echo $response['body'];return;
 }
 header('Content-Type: application/json');echo '{"success":true,"cooldowns":{"announcement":{"remaining":0}}}';return;
}
if($route!=='/'){http_response_code(404);return;}
require MODULE.'/dashboard/sections/SlsMassNotifyAnnouncement.class.php';
$section=new \FreePBX\modules\Dashboard\Sections\SlsMassNotifyAnnouncement();
$metadata=$section->getSections([])[0];
$cardWidth=isset($_GET['narrow'])?($_GET['narrow']==='280'?'280px':'360px'):$metadata['width'];
$setup_complete=true;$csrf_token=str_repeat('a',64);
$announcement_targets=[['extension'=>'1001','name'=>str_repeat('Long handset name ',8),'registered'=>true]];
$announcement_group_targets=$announcement_targets;
$announcement_desktop_clients=[['client_id'=>'cli_fixture','username'=>'fixture-desktop','name'=>str_repeat('Long desktop name ',8),'enabled'=>true]];
$announcement_tones=['opening_fixture_with_a_long_readable_recording_name','closing_fixture'];
$announcement_groups=[];$announcement_webhooks=[];$outbound_voice_recipients=[];
?><!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1">
<style>
*{box-sizing:border-box}body{margin:0;padding:16px;font:14px Arial,sans-serif;color:#333;background:#fff}
.page{display:flex;flex-wrap:wrap;align-items:flex-start;gap:20px}.item{max-width:100%;min-width:0}
.displaybox{border-radius:4px;position:relative;border:1px solid #ddd;box-shadow:6px 10px 11px -2px rgba(163,163,163,.49)}
.displaybox .title-bar{border-radius:4px 4px 0 0;font-weight:bold;background:#f5f5f5;border-bottom:1px solid #ddd;color:#6f6f6f;text-align:center;font-size:120%;padding:1px}
.displaybox .content{border-radius:0 0 4px 4px;background:#fff;padding:5px;font-size:95%}
.native-box{padding:10px;border:1px solid #ddd;border-radius:4px;background:#fff;box-shadow:none;margin:5px 0 10px}
.native-box h4{font-size:14px;margin:0 0 9px}.container-fluid{padding:0 15px}.row{margin:0 -15px}.row:after{content:'';display:table;clear:both}
[class*=col-sm-]{position:relative;min-height:1px;padding:0 15px;width:100%}
@media(min-width:768px){.col-sm-7{float:left;width:58.333333%}.col-sm-5{float:left;width:41.666667%}.col-sm-4{float:left;width:33.333333%}.col-sm-6{float:left;width:50%}}
.form-group{margin-bottom:15px}.form-control{display:block;width:100%;height:34px;padding:6px 12px;font:14px Arial,sans-serif;color:#555;border:1px solid #ccc;border-radius:4px;background:#fff}
textarea.form-control{height:auto}label{display:inline-block;max-width:100%;margin-bottom:5px;font-weight:700}.checkbox label,.checkbox-inline{font-weight:400}
.checkbox,.checkbox-inline{position:relative;padding-left:20px}.checkbox input[type=checkbox],.checkbox-inline input[type=checkbox]{position:absolute;margin:3px 0 0 -20px}
.btn{display:inline-block;padding:6px 12px;font:14px/1.42857143 Arial,sans-serif;text-align:center;white-space:nowrap;vertical-align:middle;border:1px solid transparent;border-radius:4px;cursor:pointer}
.btn-default{color:#333;background:#fff;border-color:#ccc}.btn-primary{color:#fff;background:#337ab7;border-color:#2e6da4}.btn-sm{padding:5px 10px;font-size:12px}.btn-xs{padding:1px 5px;font-size:12px}.btn-link{color:#337ab7;background:transparent}
.text-muted,.help-block{color:#777}.help-block{display:block;margin:5px 0 10px}.badge{display:inline-block;padding:3px 7px;font-size:12px;font-weight:700;color:#fff;background:#777;border-radius:10px}
.label{padding:.2em .6em .3em;font-size:75%;font-weight:700;color:#fff;border-radius:.25em}.label-success{background:#5cb85c}.label-info{background:#5bc0de}.modal{display:none}[hidden]{display:none!important}
</style><script src="/jquery.js"></script></head><body>
<main class="page">
<section class="item" id="native-neighbor" style="width:550px"><div class="displaybox"><div class="title-bar">System Overview</div><div class="content"><div class="container-fluid"><div class="native-box"><h4>Summary</h4><p>System services are running.</p><label for="native-input">Native card control</label><input class="form-control" id="native-input" value="Unchanged neighboring widget"><button type="button" class="btn btn-default" id="native-button">Details</button></div></div></div></div></section>
<section class="item" id="sll-widget" style="width:<?php echo htmlspecialchars($cardWidth); ?>"><div class="displaybox"><div class="title-bar"><?php echo htmlspecialchars($metadata['title']); ?></div><div class="content"><?php include MODULE.'/dashboard/views/sections/sls-mass-notify-announcement.php'; ?></div></div></section>
</main></body></html>
'''.replace('MODULE', json.dumps(str(MODULE)))
        (cls.base / 'router.php').write_text(php)
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]
        cls.url = 'http://127.0.0.1:' + str(port)
        log = (cls.base / 'server.log').open('w')
        cls.addClassCleanup(log.close)
        cls.server = subprocess.Popen(['php', '-S', '127.0.0.1:' + str(port), str(cls.base / 'router.php')],
                                      cwd=cls.base, stdout=log, stderr=log)
        def stop():
            if cls.server.poll() is None:
                cls.server.terminate()
                try: cls.server.wait(timeout=3)
                except subprocess.TimeoutExpired: cls.server.kill(); cls.server.wait(timeout=3)
        cls.addClassCleanup(stop)
        deadline = time.monotonic() + 5
        while True:
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=.1): break
            except OSError:
                if cls.server.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError('Private Dashboard server failed: ' + (cls.base / 'server.log').read_text()[-1000:])
                time.sleep(.03)
        cls.playwright = sync_playwright().start()
        cls.addClassCleanup(cls.playwright.stop)
        cls.browser = cls.playwright.chromium.launch(executable_path=browser, headless=True,
                                                   args=['--no-sandbox', '--disable-dev-shm-usage'])
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        (self.base / 'requests.jsonl').write_text('')
        (self.base / 'responses.json').write_text('[]')
        self.context = self.browser.new_context(viewport={'width': 1440, 'height': 1000})
        self.addCleanup(self.context.close)
        self.page = self.context.new_page()
        self.errors = []
        self.page.on('pageerror', lambda error: self.errors.append(str(error)))
        self.external = []
        def route(request):
            if request.request.url.startswith(self.url + '/'):
                request.continue_()
            else:
                self.external.append(request.request.url); request.abort()
        self.page.route('**/*', route)

    def load(self, narrow=False, mobile=False):
        if mobile: self.page.set_viewport_size({'width': 360, 'height': 900})
        self.page.goto(self.url + ('/?narrow=' + str(narrow) if narrow else '/'))
        self.page.locator('#dashboard_announcement_body').wait_for()
        self.assertEqual(self.errors, [])

    def capture(self, label):
        if os.environ.get('SLS_HOME_UI_CAPTURE') == '1':
            png = self.page.screenshot(full_page=True)
            print('HOME_UI_SCREENSHOT ' + json.dumps({'name': label, 'png': base64.b64encode(png).decode()}), flush=True)

    def compose(self):
        self.load()
        self.page.locator('details.sls-destination-panel summary').first.click()
        self.page.locator('input[name="announcement_extensions[]"]').check()
        self.page.locator('#dashboard_announcement_body').fill('A private draft for fixture recipients')
        return self.page.locator('#dashboard-sls-mass-notify-announcement-submit')

    def fixture_requests(self):
        return [json.loads(line) for line in (self.base / 'requests.jsonl').read_text().splitlines()]

    def review_response(self):
        review = {'success': True, 'review': {'token': 'fixture-token',
            'expires_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() + 600)),
            'counts': {'phones': 1}, 'recipients': {'phones': ['1001']}, 'unavailable_phones': [],
            'speech': {'mode': 'none', 'maximum_seconds': 30}}}
        return {'status': 200, 'type': 'application/json', 'body': json.dumps(review)}

    def test_expired_review_keeps_draft_and_explains_sign_in_without_showing_html(self):
        for status in (200, 401, 403, 503):
            with self.subTest(status=status):
                html = '<!DOCTYPE html><html><head><title>Private PBX sign-in fixture</title></head></html>'
                (self.base / 'responses.json').write_text(json.dumps([{'status': status, 'type': 'text/html', 'body': html}]))
                (self.base / 'requests.jsonl').write_text('')
                submit = self.compose()
                submit.click()
                result = self.page.locator('#dashboard-sls-mass-notify-announcement-result.sls-status-danger')
                result.wait_for()
                message = result.inner_text()
                self.assertNotIn('Private PBX', message)
                self.assertIn('No announcement was sent', message)
                if status == 503:
                    self.assertIn('HTTP 503', message)
                else:
                    self.assertIn('sign in', message.lower())
                    self.assertIn('new tab', message.lower())
                self.assertEqual(self.page.locator('#dashboard_announcement_body').input_value(), 'A private draft for fixture recipients')
                self.assertTrue(self.page.locator('input[name="announcement_extensions[]"]').is_checked())
                self.assertTrue(submit.is_enabled())
                posts = [row for row in self.fixture_requests() if row[1] == 'POST']
                self.assertEqual(len(posts), 1)
                self.assertEqual(posts[0][3].get('display'), 'slsmassnotifyserver')
                self.assertEqual(posts[0][2].get('announcement_preview'), '1')
                self.assertEqual(posts[0][2].get('announcement_review'), '1')
                self.assertNotIn('announcement_review_token', posts[0][2])
                self.assertEqual(self.errors, [])

    def test_unconfirmed_send_cannot_replay_on_redirect_or_unlock_on_cooldown(self):
        for failed in ({'status': 307, 'type': 'text/html', 'body': '', 'location': '/fixture-login'},
                       {'status': 308, 'type': 'text/html', 'body': '', 'location': '/fixture-login'},
                       {'status': 200, 'type': 'text/html', 'body': '<!DOCTYPE html><title>Fixture sign-in</title>'},
                       {'status': 200, 'type': 'application/json', 'body': '{}'},
                       {'status': 200, 'type': 'application/json', 'body': '{"success":true,"cooldowns":{}}'},
                       {'status': 200, 'type': 'application/json', 'body': '{"success":false,"state":"missing","message":"Announcement job is unavailable."}'},
                       {'status': 200, 'type': 'application/json', 'body': '{"success":false,"state":"failed","message":"Announcement job is unreadable."}'},
                       {'status': 200, 'type': 'application/json', 'body': json.dumps({
                           'success': False, 'state': 'failed', 'job_id': 'job_' + '1' * 32, 'submission_uncertain': True,
                           'receipts': [{'channel': 'desktop', 'target': 'fixture-desktop', 'state': 'received', 'detail': 'First recipient confirmed.'}]})}):
            with self.subTest(response=failed):
                (self.base / 'responses.json').write_text(json.dumps([self.review_response(), failed]))
                (self.base / 'requests.jsonl').write_text('')
                submit = self.compose()
                submit.click()
                self.page.locator('#sls-delivery-review').wait_for()
                submit.click()
                result = self.page.locator('#dashboard-sls-mass-notify-announcement-result')
                self.page.wait_for_function("document.querySelector('#dashboard-sls-mass-notify-announcement-submit').getAttribute('aria-busy') === 'false'")
                posts = [row for row in self.fixture_requests() if row[1] == 'POST']
                self.assertEqual([row[0] for row in posts], ['/config.php', '/config.php'])
                self.assertEqual(posts[1][2].get('announcement_review_token'), 'fixture-token')
                self.assertNotIn('announcement_preview', posts[1][2])
                self.assertIn('Notification Logs', result.inner_text())
                if 'submission_uncertain' in failed['body']:
                    self.assertIn('First recipient confirmed.', self.page.locator('#sls-announcement-receipts').text_content())
                self.assertTrue(submit.is_disabled())
                # Visibility return polls cooldown. Zero remaining cannot confirm receipt of the send.
                with self.page.expect_response(lambda r: 'slsmassnotifyserver_action=cooldowns' in r.url):
                    self.page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
                self.page.evaluate("new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
                self.assertTrue(submit.is_disabled())
                self.assertEqual(self.errors, [])

    def test_confirmed_predispatch_rejection_leaves_draft_available_for_review(self):
        rejection = {'success': False, 'delivery_started': False, 'message': 'Fixture security token expired. Reload the Dashboard.'}
        (self.base / 'responses.json').write_text(json.dumps([self.review_response(),
            {'status': 403, 'type': 'application/json', 'body': json.dumps(rejection)}]))
        submit = self.compose()
        submit.click()
        self.page.locator('#sls-delivery-review').wait_for()
        submit.click()
        result = self.page.locator('#dashboard-sls-mass-notify-announcement-result.sls-status-danger')
        result.wait_for()
        self.assertIn('No announcement was sent.', result.inner_text())
        self.assertIn(rejection['message'], result.inner_text())
        self.assertTrue(submit.is_enabled())
        self.assertEqual(submit.inner_text().strip(), 'Review and Send')
        self.assertEqual(len([row for row in self.fixture_requests() if row[1] == 'POST']), 2)

    def test_two_person_approval_does_not_report_delivery(self):
        approval = {'success': True, 'state': 'awaiting_approval', 'awaiting_approval': True,
            'delivery_started': False, 'review_id': 'fixture-approval',
            'message': 'Awaiting approval from two distinct authorized people. No delivery has started.'}
        (self.base / 'responses.json').write_text(json.dumps([self.review_response(),
            {'status': 200, 'type': 'application/json', 'body': json.dumps(approval)}]))
        submit = self.compose()
        submit.click()
        self.page.locator('#sls-delivery-review').wait_for()
        submit.click()
        self.page.wait_for_function("document.querySelector('#dashboard-sls-mass-notify-announcement-submit').getAttribute('aria-busy') === 'false'")
        result = self.page.locator('#dashboard-sls-mass-notify-announcement-result')
        self.assertIn(approval['message'], result.inner_text())
        self.assertIn('sls-status-info', result.get_attribute('class'))
        self.assertEqual(len([row for row in self.fixture_requests() if row[1] == 'POST']), 2)

    def test_definitive_send_failures_keep_the_server_verdict_and_receipts(self):
        for verdict in ({'success': False, 'state': 'failed', 'delivery_started': False, 'message': 'Rejected before delivery.'},
                        {'success': False, 'state': 'failed', 'job_id': 'job_' + '2' * 32, 'message': 'The desktop rejected this job.',
                         'receipts': [{'channel': 'desktop', 'target': 'fixture-desktop', 'state': 'failed', 'detail': 'Recipient rejected.'}]}):
            with self.subTest(verdict=verdict):
                (self.base / 'responses.json').write_text(json.dumps([self.review_response(),
                    {'status': 200, 'type': 'application/json', 'body': json.dumps(verdict)}]))
                submit = self.compose()
                submit.click()
                self.page.locator('#sls-delivery-review').wait_for()
                submit.click()
                result = self.page.locator('#dashboard-sls-mass-notify-announcement-result.sls-status-warning')
                result.wait_for()
                self.assertIn(verdict['message'], result.inner_text())
                self.assertTrue(submit.is_enabled())
                if 'receipts' in verdict:
                    self.assertIn('Recipient rejected.', self.page.locator('#sls-announcement-receipts').text_content())

    def test_job_poll_keeps_tracking_until_the_same_job_confirms_a_result(self):
        job = 'job_' + '1' * 32
        wrong = 'job_' + '2' * 32
        self.page.add_init_script("sessionStorage.setItem('sls-announcement-job'," + json.dumps(job) + ")")
        poll = {'result': {'success': True, 'state': 'complete', 'job_id': wrong}}
        def respond(route):
            self.assertEqual(route.request.method, 'GET')
            route.fulfill(status=200, content_type='application/json', body=json.dumps(poll['result']))
        self.page.route('**/*slsmassnotifyserver_action=announcement_job*', respond)
        self.load()
        result = self.page.locator('#dashboard-sls-mass-notify-announcement-result')
        result.wait_for()
        submit = self.page.locator('#dashboard-sls-mass-notify-announcement-submit')
        self.assertEqual(self.page.evaluate("sessionStorage.getItem('sls-announcement-job')"), job)
        self.assertTrue(submit.is_disabled())
        self.assertNotIn('Announcement submitted', result.inner_text())
        poll['result'] = {'success': True, 'state': 'complete', 'job_id': job}
        self.page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        self.page.wait_for_function("sessionStorage.getItem('sls-announcement-job') === null")
        self.assertTrue(submit.is_enabled())
        self.assertIn('Announcement submitted', result.inner_text())
        self.assertEqual([row for row in self.fixture_requests() if row[1] == 'POST'], [])

    def assert_contained(self):
        self.assertEqual(self.external, [], 'Widget attempted an external request')
        metrics = self.page.locator('#dashboard-sls-mass-notify-announcement').evaluate('''root=>{
            const box=root.getBoundingClientRect();
            return {width:box.width,scroll:root.scrollWidth,client:root.clientWidth,
              escaped:[...root.querySelectorAll('input:not([type=hidden]),select,textarea,button,summary,img,audio')]
               .filter(node=>node.getClientRects().length&&getComputedStyle(node).display!=='none'&&!node.closest('.modal'))
               .filter(node=>{const r=node.getBoundingClientRect();return r.left<box.left-2||r.right>box.right+2})
               .map(node=>node.id||node.tagName)};
        }''')
        self.assertLessEqual(metrics['scroll'], metrics['client'] + 2, metrics)
        self.assertEqual(metrics['escaped'], [], metrics)
        self.assertEqual(self.errors, [])

    def test_widget_has_native_dashboard_card_width_and_surface(self):
        self.load()
        self.capture('desktop')
        native = self.page.locator('#native-neighbor').bounding_box()
        own = self.page.locator('#sll-widget').bounding_box()
        self.assertAlmostEqual(own['width'], native['width'], delta=1,
                               msg='SLL card must fit the same Dashboard column as native cards')
        style = self.page.locator('.sls-step-card').first.evaluate('''n=>{const s=getComputedStyle(n);return {shadow:s.boxShadow,radius:s.borderRadius,color:s.color}}''')
        reference = self.page.locator('.native-box').evaluate('''n=>{const s=getComputedStyle(n);return {shadow:s.boxShadow,radius:s.borderRadius,color:s.color}}''')
        self.assertEqual(style, reference, 'Inner SLL surface must use the native neutral card treatment')
        self.assert_contained()

    def test_narrow_card_reflows_on_a_wide_screen(self):
        self.load(narrow=True)
        self.capture('narrow-card-wide-screen')
        message = self.page.locator('#dashboard_announcement_body').bounding_box()
        audio = self.page.locator('.sls-option-box').bounding_box()
        self.assertGreater(audio['y'], message['y'] + message['height'],
                           'Audio options must stack below the message in a narrow card even on a wide screen')
        self.assertGreater(message['width'], 250, 'The message field was squeezed by a viewport-only breakpoint')
        self.assert_contained()

    def test_expanded_targets_and_colored_preview_stay_inside_mobile_card(self):
        self.load(mobile=True)
        for panel in self.page.locator('#dashboard-sls-mass-notify-announcement-form > .sls-step-card .sls-destination-panel').all():
            panel.locator('summary').click()
        self.page.locator('#dashboard_announcement_colored').check()
        self.page.locator('#dashboard_announcement_body').fill('Long announcement ' * 20)
        self.page.locator('#dashboard_announcement_title').fill('A long title for the color sample')
        self.capture('mobile-expanded')
        self.assert_contained()
        self.assertLessEqual(self.page.evaluate('document.documentElement.scrollWidth'), 360)

    def test_scoped_styling_keeps_neighbor_controls_unchanged(self):
        self.load(narrow=True)
        styles = self.page.locator('#native-input').evaluate('''node=>{
          const style=getComputedStyle(node),button=getComputedStyle(document.getElementById('native-button'));
          return {height:style.height,font:style.fontSize,radius:style.borderRadius,button:button.height};}''')
        self.assertEqual(styles, {'height': '34px', 'font': '14px', 'radius': '4px', 'button': '34px'})
        self.page.locator('.sls-destination-panel summary').first.focus()
        self.page.keyboard.press('Enter')
        self.assertTrue(self.page.locator('.sls-destination-panel').first.evaluate('(node)=>node.open'))
        self.assert_contained()

    def test_very_narrow_card_keeps_preview_controls_and_designer_usable(self):
        self.load(narrow=280)
        self.page.locator('#dashboard_announcement_colored').check()
        self.page.locator('#dashboard_announcement_title').fill('Long preview heading')
        self.assert_contained()
        message = self.page.locator('#dashboard_announcement_body').bounding_box()
        audio = self.page.locator('.sls-option-box').bounding_box()
        self.assertGreater(audio['y'], message['y'] + message['height'])


if __name__ == '__main__':
    unittest.main()
