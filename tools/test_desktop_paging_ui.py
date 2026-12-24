#!/usr/bin/env python3
"""Check desktop listener selection and the PHP save round trip offline."""
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
if (os.environ.get('SLS_TEST_NAMESPACE') != 'entered'
        or os.environ.get('SLS_TEST_PARENT_NET_NS') in (None, '', os.readlink('/proc/self/ns/net'))):
    raise SystemExit('Use the isolated fixture runner; no browser was started.')
driver = os.environ.get('SLS_UI_PYTHON_PATH')
browser = os.environ.get('SLS_UI_CHROMIUM')
if (not driver or not browser or not Path(browser).is_file()
        or not all(Path(os.environ.get(name,'')).is_file() for name in ['SLS_UI_BOOTSTRAP_CSS','SLS_UI_JQUERY'])):
    print('SKIPPED optional desktop paging browser checks: set SLS_UI_PYTHON_PATH, SLS_UI_CHROMIUM, SLS_UI_BOOTSTRAP_CSS and SLS_UI_JQUERY. No downloads ran.')
    raise SystemExit(1 if os.environ.get('SLS_UI_REQUIRED') == '1' else 0)
sys.path.insert(0, driver)
from playwright.sync_api import sync_playwright


from urllib.parse import parse_qs
from playwright.sync_api import expect


def exchange(settings, post=''):
    source = (ROOT / 'tools/test_live_paging.php').read_text()
    model = source[source.index('class PagingFixtureModule'):source.index('$root = sys_get_temp_dir()')]
    code = r'''
    set_error_handler(function($severity,$message){throw new RuntimeException($message);});
    function load_view($path, $variables) { return ''; }
    require $argv[1].'/Paging.php';
    ''' + model + r'''
    $csrf_token='fixture';
    $hero_image='';
    $settings=json_decode($argv[2], true, 32, JSON_THROW_ON_ERROR);
    if ($argv[3] !== '') {
        parse_str($argv[3], $form);
        $fixture = new PagingFixtureModule($settings);
        $result = $fixture->saveLivePagingSettings($form['live_paging']);
        echo json_encode([$result,$fixture->saved], JSON_THROW_ON_ERROR);
        return;
    }
    $available_extensions=[['extension'=>'1000','name'=>'Security office'],['extension'=>'1001','name'=>'North']];
    $desktop_readiness=['d_w'=>['username'=>'desk_w','live_paging_ready'=>true,'connection'=>'recent','last_seen_ip'=>'192.0.2.123'],
                        'd_e'=>['username'=>'previous_name','live_paging_ready'=>true,'connection'=>'streaming'],
                        'd_s'=>['username'=>'desk_s','live_paging_ready'=>false,'connection'=>'inactive','last_seen_at'=>'2025-02-10T13:20:00Z']];
    $active_paging_enabled=$settings['live_paging']['enabled']==='1';
    $active_paging_extension=$settings['live_paging']['extension'];
    $paging=array_replace(\SLS\MassNotify\LivePagingConfig::defaults(),$settings['live_paging']);
    require $argv[1].'/views/paging.php';
    '''
    return subprocess.check_output(['php','-r',code,str(ROOT/'slsmassnotifyserver'),json.dumps(settings),post],
                                   text=True,timeout=10)


class DesktopListenerEditor(unittest.TestCase):
    def test_editor_across_form_factors(self):
        url = 'https://pbx.example.test/config.php?display=slsmassnotifyserver_paging'
        jquery = Path(os.environ['SLS_UI_JQUERY']).read_text()
        css = Path(os.environ['SLS_UI_BOOTSTRAP_CSS']).read_text()
        settings = {'live_paging': {'enabled':'0','extension':'700','groups':[]}, 'desktop_clients':[
            {'enabled':'1','name':'West <Lobby>','client_id':'d_w','username':'desk_w','password_hash':'fixture-private'},
            {'enabled':'1','name':'East Lobby','client_id':'d_e','username':'desk_e'},
            {'enabled':'1','name':'Sleeping laptop','client_id':'d_s','username':'desk_s'},
            {'enabled':'0','name':'Unused desktop','client_id':'d_old','username':'old'}]}
        errors, results = [], []

        def handle(route):
            if route.request.url != url:
                route.abort()
                return
            data = route.request.post_data
            if not data:
                body = exchange(settings)
                self.assertNotIn('fixture-private',body)
                self.assertNotIn('Unused desktop',body)
                self.assertNotIn('192.0.2.123',body)
                self.assertNotIn('previous_name',body)
                self.assertNotIn('$2y$',body)
                route.fulfill(content_type='text/html',body=(
                    '<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1">'
                    '<meta charset="UTF-8"><style>'+css+'</style><script>'+jquery+'</script><body>'+body+'</body>'))
                return
            fields = parse_qs(data)
            if fields['slsmassnotifyserver_action']==['generate_paging_pin']:
                response = {'success':True,'pin':'0042'}
            else:
                self.assertEqual(fields['slsmassnotifyserver_action'],['save_live_paging'])
                self.assertEqual(fields.get('sls_paging_form_complete'),['1'])
                response, saved = json.loads(exchange(settings,data))
                results.append(response)
                if response.get('success'):
                    settings.update(saved)
            route.fulfill(json=response)

        with sync_playwright() as playwright:
            chromium = playwright.chromium.launch(executable_path=browser,headless=True,
                                                  args=['--no-sandbox','--disable-dev-shm-usage'])
            try:
                page = chromium.new_page(viewport={'width':1366,'height':820})
                page.set_default_timeout(4500)
                page.on('pageerror', lambda exc: errors.append(str(exc)))
                page.route('**/*', handle)
                page.goto(url)
                warning = page.get_by_text('No IVRs are available.', exact=False)
                expect(warning).to_be_visible()
                contrast = warning.evaluate("""element => {
                    const light = value => {
                        const [r,g,b] = value.match(/[0-9.]+/g).map(Number).map(v => v/255)
                            .map(v => v <= 0.04045 ? v/12.92 : ((v+0.055)/1.055)**2.4)
                        return 0.2126*r + 0.7152*g + 0.0722*b
                    }
                    const fg = light(getComputedStyle(element).color)
                    for (let node = element; node; node = node.parentElement) {
                        const color = getComputedStyle(node).backgroundColor
                        if (!color.startsWith('rgb(')) continue
                        const bg = light(color)
                        return (Math.max(fg,bg)+0.05)/(Math.min(fg,bg)+0.05)
                    }
                    return 1.05/(fg+0.05)
                }""")
                self.assertGreaterEqual(contrast, 4.5)

                def field(name):
                    return page.locator('#sls-paging-'+name)

                def save():
                    try:
                        with page.expect_navigation(wait_until='domcontentloaded'):
                            field('save-group').click()
                    except Exception:
                        print(errors,results,field('error').text_content(),field('editor-error').text_content())
                        raise
                    self.assertTrue(results[-1]['success'],results[-1])
                    return settings['live_paging']['groups'][0]

                field('enabled').check()
                field('add').click()
                field('group-name').fill('Front office')
                expect(field('pin')).to_have_value('0042')
                field('authorized-selector').locator('input[value="1000"]').check()
                field('save-group').click()
                expect(field('editor-error')).to_be_visible()
                self.assertFalse(results)
                desktop = field('desktop-selector')
                search = desktop.get_by_role('searchbox')
                east = desktop.get_by_label('East Lobby',exact=False)
                sleeping = desktop.get_by_label('Sleeping laptop',exact=False)
                expect(east).to_be_hidden()
                expect(sleeping).to_be_hidden()
                desktop.get_by_role('button', name='Show inactive', exact=False).click()
                expect(sleeping).to_be_visible()
                self.assertIn('2025-02-10', desktop.inner_text())
                expect(east).to_be_visible()
                desktop.get_by_role('button', name='Select active').click()
                expect(east).not_to_be_checked()
                expect(sleeping).not_to_be_checked()
                expect(desktop.get_by_label('West <Lobby>',exact=False)).to_be_checked()
                desktop.get_by_role('button', name='Clear selection').click()
                desktop.get_by_role('button', name='Hide inactive',exact=False).click()
                expect(sleeping).to_be_hidden()
                search.fill('missing desk')
                self.assertIn('No matching desktops',desktop.inner_text())
                self.assertNotIn('At least one required',field('editor').inner_text())
                search.fill('west')
                self.assertEqual(desktop.locator('input[type=checkbox]:visible').count(),1)
                west = desktop.get_by_label('West <Lobby>',exact=False)
                west.press('Space')
                expect(west).to_be_checked()
                self.assertIn('Recent opt-in',desktop.inner_text())
                search.fill('')
                self.assertEqual(desktop.inner_text().count('Recent opt-in'),1)
                self.assertEqual(desktop.locator('input[type=checkbox]').count(),3)
                expect(desktop.get_by_label('East Lobby',exact=False)).not_to_be_checked()
                desktop.scroll_into_view_if_needed()
                row=save()
                self.assertEqual((row['desktop_client_ids'],row['extensions']),(['d_w'],[]))
                self.assertIn('1 desktop listener',field('rows').inner_text().lower())
                page.set_viewport_size({'width':360,'height':720})
                page.get_by_role('button',name='Edit group: Front office').click()
                expect(west).to_be_checked()
                desktop.scroll_into_view_if_needed()
                self.assertTrue(page.evaluate('''() => [document.documentElement,
                    document.querySelector('.sls-paging-modal-body')].every(e=>e.scrollWidth <= e.clientWidth+1)'''))
                field('audio-selector').locator('input[value="1001"]').check()
                desktop.get_by_role('button', name='Show inactive',exact=False).click()
                sleeping.check()
                mixed=save()
                self.assertCountEqual(mixed['desktop_client_ids'],['d_w','d_s'])
                self.assertEqual(mixed['extensions'],['1001'])
                self.assertEqual(row['pin_hash'],mixed['pin_hash'])
                page.get_by_role('button',name='Edit group: Front office').click()
                expect(sleeping).to_be_checked()
                expect(sleeping).to_be_visible()
                sleeping.uncheck()
                west.uncheck()
                edited=save()
                self.assertEqual((edited.get('desktop_client_ids',[]),edited['extensions']),([],['1001']))
                self.assertEqual(errors,[])
            finally:
                chromium.close()


if __name__ == '__main__':
    unittest.main()
