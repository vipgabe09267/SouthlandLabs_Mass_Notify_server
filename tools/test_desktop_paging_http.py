#!/usr/bin/python3
"""Real loopback TLS, Apache, publisher, paging lease and desktop transports."""
import base64
import configparser
import http.client
import importlib.util
import json
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fixture = load('paging_http_fixture', 'tools/test_desktop_http_fleet.py')
notify = load('paging_notify', 'slsmassnotifyserver/bin/sls_mass_notify/sls_notify.py')
FEED = '/api/sipnotify/desktop'
STATE = 'mass-notifications.config'
HEADERS = {'X-SLS-Client-Version':'1.0.17-beta', 'X-SLS-SSE-Protocol':'2',
           'X-SLS-Payload-Schema':'1', 'X-SLS-Live-Paging':'1'}


class DesktopPagingHttp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.web = fixture.DesktopHttpFleetTests
        cls.web.setUpClass()
        cls.original = json.loads((fixture.DATA / STATE).read_bytes())

    @classmethod
    def tearDownClass(cls):
        cls.web.tearDownClass()

    def get(self, suffix='', client=0, headers=None, stream=False):
        conn = http.client.HTTPSConnection('localhost', self.web.port, context=self.web.context, timeout=10)
        self.addCleanup(conn.close)
        login = base64.b64encode(f'fixture-{client}:fixture-password'.encode()).decode()
        h = {'Authorization':'Basic '+login, **(HEADERS if headers is None else headers)}
        if stream:
            h['Accept']='text/event-stream'
        conn.request('GET', FEED+suffix, headers=h)
        response=conn.getresponse()
        self.assertIn('no-store',response.getheader('Cache-Control',''))
        if stream:
            self.assertEqual(response.status,200)
            return response.read().decode()
        return response.status, json.loads(response.read()), response.getheader('ETag')

    def test_delivery_modes(self):
        self.web.events([])
        _, first, _ = self.get('?last_event_id=')
        cursor = first['last_event_id']
        cfg=configparser.ConfigParser(interpolation=None)
        cfg.read_dict({'visual':{},'api':{'events_file':str(fixture.DATA/'sipnotify/sipnotify_events.jsonl')},
                       'desktop':{'client_ids':json.dumps({'fixture-0':'fixture-0'})}})
        for mode in ('none','tones','tts','tones_tts'):
            notify.push_announcement(cfg,'One text only.',[],desktop_targets=['fixture-0'],
                                     api_only=True,print_results=False,desktop_audio_mode=mode,is_test=True)
        status, feed, _ = self.get('?last_event_id='+cursor)
        self.assertEqual(status,200)
        self.assertEqual([e['desktop_audio']['mode'] for e in feed['events']],['none','tones','tts','tones_tts'])
        self.assertEqual([e['desktop_audio']['speech_text'] for e in feed['events']],['','','One text only.','One text only.'])
        self.assertTrue(all('xml' not in e and 'desktop_client_ids' not in e for e in feed['events']))
        sse=self.get('/stream?stream_seconds=1&last_event_id='+cursor,stream=True)
        self.assertEqual(sse.count('event: notification\n'),4)
        self.assertEqual(sse.count('"desktop_audio"'),4)
        self.assertFalse(self.get('?last_event_id='+cursor,client=1)[1]['events'])

    def test_page_over_tls(self):
        self.web.events([])
        group={'group_id':'west','name':'West lab','text_message':'Private page','desktop_client_ids':['fixture-0']}
        settings=dict(self.original, live_paging={'enabled':'1','groups':[group]})
        self.web.write_state(STATE,json.dumps(settings).encode())
        self.addCleanup(self.web.write_state,STATE,json.dumps(self.original).encode())
        status, baseline, tag=self.get('?last_event_id=')
        self.assertEqual(status,200)
        self.assertTrue(tag)
        self.assertEqual(baseline['live_paging']['pages'],[])
        self.assertEqual(baseline['live_paging']['sample_rate_hz'],16000)
        self.assertEqual(baseline['live_paging']['chunk_path'],FEED+'/page')
        cursor='?last_event_id='+baseline['last_event_id']
        server=r'''
        require "/usr/local/bin/sls_mass_notify/sls_desktop_paging.php";
        $settings=json_decode(file_get_contents("/var/lib/asterisk/SLS_Mass_Notifications_Plugin/mass-notifications.config"),true);
        $pages=new SLS\MassNotify\DesktopPaging();
        $owner=bin2hex(random_bytes(16));
        if (!$pages->listening($settings,"west") || !$pages->reserve($settings,"west",$owner,time()+60)) { exit(3); }
        $file=$pages->capturePath($settings,"west",$owner);
        file_put_contents($file,str_repeat("AB",16000));
        echo $pages::pageId($owner),"\n";fflush(STDOUT);
        fgets(STDIN);
        file_put_contents($file,"YZ",FILE_APPEND);
        $pages->finish();
        '''
        with subprocess.Popen(['runuser','-u','asterisk','--','/usr/bin/php','-r',server],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as writer:
            try:
                page_id=writer.stdout.readline().strip()
                self.assertRegex(page_id,'^[0-9a-f]{32}$')
                status, data, _=self.get(cursor,headers={**HEADERS,'If-None-Match':tag})
                self.assertTrue(data['unchanged'])
                self.assertEqual(data['last_event_id'],baseline['last_event_id'])
                self.assertEqual([p['page_id'] for p in data['live_paging']['pages']],[page_id])
                self.assertEqual(data['events'],[])
                self.assertEqual(self.get(cursor,client=1)[1]['live_paging']['pages'],[])
                self.assertNotIn('live_paging',self.get(cursor,headers={})[1])
                path='/page?page_id='+page_id+'&offset=0'
                status, batch, _=self.get(path)
                self.assertEqual(status,200)
                self.assertEqual(base64.b64decode(batch['pcm_base64'],validate=True),b'AB'*16000)
                self.assertEqual(batch['next_offset'],32000)
                self.assertFalse(batch['ended'])
                self.assertEqual(self.get(path,client=1)[0],404)
                self.assertEqual(self.get(path,headers={})[0],400)
                for suffix in ('1','-2','0&more=1','9999999999999'):
                    self.assertEqual(self.get(path[:-1]+suffix)[0],400)
                sse=self.get('/stream?stream_seconds=1',stream=True)
                self.assertEqual(sse.count('event: live_paging\n'),1)
                self.assertIn(page_id,sse)
                self.assertNotIn('event: notification',sse)
                self.assertNotIn('id: '+page_id,sse)
                self.assertNotIn('pcm_base64',sse)
                self.assertNotIn('event: live_paging',self.get('/stream?stream_seconds=1',headers={},stream=True))
                updated={**settings,'live_paging':{'enabled':'0','groups':[group]}}
                self.web.write_state(STATE,json.dumps(updated).encode())
                self.assertEqual(self.get(path)[0],404)
                self.web.write_state(STATE,json.dumps(settings).encode())
            finally:
                writer.communicate('\n',timeout=5)
        self.assertEqual(writer.returncode,0)
        status, last, _=self.get(path[:-1]+'32000')
        self.assertEqual(status,200)
        self.assertEqual(base64.b64decode(last['pcm_base64'],validate=True),b'YZ')
        self.assertTrue(self.get(cursor)[1]['live_paging']['pages'][0]['ended'])
        self.assertFalse(self.get(cursor)[1]['events'])
        self.assertEqual((fixture.DATA/'sipnotify/sipnotify_events.jsonl').read_bytes(),b'')


if __name__ == '__main__':
    unittest.main(verbosity=2)
