import importlib.util
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
os.environ['MOIPTV_DATA'] = tempfile.mkdtemp()
_spec = importlib.util.spec_from_file_location('ic', os.path.join(HERE, '..', 'iptv_checker.py'))
ic = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ic)
import mock_iptv as mk


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mock, cls.mstate, cls.murl = mk.start()
        cls.app = ic.ThreadingHTTPServer(('127.0.0.1', 0), ic.Handler)
        threading.Thread(target=cls.app.serve_forever, daemon=True).start()
        cls.aurl = f'http://127.0.0.1:{cls.app.server_address[1]}'

    @classmethod
    def tearDownClass(cls):
        cls.app.shutdown()
        cls.mock.shutdown()

    def post(self, path, body, timeout=60):
        req = urllib.request.Request(self.aurl + path, data=json.dumps(body).encode(),
                                     headers={'Content-Type': 'application/json', 'X-IPTV-Checker': '1'})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode())

    def get(self, path, timeout=30):
        with urllib.request.urlopen(self.aurl + path, timeout=timeout) as r:
            return r.status, r.read(), dict(r.headers)

    def reg(self, **kw):
        d = dict(type='xtream', host=self.murl, username=mk.USER, password=mk.PASS)
        d.update(kw)
        return self.post('/api/reg', d)['s']

    def stream_path(self, sid, **kw):
        q = dict(t=ic.TOKEN, s=sid)
        q.update(kw)
        return '/stream?' + urllib.parse.urlencode(q)


class TestCheck(Base):
    def test_xtream_ok_and_history(self):
        r = self.post('/api/check', dict(host=self.murl, username=mk.USER, password=mk.PASS, timeout=8))
        self.assertEqual(r['state'], 'active')
        self.assertEqual(r['max_cons'], 2)
        self.assertEqual(r['formats'], ['m3u8', 'ts'])
        r2 = self.post('/api/check', dict(host=self.murl, username=mk.USER, password=mk.PASS, timeout=8))
        self.assertEqual(r2['prev']['s'], 'active')
        self.assertGreaterEqual(len(r2['hist']), 2)

    def test_wrong_password(self):
        r = self.post('/api/check', dict(host=self.murl, username=mk.USER, password='bad', timeout=8))
        self.assertEqual(r['state'], 'invalid')

    def test_offline_message(self):
        r = self.post('/api/check', dict(host='http://127.0.0.1:1', username='a', password='b', timeout=3))
        self.assertEqual(r['state'], 'offline')
        self.assertTrue(r['message'])

    def test_stalker(self):
        r = self.post('/api/check', dict(type='stalker', portal=self.murl + '/portal.php', mac=mk.MAC, timeout=8))
        self.assertEqual(r['state'], 'active')

    def test_m3u(self):
        r = self.post('/api/check', dict(type='m3u', url=self.murl + '/list.m3u', timeout=8))
        self.assertEqual(r['state'], 'active_m3u')
        self.assertIn('#EXTINF', r['rawM3u'])

    def test_domain_limit_setting(self):
        ic.set_settings({'per_domain': 1})
        try:
            ts = []
            res = []
            def go():
                res.append(self.post('/api/check', dict(host=self.murl, username=mk.USER, password=mk.PASS, timeout=8))['state'])
            for _ in range(4):
                t = threading.Thread(target=go); t.start(); ts.append(t)
            for t in ts: t.join()
            self.assertEqual(res, ['active'] * 4)
        finally:
            ic.set_settings({'per_domain': 2})


class TestDeep(Base):
    def test_deep_excellent_or_good(self):
        r = self.post('/api/deep', dict(host=self.murl, username=mk.USER, password=mk.PASS, timeout=8))
        self.assertGreaterEqual(r['ok'], 1, r)
        self.assertIn(r['quality'], ('excellent', 'good', 'weak'))
        self.assertTrue(r['samples'][0]['ok'])

    def test_deep_none_on_html(self):
        # يصنّف الرد HTML كغير بث
        r = ic._probe_sample(self.murl + '/html', ic._OPENER, 5)
        self.assertFalse(r['ok'])

    def test_looks_ts(self):
        self.assertTrue(ic._looks_ts((b'\x47' + b'\0' * 187) * 6))
        self.assertFalse(ic._looks_ts(b'hello world' * 100))


class TestDetailsAndInfo(Base):
    def test_details(self):
        r = self.post('/api/details', dict(host=self.murl, username=mk.USER, password=mk.PASS))
        self.assertEqual(r['counts'], {'live': 2, 'vod': 1, 'series': 1})
        self.assertEqual(r['formats'], ['m3u8', 'ts'])

    def test_epg_vod_series(self):
        e = self.post('/api/epg', dict(host=self.murl, username=mk.USER, password=mk.PASS, stream_id=101))
        self.assertEqual(e['items'][0]['title'], 'Evening News')
        v = self.post('/api/vodinfo', dict(host=self.murl, username=mk.USER, password=mk.PASS, vod_id=201))
        self.assertEqual(v['info']['plot'], 'movie plot')
        s = self.post('/api/series', dict(host=self.murl, username=mk.USER, password=mk.PASS, series_id=301))
        self.assertEqual([x['season'] for x in s['episodes']], ['1', '2'])
        self.assertEqual(s['info']['plot'], 'plot text')

    def test_content_has_icons(self):
        c = self.post('/api/content', dict(host=self.murl, username=mk.USER, password=mk.PASS))
        self.assertTrue(c['live']['items'][0]['icon'])
        self.assertEqual(c['vod']['cats'], {'5': 'Movies'})


class TestStreaming(Base):
    def test_token_required(self):
        sid = self.reg()
        with self.assertRaises(urllib.error.HTTPError) as cm:
            self.get('/stream?' + urllib.parse.urlencode(dict(s=sid, id=101, ext='ts', kind='live')))
        self.assertEqual(cm.exception.code, 403)

    def test_ts_stream_through_proxy(self):
        sid = self.reg()
        st, body, _ = self.get(self.stream_path(sid, id=101, ext='ts', kind='live'))
        self.assertEqual(st, 200)
        self.assertTrue(ic._looks_ts(body[:4000]))

    def test_creds_not_in_url(self):
        sid = self.reg()
        self.assertNotIn(mk.PASS, self.stream_path(sid, id=101, ext='ts', kind='live'))

    def test_hls_rewrite(self):
        sid = self.reg()
        st, body, hd = self.get(self.stream_path(sid, id=101, ext='m3u8', kind='live'))
        txt = body.decode()
        self.assertIn('mpegurl', hd.get('Content-Type', '').lower())
        self.assertNotIn(self.murl, txt)               # لا روابط مباشرة للسيرفر
        self.assertEqual(txt.count('/relay?t='), 3)    # مقطعان + مفتاح التشفير
        # اتبع أول مقطع عبر الوسيط
        seg = [l for l in txt.splitlines() if l.startswith('/relay?')][1]
        st2, b2, _ = self.get(seg)
        self.assertTrue(ic._looks_ts(b2[:4000]))

    def test_probe_ok_and_error(self):
        sid = self.reg()
        _, b, _ = self.get(self.stream_path(sid, id=101, ext='ts', kind='live', probe=1))
        j = json.loads(b)
        self.assertEqual((j['status'], j['kind']), (200, 'ts'))
        bad = self.reg(password='wrong')
        _, b, _ = self.get(self.stream_path(bad, id=101, ext='ts', kind='live', probe=1))
        self.assertEqual(json.loads(b)['status'], 403)

    def test_relay_m3u_item(self):
        sid = self.reg(type='m3u', host=self.murl + '/list.m3u', username='', password='')
        u = f'{self.murl}/live/{mk.USER}/{mk.PASS}/101.ts'
        st, body, _ = self.get('/relay?' + urllib.parse.urlencode(dict(t=ic.TOKEN, s=sid, u=u)))
        self.assertTrue(ic._looks_ts(body[:4000]))

    def test_stalker_channels_and_link(self):
        r = self.post('/api/stalker', dict(portal=self.murl + '/portal.php', mac=mk.MAC))
        self.assertEqual(r['items'][0]['name'], 'ST One')
        self.assertEqual(r['cats'], {'10': 'Arabic'})
        sid = self.reg(type='stalker', host=self.murl + '/portal.php', mac=mk.MAC, username='', password='')
        st, body, _ = self.get(self.stream_path(sid, cmd=r['items'][0]['cmd']))
        self.assertTrue(ic._looks_ts(body[:4000]))

    def test_proxy_per_server_is_used(self):
        # بروكسي غير صالح يجب أن يفشل البث (يثبت أن بروكسي السيرفر يُستخدم فعلاً)
        saved = {k: os.environ.pop(k) for k in ('no_proxy', 'NO_PROXY') if k in os.environ}
        try:
            sid = self.reg(proxy='http://127.0.0.1:9')
            with self.assertRaises(urllib.error.HTTPError) as cm:
                self.get(self.stream_path(sid, id=101, ext='ts', kind='live'))
            self.assertEqual(cm.exception.code, 502)
            ok = self.reg()                       # بدون بروكسي يعمل
            self.assertEqual(self.get(self.stream_path(ok, id=101, ext='ts', kind='live'))[0], 200)
        finally:
            os.environ.update(saved)

    @unittest.skipUnless(shutil.which('ffmpeg'), 'ffmpeg غير متوفر')
    def test_transcode_and_codec(self):
        sid = self.reg()
        src = self.stream_path(sid, id=101, ext='ts', kind='live')
        c = self.post('/api/codec', dict(src=src), timeout=60)
        self.assertTrue(c['ok'], c)
        self.assertEqual(c['video'], 'h264')
        q = urllib.parse.urlencode(dict(t=ic.TOKEN, s=sid, src=src, mode='full', fmt='ts'))
        st, body, hd = self.get('/transcode?' + q, timeout=90)
        self.assertEqual(hd.get('Content-Type'), 'video/mp2t')
        self.assertTrue(ic._looks_ts(body[:8000]))


class TestSessionSettingsLog(Base):
    def test_session_roundtrip(self):
        self.assertTrue(self.post('/api/session', dict(op='save', data={'rows': [{'id': 1, 'host': 'h'}]}))['ok'])
        self.assertEqual(self.post('/api/session', dict(op='load'))['data']['rows'][0]['host'], 'h')

    def test_session_beacon_with_token(self):
        req = urllib.request.Request(self.aurl + '/api/session?t=' + ic.TOKEN,
                                     data=json.dumps({'op': 'save', 'data': {'x': 1}}).encode(),
                                     headers={'Content-Type': 'text/plain'})
        with urllib.request.urlopen(req) as r:
            self.assertTrue(json.loads(r.read())['ok'])
        req = urllib.request.Request(self.aurl + '/api/session', data=b'{}', headers={'Content-Type': 'text/plain'})
        with self.assertRaises(urllib.error.HTTPError):
            urllib.request.urlopen(req)

    def test_settings_and_caps(self):
        r = self.post('/api/settings', dict(op='set', data={'ext_player': 'mpv', 'bogus': 1}))
        self.assertEqual(r['settings']['ext_player'], 'mpv')
        self.assertNotIn('bogus', r['settings'])
        self.post('/api/settings', dict(op='set', data={'ext_player': 'auto'}))
        self.assertIn('ffmpeg', r['caps'])

    def test_log_redacts_passwords(self):
        self.post('/api/check', dict(host=self.murl, username=mk.USER, password=mk.PASS, timeout=8))
        items = self.post('/api/log', dict(op='get'))['items']
        self.assertTrue(items)
        self.assertNotIn(mk.PASS, json.dumps(items))

    def test_data_dir_env(self):
        self.assertEqual(ic._DATA_DIR, os.environ['MOIPTV_DATA'])


# ---------------- 8.0: تشغيل بلا انقطاع ----------------
def _ts(v):
    return bytes([0x21 | (v >> 30 & 7) << 1, v >> 22 & 255, (v >> 15 & 127) << 1 | 1, v >> 7 & 255, (v & 127) << 1 | 1])


def ts_frames(first, count, step=3600, base=0, key=25, audio=True):
    """بث TS مصغّر: كل إطار فيديو حزمتان، ومعه إطار صوت. رقم الإطار مكتوب داخله."""
    out, cc = [], {}

    def pkt(pid, body, start):
        cc[pid] = (cc.get(pid, -1) + 1) & 15
        pad = 184 - len(body)
        af = b''
        if pad > 0:
            af = bytes([pad - 1]) + (b'\x00' + b'\xff' * (pad - 2) if pad > 1 else b'')
        out.append(bytes([0x47, (0x40 if start else 0) | pid >> 8, pid & 255, (0x30 if pad else 0x10) | cc[pid]]) + af + body)
    for n in range(first, first + count):
        t = (base + n * step) % (1 << 33)
        nal = b'\x00\x00\x01' + (b'\x65' if n % key == 0 else b'\x41') + b'V%08d' % n
        pes = b'\x00\x00\x01\xe0\x00\x00\x80\x80\x05' + _ts(t) + nal
        pkt(0x100, pes + b'x' * (184 - len(pes)), True)
        pkt(0x100, b'y' * 100, False)
        if audio:
            pes = b'\x00\x00\x01\xc0\x00\x40\x80\x80\x05' + _ts(t) + b'A%08d' % n
            pkt(0x101, pes, True)
    return b''.join(out)


def ts_read(data):
    """يعيد [(رقم الإطار، التوقيت)] للفيديو والصوت، ويتأكد من تسلسل عدّادات الحزم."""
    import re as _re
    v, a, cc, bad = [], [], {}, 0
    for i in range(0, len(data), 188):
        p = data[i:i + 188]
        assert p[0] == 0x47 and len(p) == 188
        pid = (p[1] & 31) << 8 | p[2]
        if pid in cc and (cc[pid] + 1) & 15 != p[3] & 15:
            bad += 1
        cc[pid] = p[3] & 15
        m = _re.search(rb'([VA])(\d{8})', p)
        if p[1] & 0x40 and m:
            o = 4 + (1 + p[4] if p[3] & 0x20 else 0)
            (v if m.group(1) == b'V' else a).append((int(m.group(2)), ic._rd_ts(p, o + 9)))
    return v, a, bad


class TestStitch(unittest.TestCase):
    def go(self, *parts, size=1000):
        st, out = ic.TsStitch(), b''
        for k, p in enumerate(parts):
            if k:
                st.reconnect()
            for i in range(0, len(p), size):
                out += st.feed(p[i:i + size])
        return st, out

    def steady(self, frames, step=3600):
        d = [ic._sdiff(b[1], a[1]) for a, b in zip(frames, frames[1:])]
        self.assertEqual(set(d), {step}, d)

    def test_plain_untouched(self):
        src = ts_frames(0, 60)
        _, out = self.go(src)
        self.assertTrue(src.startswith(out[:188 * 100]))
        self.assertEqual([x[0] for x in ts_read(out)[0]], list(range(59)))

    def test_overlap_exact(self):
        cut = ts_frames(0, 60)[:-250]                     # انقطع في منتصف إطار
        _, out = self.go(cut, ts_frames(30, 80), ts_frames(70, 90))
        v, a, bad = ts_read(out)
        self.assertEqual([x[0] for x in v], list(range(v[-1][0] + 1)))
        self.steady(v)
        self.assertEqual([x[0] for x in a], list(range(a[-1][0] + 1)))
        self.assertEqual(bad, 0)

    def test_gap_starts_on_key(self):
        _, out = self.go(ts_frames(0, 60), ts_frames(110, 100))
        v, a, bad = ts_read(out)
        nums = [x[0] for x in v]
        self.assertEqual(nums[nums.index(58) + 1:][0], 125)       # أول إطار مفتاحي بعد الفراغ
        self.steady(v)
        self.assertTrue(all(ic._sdiff(b[1], x[1]) > 0 for x, b in zip(a, a[1:])))
        self.assertEqual(bad, 0)

    def test_source_restart_and_wrap(self):
        _, out = self.go(ts_frames(0, 60, base=5_000_000_000), ts_frames(0, 60, base=100))
        self.steady(ts_read(out)[0])
        _, out = self.go(ts_frames(0, 100, base=(1 << 33) - 100_000))
        v = ts_read(out)[0]
        self.steady(v)
        self.assertTrue(all(b[1] > x[1] for x, b in zip(v, v[1:])))    # لا التفاف يراه المشغّل

    def test_jump_inside_stream(self):
        _, out = self.go(ts_frames(0, 50, base=900_000_000) + ts_frames(0, 60, base=77))
        self.steady(ts_read(out)[0])

    def test_garbage_and_audio_only(self):
        src = bytearray(ts_frames(0, 60))
        src[5000:5100] = b'\x00' * 77
        _, out = self.go(bytes(src))
        self.assertGreater(len(ts_read(out)[0]), 50)


class TestLongPlay(unittest.TestCase):
    """سيرفر يقطع الاتصال أثناء البث والأفلام."""
    @classmethod
    def setUpClass(cls):
        from http.server import BaseHTTPRequestHandler
        cls.st = st = {'live': 0, 'file': [], 'pl': 0, 'mode': '', 'seg': 0}
        cls.FILE = bytes(range(256)) * 8000

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def head(self, code, ctype, n=None, **h):
                self.send_response(code)
                self.send_header('Content-Type', ctype)
                if n is not None:
                    self.send_header('Content-Length', str(n))
                for k, v in h.items():
                    self.send_header(k.replace('_', '-'), v)
                self.end_headers()

            def do_GET(self):
                p = self.path
                if '/live/' in p and p.endswith('.ts'):
                    st['live'] += 1
                    k = st['live']
                    if st['mode'] == 'refuse' and k in (2, 3):
                        return self.head(403, 'text/plain', 0)
                    self.head(200, 'video/mp2t')
                    i = {'refuse': max(0, k - 3)}.get(st['mode'], k - 1)
                    try:
                        self.wfile.write(ts_frames(i * 40, 60))
                        if k >= 5:
                            time.sleep(8)
                    except OSError:
                        pass
                    return
                if '/movie/' in p:
                    r = self.headers.get('Range')
                    st['file'].append(r)
                    a = int(r[6:].split('-')[0]) if r and st['mode'] != 'norange' else 0
                    n = len(self.server.data) - a
                    if r and st['mode'] != 'norange':
                        self.head(206, 'video/mp4', n, Content_Range=f'bytes {a}-{len(self.server.data) - 1}/{len(self.server.data)}')
                    else:
                        self.head(200, 'video/mp4', n)
                    lim = 700_000 if st['mode'] != 'norange' or len(st['file']) == 1 else 1 << 30
                    try:
                        self.wfile.write(self.server.data[a:a + lim])
                        self.wfile.flush()
                        self.connection.shutdown(2)
                    except OSError:
                        pass
                    return
                if p.endswith('.m3u8'):
                    if '/live/' in p:
                        self.head(302, 'text/plain', 0, Location='/edge/tok%d.m3u8' % st['pl'])
                        st['pl'] += 1
                        return
                    if st['mode'] == 'plbad':
                        return self.head(403, 'text/plain', 0)
                    b = f'#EXTM3U\n#EXTINF:4,\n{p[6:-5]}-1.ts\n'.encode()
                    self.head(200, 'application/vnd.apple.mpegurl', len(b))
                    return self.wfile.write(b)
                st['seg'] += 1
                if st['seg'] == 1:
                    return self.head(500, 'text/plain', 0)
                self.head(200, 'video/mp2t', 4)
                self.wfile.write(b'segm')
        cls.up = ic.ThreadingHTTPServer(('127.0.0.1', 0), H)
        cls.up.data = cls.FILE
        cls.app = ic.ThreadingHTTPServer(('127.0.0.1', 0), ic.Handler)
        for x in (cls.up, cls.app):
            threading.Thread(target=x.serve_forever, daemon=True).start()
        cls.a = f'http://127.0.0.1:{cls.app.server_address[1]}'
        body = json.dumps({'type': 'xtream', 'host': f'http://127.0.0.1:{cls.up.server_address[1]}', 'username': 'u', 'password': 'p'}).encode()
        rq = urllib.request.Request(cls.a + '/api/reg', body, {'Content-Type': 'application/json', 'X-IPTV-Checker': '1'})
        cls.sid = json.loads(urllib.request.urlopen(rq).read())['s']

    def setUp(self):
        self.st.update(live=0, file=[], pl=0, mode='', seg=0)

    def url(self, x):
        return f'{self.a}/stream?t={ic.TOKEN}&s={self.sid}&{x}'

    def live(self, need):
        r, b = urllib.request.urlopen(self.url('kind=live&id=5&ext=ts&live=1'), timeout=20), b''
        while len(b) < need:
            c = r.read1(65536)
            if not c:
                break
            b += c
        r.close()
        return b[:len(b) // 188 * 188]

    def test_live_survives_cuts(self):
        for mode in ('', 'refuse'):
            self.st.update(live=0, mode=mode)
            v, a, bad = ts_read(self.live(188 * 3 * 130))
            n = [x[0] for x in v]
            self.assertEqual(n, list(range(n[-1] + 1)), mode)
            self.assertGreater(n[-1], 120)
            self.assertEqual(bad, 0)

    def test_stop_releases_server(self):
        self.live(188 * 10)
        time.sleep(1.5)
        k = self.st['live']
        time.sleep(2)
        self.assertEqual(self.st['live'], k)

    def test_file_resumes_from_same_byte(self):
        for mode in ('', 'norange'):
            self.st.update(file=[], mode=mode)
            with urllib.request.urlopen(self.url('kind=vod&id=9&ext=mp4'), timeout=20) as r:
                self.assertEqual(r.read(), self.FILE, mode)
            self.assertGreater(len(self.st['file']), 1)

    def test_file_range_request(self):
        rq = urllib.request.Request(self.url('kind=vod&id=9&ext=mp4'), headers={'Range': 'bytes=1000000-'})
        with urllib.request.urlopen(rq, timeout=20) as r:
            self.assertEqual(r.status, 206)
            self.assertEqual(r.read(), self.FILE[1000000:])

    def test_hls_sticky_and_stale(self):
        g = lambda: urllib.request.urlopen(self.url('kind=live&id=7&ext=m3u8'), timeout=20).read().decode()
        one = g()
        self.assertIn('hs=1', one)
        self.assertEqual(g(), one)
        self.assertEqual(self.st['pl'], 1)                 # نفس الجلسة، لا جلسة جديدة في كل مرة
        self.st['mode'] = 'plbad'
        self.assertEqual(g(), one)                         # تعثّر لحظي: آخر قائمة سليمة
        seg = [x for x in one.splitlines() if x.startswith('/relay')][0]
        self.assertEqual(urllib.request.urlopen(self.a + seg, timeout=20).read(), b'segm')   # محاولة ثانية للمقطع


class TestAlertsData(unittest.TestCase):
    def test_stability(self):
        t = 1_000_000
        h = [{'t': t + i * 3600, 's': 'active' if i % 4 else 'offline'} for i in range(8)]
        self.assertEqual({k: ic.stability(h)[k] for k in ('n', 'ok')}, {'n': 8, 'ok': 6})
        self.assertIsNone(ic.stability([{'t': 1, 's': 'expired'}]))
        same = [{'t': t, 's': 'offline'}, {'t': t + 20, 's': 'active'}]
        self.assertEqual(ic.stability(same)['n'], 1)

    def test_notify_text_never_in_script(self):
        evil = '"; rm -rf / $(x) `y`'
        cmd, env = ic.notify_cmd(evil, evil, 'darwin')
        self.assertEqual([i for i, c in enumerate(cmd) if evil in c], [len(cmd) - 2, len(cmd) - 1])
        cmd, env = ic.notify_cmd(evil, evil, 'win32')
        self.assertFalse(any(evil in c for c in cmd))
        self.assertEqual(env['MO_B'], evil)


# ---------------- 8.1 ----------------
class TestChannels(unittest.TestCase):
    def test_same_channel_many_spellings(self):
        same = ['|AR| beIN Sports 1 FHD', 'AR: BEIN SPORT 1 HD', 'beIN SPORTS 1', 'BeIN Sport 1 ⁴ᴷ', 'AR - beIN Sports 1 (HEVC)', '[AR] beIN Sports ١']
        self.assertEqual({ic.chan_key(x)[0] for x in same}, {'beinsport1'})
        for other in ('beIN Sports 10', 'beIN Sports 2', 'beIN Sports Premium 1', 'MBC 1'):
            self.assertNotEqual(ic.chan_key(other)[0], 'beinsport1')
        self.assertEqual(ic.chan_key('MBC: 1 HD'), ('mbc1', 'hd'))
        self.assertTrue(ic.chan_key('UK')[0])

    def test_find_orders_by_quality(self):
        items = [{'name': n, 'id': i} for i, n in enumerate(['AR| MBC 1 HEVC', 'MBC 1 SD', 'MBC 1 FHD', 'MBC 10', 'MBC 1'])]
        old, ic._channel_list = ic._channel_list, lambda *a, **k: items
        try:
            r = ic.find_channels({}, ['mbc 1', 'x9'])
        finally:
            ic._channel_list = old
        self.assertEqual([x['id'] for x in r['mbc 1']], [2, 4, 1, 0])
        self.assertEqual(r['x9'], [])


class TestChanSpelling(unittest.TestCase):
    """الأسماء ليست موحدة بين السيرفرات: ما يجب أن يتطابق وما يجب ألا يُخلط."""
    def k(self, n, c=''):
        return ic.chan_key(n, c)[0]

    def test_same(self):
        for base, others in {
                'beIN Sports 1': ['BEIN 1', 'beIN Sports 01', 'AR beIN Sports 1', 'beIN Sports 1 Arabic', 'beIN Sports Arabic 1', 'بي ان سبورت ١', 'QA| beIN 1 FHD'],
                'Al Jazeera': ['الجزيرة HD', 'AR: AlJazeera', 'Al-Jazeera Arabic', 'قناة الجزيرة'],
                'MBC 1': ['ام بي سي 1', 'MBC One', 'KSA: MBC1 HD'], 'Abu Dhabi Sports 1': ['AD Sports 1', 'ابوظبي الرياضية 1'],
                'Quran TV': ['القرآن الكريم'], 'Sky Sports F1': ['UK| Sky Sports F1 UHD']}.items():
            for o in others:
                self.assertEqual(self.k(o), self.k(base), (base, o))

    def test_different(self):
        for a, b in (('beIN Sports 1', 'beIN Sports Max 1'), ('beIN Sports 1', 'beIN Sports 11'), ('BBC', 'BBC Arabic'), ('CNN', 'CNN Arabic'),
                     ('Al Jazeera', 'Al Jazeera English'), ('KSA Sports 1', 'UAE Sports 1'), ('العربية', 'العربية الحدث'), ('العربية', 'العربي'),
                     ('beIN Sports 1', 'FR| beIN Sports 1'), ('beIN Sports 1', 'beIN Sports 1 English'), ('LA 7', '7')):
            self.assertNotEqual(self.k(a), self.k(b), (a, b))

    def test_region_from_category(self):
        self.assertEqual(self.k('beIN Sports 1', 'FR| SPORTS'), self.k('FR| beIN Sports 1'))
        self.assertEqual(self.k('AR| beIN Sports 1', 'FRANCE'), self.k('beIN Sports 1'))

    def test_near_and_links(self):
        items = [{'name': n, 'id': i, 'cat': ''} for i, n in enumerate(['BN SPORT 1', 'beIN Sports 1', 'beIN Sports 2', 'XYZ Riyadiya', 'CNN'])]
        old, ic._channel_list = ic._channel_list, lambda *a, **k: items
        try:
            near = ic.near_channels({}, ['beinsport1'])
            self.assertEqual([x['id'] for x in near], [0])
            self.assertEqual([x['id'] for x in ic.near_channels({}, ['beinsport1'], 'riya')], [3])
            r = ic.find_channels({}, ['A'], alts={'A': ['xyzriyadiya']}, keys={'A': 'beinsport1'})
            self.assertEqual(sorted(x['id'] for x in r['A']), [1, 3])
        finally:
            ic._channel_list = old


class TestChanKeysApi(unittest.TestCase):
    def test_bulk_keys_merge_qualities(self):
        srv = ic.ThreadingHTTPServer(('127.0.0.1', 0), ic.Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        rq = urllib.request.Request(f'http://127.0.0.1:{srv.server_address[1]}/api/chankeys',
                                    json.dumps({'names': ['AR| MBC 1 FHD', 'MBC 1 HD', None, 'قناة ٢']}).encode(),
                                    {'Content-Type': 'application/json', 'X-IPTV-Checker': '1'})
        with urllib.request.urlopen(rq) as r:
            k = json.loads(r.read())['keys']
        self.assertEqual(k[:2], [['mbc1', 'fhd'], ['mbc1', 'hd']])
        self.assertEqual(len(k), 4)


class TestQr(unittest.TestCase):
    def test_known_and_sizes(self):
        import hashlib
        m = ic.qr_matrix('http://example.com:8080/get.php?username=USER&password=PASS')
        self.assertEqual(hashlib.sha1(''.join(map(str, sum(m, []))).encode()).hexdigest(), '7e4065bd72d9de8b8ebfdffb06d463de5f6bcdfb')   # قُرئ بنجاح ببرنامج مستقل
        self.assertEqual(len(ic.qr_matrix('a')), 21)
        with self.assertRaises(ValueError):
            ic.qr_matrix('x' * 2000)


class TestLock(unittest.TestCase):
    def test_lifecycle(self):
        import glob
        w, r = ic._write_secret, ic._read_secret
        w(ic._SESSION_PATH, {'rows': [{'password': 'TOPSECRET'}], 'rev': 5})
        ic.hist_flush()
        ic._HIST = None
        ic._write_json(ic._HIST_PATH, {'k|TOPUSER|x': []})
        os.makedirs(ic._SESS_BAK_DIR, exist_ok=True)
        w(os.path.join(ic._SESS_BAK_DIR, 'session-20990101-000000.json'), {'rows': [{'password': 'TOPSECRET'}], 'saved_at': 9})
        self.assertFalse(ic.lock_enable('12')['ok'])
        self.assertTrue(ic.lock_enable('قفل123')['ok'])
        try:
            blob = b''.join(open(p, 'rb').read() for p in glob.glob(ic._DATA_DIR + '/**/*', recursive=True) if os.path.isfile(p))
            self.assertNotIn(b'TOPSECRET', blob)
            self.assertNotIn(b'TOPUSER', blob)
            self.assertEqual(r(ic._SESSION_PATH)['rows'][0]['password'], 'TOPSECRET')
            self.assertIn('session-20990101-000000.json', [x['name'] for x in ic._sess_backups()])
            ic.lock_now()
            self.assertTrue(ic.is_locked())
            with self.assertRaises(ic.Locked):
                r(ic._SESSION_PATH)
            self.assertFalse(w(ic._SESSION_PATH, {'rows': []}))            # لا كتابة فوق المقفل
            ic.hist_record('zz', {'state': 'active'})
            ic.hist_flush()
            self.assertFalse(ic.lock_open('0000')['ok'])
            self.assertTrue(ic.lock_open('قفل123')['ok'])
            self.assertIn('k|TOPUSER|x', r(ic._HIST_PATH))
            p = ic._SESSION_PATH + '.lock'
            o = json.load(open(p))
            o['d'] = o['d'][:-6] + 'AAAA=='
            with self.assertRaises(ValueError):
                ic.unseal(o, ic._LK['key'])
        finally:
            self.assertTrue(ic.lock_disable('قفل123')['ok'])
        self.assertEqual(r(ic._SESSION_PATH)['rev'], 5)
        self.assertEqual(glob.glob(ic._DATA_DIR + '/**/*.lock', recursive=True), [])

    def test_too_many_tries(self):
        ic.lock_enable('111111')
        try:
            ic.lock_now()
            for _ in range(5):
                ic.lock_open('9')
            self.assertIn('انتظر', ic.lock_open('111111')['error'])
        finally:
            ic._LOCK_TRY.update(n=0, until=0.0)
            self.assertTrue(ic.lock_disable('111111')['ok'])


class TestSocks(unittest.TestCase):
    """بروكسي SOCKS حقيقي مصغّر، والاسم يصل إليه كما هو (لا يُحل على جهاز المستخدم)."""
    def proxy(self, ver, auth=None):
        import socketserver
        seen = []

        class H(socketserver.BaseRequestHandler):
            def handle(self):
                c = self.request
                rd = lambda n: ic._recv_n(c, n)
                if ver == 5:
                    m = rd(rd(2)[1])
                    if auth:
                        if 2 not in m:
                            return c.sendall(b'\x05\xff')
                        c.sendall(b'\x05\x02')
                        rd(1)
                        u = rd(rd(1)[0])
                        p = rd(rd(1)[0])
                        ok = (u, p) == auth
                        c.sendall(b'\x01' + (b'\x00' if ok else b'\x01'))
                        if not ok:
                            return
                    else:
                        c.sendall(b'\x05\x00')
                    t = rd(4)[3]
                    host = '.'.join(map(str, rd(4))) if t == 1 else rd(rd(1)[0]).decode()
                    port = int.from_bytes(rd(2), 'big')
                else:
                    port = int.from_bytes(rd(4)[2:], 'big')
                    rd(4)
                    host = b''
                    for _ in range(2):
                        host = b''
                        while (x := rd(1)) != b'\x00':
                            host += x
                    host = host.decode()
                seen.append(host)
                up = ic.socket.create_connection(('127.0.0.1', port), 5)
                c.sendall(b'\x05\x00\x00\x01' + bytes(6) if ver == 5 else b'\x00\x5a' + bytes(6))

                def pipe(a, b):
                    try:
                        while (d := a.recv(65536)):
                            b.sendall(d)
                        b.shutdown(1)
                    except OSError:
                        pass
                t = threading.Thread(target=pipe, args=(c, up), daemon=True)
                t.start()
                pipe(up, c)
                t.join(5)
                up.close()
        s = socketserver.ThreadingTCPServer(('127.0.0.1', 0), H)
        s.daemon_threads = True
        threading.Thread(target=s.serve_forever, daemon=True).start()
        self.addCleanup(s.shutdown)
        return s.server_address[1], seen

    def setUp(self):
        _, _, url = mk.start()
        self.port = url.rsplit(':', 1)[1]

    def test_check_through_socks(self):
        for ver, auth, px in ((5, None, 'socks5://127.0.0.1:%d'), (5, (b'u@x', b'p:w'), 'socks5h://u%%40x:p%%3Aw@127.0.0.1:%d'), (4, None, 'socks4://127.0.0.1:%d')):
            port, seen = self.proxy(ver, auth)
            r = ic.check(f'http://my-iptv.invalid:{self.port}', mk.USER, mk.PASS, 8, proxy=px % port)
            self.assertEqual(r['state'], 'active', (px, r.get('message')))
            self.assertEqual(set(seen), {'my-iptv.invalid'})

    def test_bad_login_and_dead_proxy(self):
        port, seen = self.proxy(5, (b'a', b'b'))
        for px in (f'socks5://x:y@127.0.0.1:{port}', f'socks5://127.0.0.1:{port}', 'socks5://127.0.0.1:1'):
            self.assertNotEqual(ic.check(f'http://127.0.0.1:{self.port}', mk.USER, mk.PASS, 5, proxy=px)['state'], 'active')
        self.assertEqual(seen, [])


if __name__ == '__main__':
    unittest.main()


class TestChannelSearch(Base):
    def test_norm(self):
        self.assertEqual(ic._norm('beIN-Sports 1 HD'), 'beinsports1hd')
        self.assertIn(ic._norm('بي ان'), ic._norm('بي إن سبورت'))

    def test_search_all_types(self):
        r = self.post('/api/chsearch', dict(host=self.murl, username='u1', password='p1', terms='sport', verify=True))
        self.assertEqual(r['count'], 1)
        self.assertTrue(r['verified']['ok'])
        r = self.post('/api/chsearch', dict(type='m3u', url=self.murl + '/list.m3u', terms=['news']))
        self.assertEqual(r['count'], 1)
        r = self.post('/api/chsearch', dict(type='stalker', portal=self.murl + '/portal.php', mac=mk.MAC, terms=['one'], verify=True))
        self.assertEqual(r['count'], 1)
        self.assertTrue(r['verified']['ok'])
        r = self.post('/api/chsearch', dict(host=self.murl, username='u1', password='p1', terms=['zzzz']))
        self.assertEqual(r['count'], 0)


class TestUpdate(Base):
    def test_target_and_hash(self):
        mode, name = ic._update_target({'iptv_checker.py': 'x', 'SHA256SUMS.txt': 'y', 'a_Setup.exe': 'z'})
        self.assertEqual((mode, name), ('source', 'iptv_checker.py'))
        p = os.path.join(tempfile.mkdtemp(), 'f')
        with open(p, 'wb') as f:
            f.write(b'abc')
        self.assertEqual(ic._sha256(p), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')


class TestSecureUpdate(unittest.TestCase):
    """التحديث والمكتبات: لا يُقبل موقع بشهادة غير موثوقة، ولا رابط غير آمن، ولا مكتبة معدّلة."""
    @classmethod
    def setUpClass(cls):
        if not shutil.which('openssl'):
            raise unittest.SkipTest('openssl missing')
        import ssl
        import subprocess
        d = tempfile.mkdtemp()
        cls.crt, key = os.path.join(d, 'c.pem'), os.path.join(d, 'k.pem')
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', cls.crt, '-days', '2',
                        '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1'], check=True, capture_output=True)

        class H(ic.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path == '/down':
                    self.send_response(302)
                    self.send_header('Location', 'http://127.0.0.1:1/x')
                    self.send_header('Content-Length', '0')
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header('Content-Length', '4')
                self.end_headers()
                self.wfile.write(b'FAKE')
        cls.srv = ic.ThreadingHTTPServer(('127.0.0.1', 0), H)
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        c.load_cert_chain(cls.crt, key)
        cls.srv.socket = c.wrap_socket(cls.srv.socket, server_side=True)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.url = f'https://127.0.0.1:{cls.srv.server_address[1]}'
        cls.dest = os.path.join(d, 'out')

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_untrusted_site_refused(self):
        with self.assertRaises(Exception) as cm:
            ic._download(self.url + '/x.exe', self.dest)
        self.assertTrue(ic._is_cert_error(cm.exception))
        with self.assertRaises(Exception):
            ic._fetch_text(self.url + '/SHA256SUMS.txt', ic._secure_opener(), 5)

    def test_trusted_site_accepted_and_no_downgrade(self):
        old = os.environ.get('SSL_CERT_FILE')
        os.environ['SSL_CERT_FILE'] = self.crt
        try:
            ic._download(self.url + '/x.exe', self.dest)
            with open(self.dest, 'rb') as f:
                self.assertEqual(f.read(), b'FAKE')
            with self.assertRaises(Exception):
                ic._download(self.url + '/down', self.dest)
        finally:
            os.environ.pop('SSL_CERT_FILE') if old is None else os.environ.__setitem__('SSL_CERT_FILE', old)

    def test_plain_http_refused(self):
        with self.assertRaises(RuntimeError):
            ic._download('http://127.0.0.1:1/x.exe', self.dest)

    def test_tampered_cached_lib_not_served(self):
        os.makedirs(ic._LIB_DIR, exist_ok=True)
        path = os.path.join(ic._LIB_DIR, 'hls.js')
        old, ic._LIBS['hls.js'] = ic._LIBS['hls.js'], self.url + '/hls.js'
        try:
            with open(path, 'wb') as f:
                f.write(b'x' * 20000)
            self.assertIsNone(ic.get_lib('hls.js'))
        finally:
            ic._LIBS['hls.js'] = old
            os.remove(path)

    def test_iptv_servers_still_accept_self_signed(self):
        self.assertEqual(ic._fetch_text(self.url + '/p', ic._build_opener(''), 5), 'FAKE')


class TestV79(unittest.TestCase):
    """دقة الحكم على البث، مسارات ستالكر، والبروكسي غير المدعوم."""
    TS = b''.join(b'\x47' + bytes(187) for _ in range(1000))

    def serve(self, fn):
        class H(ic.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                code, body, ctype = fn(self)
                self.send_response(code)
                self.send_header('Content-Type', ctype)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                try:
                    self.wfile.write(body)
                except OSError:
                    pass
        s = ic.ThreadingHTTPServer(('127.0.0.1', 0), H)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        self.addCleanup(s.shutdown)
        return f'http://127.0.0.1:{s.server_address[1]}'

    def xtream(self, live):
        names = ['##### NEWS #####', 'beIN Sports 1', 'MBC 1'] + [f'Other {i}' for i in range(20)]

        def fn(h):
            p = urllib.parse.urlsplit(h.path)
            if p.path == '/player_api.php':
                act = urllib.parse.parse_qs(p.query).get('action', [''])[0]
                out = {'': {'user_info': {'auth': 1, 'status': 'Active', 'max_connections': '2', 'active_cons': '0'}},
                       'get_live_categories': [{'category_id': '1', 'category_name': 'A'}],
                       'get_live_streams': [{'stream_id': i, 'name': n} for i, n in enumerate(names)]}.get(act, [])
                return 200, json.dumps(out).encode(), 'application/json'
            sid, ext = p.path.rsplit('/', 1)[1].split('.')
            return live(h, int(sid), ext)
        return self.serve(fn)

    def test_deep_verdicts(self):
        ok = (200, self.TS, 'video/mp2t')
        cases = {
            'busy 503': (lambda h, i, e: (503, b'', 'text/plain'), 'unknown'),
            'ts refused, m3u8 missing': (lambda h, i, e: (403 if e == 'ts' else 404, b'', 'text/plain'), 'unknown'),
            'dead channels': (lambda h, i, e: (404, b'', 'text/plain'), 'none'),
            'same identities as player': (lambda h, i, e: (403, b'', 'text/plain') if 'VLC' in (h.headers.get('User-Agent') or '') else ok, None),
        }
        for name, (live, want) in cases.items():
            with self.subTest(name):
                r = ic.deep_check(self.xtream(live), 'u', 'p', 6)
                if want:
                    self.assertEqual(r['quality'], want, r)
                else:
                    self.assertEqual(r['ok'], 2, r)
                self.assertGreaterEqual(r['total'], 2)
                self.assertFalse([x for x in r['samples'] if '#' in x['name']])

    def test_deep_preferred_channels(self):
        u = self.xtream(lambda h, i, e: (200, self.TS, 'video/mp2t') if i in (1, 2) else (404, b'', 'text/plain'))
        r = ic.deep_check(u, 'u', 'p', 6, prefer='bein, MBC')
        self.assertEqual((r['ok'], r['total']), (2, 2), r)
        self.assertTrue(all(x['pref'] for x in r['samples']))

    def test_stalker_paths(self):
        for ep in ('/portal.php', '/stalker_portal/server/load.php'):
            def fn(h, ep=ep):
                p = urllib.parse.urlsplit(h.path)
                if p.path != ep:
                    return (200 if p.path.startswith('/c') else 404), b'<html>stb</html>', 'text/html'
                js = {'token': 'T'} if 'handshake' in p.query else {'end_date': '2099-01-01 00:00:00'} if 'account' in p.query else []
                return 200, json.dumps({'js': js}).encode(), 'application/json'
            u = self.serve(fn)
            for path in ('/c/', '/c', '', '/portal.php'):
                with self.subTest(ep + ' via ' + path):
                    r = ic.check_stalker(u + path, '00:1A:79:AA:BB:CC', 5)
                    self.assertEqual(r['state'], 'active', r['message'])
                    self.assertTrue(r['base'].endswith(ep))

    def test_unsupported_proxy_never_goes_direct(self):
        hits = []
        u = self.serve(lambda h: (hits.append(1), (200, b'{}', 'application/json'))[1])
        with self.assertRaises(RuntimeError):
            ic.check(u, 'u', 'p', 4, proxy='socks9://127.0.0.1:1')
        self.assertNotEqual(ic.check(u, 'u', 'p', 4, proxy='socks5://127.0.0.1:1')['state'], 'active')
        self.assertIsNone(ic.open_upstream(u, {'proxy': 'socks5://127.0.0.1:1'})[0])
        self.assertEqual(hits, [])


class TestV66(Base):
    def test_search_vod_series(self):
        r = self.post('/api/chsearch', dict(host=self.murl, username='u1', password='p1', terms='movie, show',
                                            kinds=['live', 'vod', 'series'], verify=True))
        self.assertEqual(r['by'].get('vod'), 1)
        self.assertEqual(r['by'].get('series'), 1)
        kinds = sorted(m['kind'] for m in r['matches'])
        self.assertEqual(kinds, ['series', 'vod'])
        self.assertTrue(r['verified']['ok'])

    def test_list_cache(self):
        body = dict(host=self.murl, username='u1', password='p1')
        a = self.post('/api/content', body)
        self.assertNotIn('cached_at', a)
        b = self.post('/api/content', body)
        self.assertIn('cached_at', b)
        c = self.post('/api/content', dict(body, force=True))
        self.assertNotIn('cached_at', c)

    def test_ua_detect(self):
        r = self.post('/api/ua_detect', dict(host=self.murl, username='u1', password='p1', stream=True), timeout=120)
        self.assertTrue(r['default_ok'])
        self.assertTrue(all(x['api'] for x in r['results']))
        self.assertTrue(r['results'][0]['stream'])

    def test_bundled_ffmpeg_lookup(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, 'bin')
        os.makedirs(p)
        fake = os.path.join(p, 'ffmpeg' + ('.exe' if sys.platform.startswith('win') else ''))
        with open(fake, 'w') as f:
            f.write('x')
        old = ic._DATA_DIR
        try:
            ic._DATA_DIR = d
            self.assertEqual(ic._find_tool('ffmpeg'), fake)
        finally:
            ic._DATA_DIR = old


class TestVodResolve(Base):
    def test_resolve_real_extension(self):
        import http.server
        hits = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(s):
                hits.append(s.path)
                if s.path.endswith('/movie/u/p/7.mkv'):
                    s.send_response(206); s.send_header('Content-Type', 'video/x-matroska'); s.end_headers()
                    s.wfile.write(b'\x1aE\xdf\xa3' + b'\0' * 5000)
                elif '/movie/' in s.path:
                    s.send_response(401); s.end_headers()
                else:
                    b = json.dumps({'info': {}, 'movie_data': {'container_extension': 'mkv'}}).encode()
                    s.send_response(200); s.send_header('Content-Type', 'application/json'); s.end_headers(); s.wfile.write(b)

            def log_message(s, *a):
                pass
        srv = ic.ThreadingHTTPServer(('127.0.0.1', 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            h = f'http://127.0.0.1:{srv.server_address[1]}'
            r = self.post('/api/vod_resolve', dict(host=h, username='u', password='p', vod_id=7, ext='mp4'))
            self.assertEqual(r['ext'], 'mkv')
            self.assertEqual(r['tried'][0]['ext'], 'mkv')        # الامتداد من get_vod_info يُجرَّب أولاً
        finally:
            srv.shutdown()


class SingleInstance(unittest.TestCase):
    """برنامج آخر على منفذنا يرد {"ok":true} لا يُحسب نسخة مفتوحة منا؛ ونسختنا تُعرف."""
    def _run(self, handler):
        opened = []
        srv = ic.ThreadingHTTPServer(('127.0.0.1', 0), handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        old = ic.PORTS, ic._find_chromium, ic.webbrowser.open
        ic.PORTS, ic._find_chromium, ic.webbrowser.open = [srv.server_address[1]], lambda: None, opened.append
        try:
            return ic._focus_existing(), opened
        finally:
            ic.PORTS, ic._find_chromium, ic.webbrowser.open = old
            srv.shutdown()

    def test_foreign_app_ignored(self):
        from http.server import BaseHTTPRequestHandler

        class Other(BaseHTTPRequestHandler):
            def do_POST(s):
                s.rfile.read(int(s.headers.get('Content-Length') or 0))
                s.send_response(200); s.send_header('Content-Length', '11'); s.end_headers(); s.wfile.write(b'{"ok":true}')

            def log_message(s, *a):
                pass
        self.assertEqual(self._run(Other), (False, []))

    def test_own_app_found(self):
        ok, opened = self._run(ic.Handler)
        self.assertTrue(ok)
        self.assertEqual(len(opened), 1)
